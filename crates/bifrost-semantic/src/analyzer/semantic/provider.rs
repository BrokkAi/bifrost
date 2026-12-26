//! Provider outcomes, finite budgets, and the language-neutral adapter boundary.

use std::collections::{BTreeSet, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_core::analyzer::reuse_verdict::{
    CarriesReuseVerdict, ExecutionCause, Judged, ReuseVerdict,
};

use crate::analyzer::semantic::read_ledger::StoredSemanticIrPublicationAnswer;
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::execution_memory_budget::{
    ArtifactConstructionReceipt, ArtifactConstructionReceiptBuilder, ArtifactReceiptEntry,
    ExecutionMemoryPeak,
};
use brokk_bifrost_core::gitblob::{BlobKey, ParseVariant};
use git2::Oid;

/// Source of [`SemanticMemoFill`] identities, unique within the process.
static NEXT_MEMO_FILL_ID: AtomicU64 = AtomicU64::new(1);

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static REPLAY_SNAPSHOT_TEST_COUNTS: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

#[cfg(test)]
thread_local! {
    static EXECUTION_FULL_DELTA_TEST_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The authority and exact store key used by one publication observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSemanticIrSelection {
    pub rel_path: Box<str>,
    pub oid: Oid,
    pub storage_language: Box<str>,
    pub variant: ParseVariant,
}

/// A refusal cannot be represented as an absent publication.
#[derive(Debug)]
pub enum StoredSemanticIrRead {
    Refused,
    Observed(Box<StoredSemanticIrObservation>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredSemanticIrPublicationHead {
    NoHead,
    StaleEpoch,
    Present {
        active_epoch: Box<str>,
        row_digest: [u8; 32],
        content: [u8; 32],
        source_bytes: usize,
    },
}

pub fn classify(
    observation: &StoredSemanticIrObservation,
    subject: [u8; 32],
) -> StoredSemanticIrPublicationAnswer {
    match &observation.head {
        StoredSemanticIrPublicationHead::NoHead => StoredSemanticIrPublicationAnswer::NoHead,
        StoredSemanticIrPublicationHead::StaleEpoch => {
            StoredSemanticIrPublicationAnswer::StaleEpoch
        }
        StoredSemanticIrPublicationHead::Present {
            active_epoch,
            row_digest,
            content,
            ..
        } if *content == subject => StoredSemanticIrPublicationAnswer::Present {
            active_epoch: active_epoch.clone(),
            row_digest: *row_digest,
        },
        StoredSemanticIrPublicationHead::Present { .. } => {
            StoredSemanticIrPublicationAnswer::ContentMismatch
        }
    }
}

#[derive(Debug)]
pub struct StoredSemanticIrObservation {
    pub selection: StoredSemanticIrSelection,
    pub head: StoredSemanticIrPublicationHead,
    pub source_content: Option<[u8; 32]>,
    pub rows: Option<Vec<crate::analyzer::semantic::ProcedureSemanticsParts>>,
}

use crate::analyzer::semantic::capabilities::SemanticCapabilities;

use crate::analyzer::semantic::capabilities::SemanticCapability;

use crate::analyzer::semantic::ids::ProcedureId;

use crate::analyzer::semantic::ids::SemanticArtifactKey;

use crate::analyzer::semantic::ids::StableDigest;

use crate::analyzer::semantic::ir::ProcedureHandle;
use crate::analyzer::semantic::ir::SemanticArtifact;

use crate::analyzer::semantic::ir::SemanticIrError;

use crate::analyzer::semantic::leases::SemanticArtifactCollector;

use crate::analyzer::semantic::partial_flow::ProcedurePartialFlows;

use brokk_bifrost_core::analyzer::work_budget::BudgetLedger;

use brokk_bifrost_core::analyzer::work_budget::BudgetRefused;

use brokk_bifrost_core::execution_memory_budget::{ExecutionMemoryBudget, MemoryBudgetExceeded};

pub use brokk_bifrost_semantic_api::analyzer::semantic::provider::{
    SemanticBudgetDimension, SemanticBudgetExceeded, SemanticBudgetLane, SemanticWork,
};

/// A moment in a semantic budget's refusal count. See
/// [`SemanticBudget::refusal_mark`].
#[derive(Debug, Clone)]
pub struct SemanticBudgetRefusalMark {
    refusals: Arc<Mutex<SemanticBudgetRefusalState>>,
    base: usize,
}

#[derive(Debug, Default, Clone)]
struct PersistentConstructionReceipt {
    // Oldest first; each layer is at least twice as large as the next.
    layers: Vec<Arc<ArtifactConstructionReceiptBuilder>>,
    unproven: bool,
}

#[cfg(test)]
thread_local! { static RECEIPT_COPIED_ENTRIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

impl PersistentConstructionReceipt {
    fn is_empty(&self) -> bool {
        self.layers.is_empty() && !self.unproven
    }
    fn contains_artifact(&self, key: &[u8; 32]) -> bool {
        self.layers.iter().any(|layer| layer.contains_artifact(key))
    }
    fn contains_self(&self, id: u64) -> bool {
        self.layers.iter().any(|layer| layer.contains_self(id))
    }
    fn push_layer(&mut self, mut carry: ArtifactConstructionReceiptBuilder) {
        self.unproven |= carry.unproven;
        if carry.entry_count() == 0 {
            return;
        }
        if self.layers.len() == 1 && Arc::strong_count(&self.layers[0]) == 1 {
            Arc::make_mut(&mut self.layers[0]).merge_builder(&carry);
            return;
        }
        carry.unproven = false;
        while self
            .layers
            .last()
            .is_some_and(|prev| prev.entry_count() < carry.entry_count().saturating_mul(2))
        {
            let prev = self.layers.pop().expect("checked");
            let mut merged = Arc::try_unwrap(prev).unwrap_or_else(|shared| {
                #[cfg(test)]
                RECEIPT_COPIED_ENTRIES.with(|count| count.set(count.get() + shared.entry_count()));
                (*shared).clone()
            });
            #[cfg(test)]
            RECEIPT_COPIED_ENTRIES.with(|count| count.set(count.get() + carry.entry_count()));
            merged.merge_builder(&carry);
            carry = merged;
        }
        self.layers.push(Arc::new(carry));
    }
    fn record(&mut self, entry: ArtifactReceiptEntry) {
        if self.contains_artifact(&entry.key_fingerprint) {
            return;
        }
        if self.layers.len() == 1 && Arc::strong_count(&self.layers[0]) == 1 {
            Arc::make_mut(&mut self.layers[0]).record(entry);
            return;
        }
        let mut carry = ArtifactConstructionReceiptBuilder::default();
        carry.record(entry);
        self.push_layer(carry);
    }
    fn merge_receipt(&mut self, receipt: &ArtifactConstructionReceipt) {
        if receipt.is_empty() {
            return;
        }
        self.unproven |= receipt.unproven;
        let mut carry = ArtifactConstructionReceiptBuilder::default();
        for &entry in &*receipt.self_entries {
            if !self.contains_self(entry.origin_id) {
                carry.record_self(entry);
            }
        }
        for &entry in &*receipt.entries {
            if !self.contains_artifact(&entry.key_fingerprint) {
                carry.record(entry);
            }
        }
        if carry.entry_count() > 0 {
            self.push_layer(carry);
        }
    }
    fn merge_persistent(&mut self, other: &Self) {
        self.unproven |= other.unproven;
        for layer in &other.layers {
            self.merge_receipt(&layer.finish());
        }
    }
    fn mark_unproven(&mut self) {
        self.unproven = true;
    }
    fn finish(&self) -> Arc<ArtifactConstructionReceipt> {
        if self.is_empty() {
            return ArtifactConstructionReceiptBuilder::default().finish();
        }
        if self.layers.len() == 1 && self.layers[0].unproven == self.unproven {
            return self.layers[0].finish();
        }
        let mut merged = ArtifactConstructionReceiptBuilder::default();
        for layer in &self.layers {
            merged.merge_builder(layer);
        }
        merged.unproven |= self.unproven;
        merged.finish()
    }
}

/// Finite semantic bounds with cumulative work counters.
///
/// Admissions increase resident balances and cumulative counters; window release
/// and allocation expiry refund only residency. Work increases the current root
/// balance and cumulative counters, and is never refunded or refused. Resident
/// admissions alone consume these limits; solver steps and procedure discovery
/// have their own bounds. Work peaks remain observable on replay.
/// The weak admission registry does not retain executable artifacts. It is
/// scoped to one query and pruned at each mutation; window close clears it.
/// Paid identities preserve cumulative census credit across windows; the
/// weak registry separately identifies resident admissions.
///
/// Both registries use copy-on-write so staged charges can be discarded without
/// mutating the caller's accounting. Only live consumers spend the resident
/// allowance; complete-cache and prepared-pool pins are excluded even before
/// Moka physically reclaims an evicted entry.
#[derive(Debug, Clone)]
pub struct SemanticBudget {
    ledger: BudgetLedger<SemanticWork>,
    window_open: bool,
    window_default_limits: Option<SemanticWork>,
    // Admitted plus worked per lane, so held-and-scanned bytes can count twice.
    // Cumulative accounting is telemetry, not a bound.
    cumulative: SemanticWork,
    /// Admissions that represent performed work plus non-refundable work.
    /// A retained source re-entering a new region's resident ledger is not a
    /// new read, so it advances residency and `cumulative`, but not this.
    performed: SemanticWork,
    root_work: SemanticWork,
    root_work_peak: SemanticWork,
    replay_observers: Vec<ReplayObserver>,
    lowering_work: Option<Arc<Mutex<SemanticWork>>>,
    // Demand-only observer; ordinary replay observers are deliberately separate.
    admission_peak: Option<Arc<Mutex<AdmissionPeakCapture>>>,
    resident_peak: SemanticWork,
    /// What this ledger itself held at its peak, apart from rows it inherited
    /// from a parent (see [`ResidentInterval`]).
    own: ResidentInterval,
    resident_artifacts: Arc<ResidentArtifacts>,
    resident_owners: Arc<ResidentOwners>,
    // Fill identities follow raw balance: copied on inheritance, merged on
    // transfer, and cleared when that balance is discarded.
    raw_memo_fills: Arc<HashSet<u64>>,
    // Memo receipt identities re-anchored to allocations held in this region.
    reanchored_owners: Arc<HashMap<usize, usize>>,
    reacquired: Arc<Vec<MemoDependencyGuard>>,
    inherited_artifacts: Arc<ResidentArtifacts>,
    scope: Arc<SemanticBudgetScope>,
    charged_artifacts: Arc<HashSet<StableDigest>>,
    shared_summary_expansion_limit: Option<usize>,
    /// One refusal owner keeps the count and its real first cause together.
    /// Clones share it; independent unit ledgers start without a refusal.
    refusals: Arc<Mutex<SemanticBudgetRefusalState>>,
    refusal_origins: Arc<Mutex<SemanticRefusalOrigins>>,
    unit_resident_lane: bool,
    /// A probe's private copy: it records into its own refusal state and
    /// emits no refusal observation, so a miss leaves nothing behind. See
    /// [`Self::speculative`].
    speculative: bool,
    construction_receipt: PersistentConstructionReceipt,
    deferred_receipt: PersistentConstructionReceipt,
    // Timing-only query history. Lightweight scope identities never retain it.
    lowered: Arc<Mutex<HashSet<StableDigest>>>,
    /// The request's execution byte budget, when this semantic budget runs
    /// inside one. CFG builders reserve their construction memory from it;
    /// `None` records computed construction bytes without admitting them.
    execution_memory: Option<Arc<ExecutionMemoryBudget>>,
    shared_artifact_construction: bool,
    /// Accumulates one file lowering's finished parts reservations and its
    /// construction peak. Shared by every clone, so a lowerer's staging clones
    /// charge the same lowering, including without an execution budget.
    lowering_memory: Option<Arc<Mutex<LoweringMemory>>>,
}

/// One file lowering's execution-memory state. All construction guards add
/// to the shared live total; finished builders transfer their parts charge
/// here until publication takes retention or resizes it. The peak is the
/// running maximum of every overlapping construction phase.
#[derive(Debug, Default)]
pub struct LoweringMemory {
    pub(crate) shared_artifact_construction: bool,
    parts: super::construction_memory::ConstructionReservation,
    live: usize,
    peak: usize,
    peak_scopes: Option<Box<ConstructionPeakEntry>>,
    next_peak_scope: u64,
}

#[derive(Debug)]
struct ConstructionPeakEntry {
    id: u64,
    baseline: usize,
    peak: usize,
    next: Option<Box<ConstructionPeakEntry>>,
}

#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub struct ConstructionPeakSnapshot {
    pub relative_peak: usize,
    pub surviving_charge: usize,
}

/// A bounded observer of one preparation phase, including nested guards.
#[doc(hidden)]
pub struct ConstructionPeakScope {
    lowering: Arc<Mutex<LoweringMemory>>,
    id: u64,
    baseline: usize,
    bookkeeping: ArtifactConstructionReservation,
    active: bool,
}

impl ConstructionPeakScope {
    pub fn finish(mut self) -> ConstructionPeakSnapshot {
        let (peak, live) = {
            let mut lowering = self.lowering.lock().expect("lowering memory poisoned");
            let entry = lowering.remove_peak_scope(self.id);
            (entry.peak, lowering.live)
        };
        self.active = false;
        let surviving_charge = live
            .checked_sub(self.baseline)
            .and_then(|live| live.checked_sub(self.bookkeeping.bytes()))
            .expect("preparation preserves its baseline and scope bookkeeping");
        ConstructionPeakSnapshot {
            relative_peak: peak,
            surviving_charge,
        }
    }
}

impl Drop for ConstructionPeakScope {
    fn drop(&mut self) {
        if self.active {
            self.lowering
                .lock()
                .expect("lowering memory poisoned")
                .remove_peak_scope(self.id);
        }
    }
}

/// One construction phase's live bytes. It participates in the same peak
/// as CFG builders and releases its charge on every exit path.
#[derive(Debug)]
#[doc(hidden)]
pub struct ArtifactConstructionReservation {
    reservation: super::construction_memory::ConstructionReservation,
}

/// Owns the parts built by one producer, including on cancellation or unwind.
/// Nested producers retain the charge that was live before they started.
#[doc(hidden)]
pub struct ArtifactConstructionScope {
    pub(crate) lowering: Arc<Mutex<LoweringMemory>>,
    pub(crate) baseline: usize,
    pub(crate) execution: Option<Arc<ExecutionMemoryBudget>>,
}

impl Drop for ArtifactConstructionScope {
    fn drop(&mut self) {
        self.lowering
            .lock()
            .expect("lowering memory poisoned")
            .release_parts_since(self.baseline);
    }
}

impl ArtifactConstructionReservation {
    /// Admit the backing allocation before copying a query source.
    #[doc(hidden)]
    pub fn copy_query_source(&mut self, source: &str) -> Result<Arc<str>, MemoryBudgetExceeded> {
        let bytes = brokk_bifrost_core::allocation_size::conservative_heap_bytes(
            source
                .len()
                .saturating_add(2 * std::mem::size_of::<usize>()),
        );
        self.reserve(bytes)?;
        Ok(Arc::from(source))
    }

    pub fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
        self.reservation.reserve(bytes).inspect_err(|failure| {
            // dual-write: failure
            brokk_bifrost_core::analyzer::carried_context::mark_budget_refusal();
            debug_assert_eq!(
                failure.reuse_verdict(),
                ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
            );
        })
    }

    pub fn bytes(&self) -> usize {
        self.reservation.bytes()
    }

    /// Release scratch bytes as soon as their allocations are dropped.
    pub fn release(&mut self, bytes: usize) {
        self.reservation.release(bytes);
    }

    /// Keep a completed phase's artifact-owned bytes until publication.
    #[doc(hidden)]
    pub fn hand_over(self, budget: &SemanticBudget) {
        budget
            .lowering_memory()
            .expect("every semantic budget has lowering memory")
            .lock()
            .expect("lowering memory poisoned")
            .hand_over_parts(self.reservation);
    }
}

impl brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission
    for ArtifactConstructionReservation
{
    fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
        Self::reserve(self, bytes)
    }

    fn release(&mut self, bytes: usize) {
        Self::release(self, bytes);
    }
}

impl LoweringMemory {
    fn for_execution(
        budget: Option<&Arc<ExecutionMemoryBudget>>,
        shared_artifact_construction: bool,
    ) -> Self {
        Self {
            shared_artifact_construction,
            parts: super::construction_memory::ConstructionReservation::new(
                budget,
                shared_artifact_construction,
            ),
            live: 0,
            peak: 0,
            peak_scopes: None,
            next_peak_scope: 0,
        }
    }

    /// Take one finished builder's parts reservation into the lowering's
    /// held charge (same budget: a move, not a new admission).
    pub(crate) fn hand_over_parts(
        &mut self,
        mut reservation: super::construction_memory::ConstructionReservation,
    ) {
        reservation.take_into(&mut self.parts);
    }

    /// The total live execution bytes one builder sees right now: the parts
    /// already handed over plus its own two reservations.
    pub(crate) fn add_live(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
        self.live = self
            .live
            .checked_add(bytes)
            .ok_or_else(|| super::construction_memory::construction_overflow(self.live, bytes))?;
        self.peak = self.peak.max(self.live);
        let mut scope = self.peak_scopes.as_deref_mut();
        while let Some(entry) = scope {
            entry.peak = entry.peak.max(self.live.saturating_sub(entry.baseline));
            scope = entry.next.as_deref_mut();
        }
        Ok(())
    }

    fn remove_peak_scope(&mut self, id: u64) -> Box<ConstructionPeakEntry> {
        let mut link = &mut self.peak_scopes;
        loop {
            if link.as_ref().is_some_and(|entry| entry.id == id) {
                let mut entry = link.take().expect("matched scope exists");
                *link = entry.next.take();
                return entry;
            }
            link = &mut link.as_mut().expect("peak scope remains registered").next;
        }
    }

    pub(crate) fn remove_live(&mut self, bytes: usize) {
        self.live = self
            .live
            .checked_sub(bytes)
            .expect("construction live bytes underflow");
    }

    /// The construction peak: the running maximum of live reserved bytes.
    pub fn peak(&self) -> usize {
        self.peak
    }

    /// Bytes still held for parts that moved into the artifact.
    pub fn held_parts_bytes(&self) -> usize {
        self.parts.bytes()
    }

    /// Resize the held parts charge in place (H3): grow or release to
    /// `bytes`, the artifact's actual retained weight.
    pub(crate) fn resize_parts(
        &mut self,
        bytes: usize,
    ) -> Result<(), brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded> {
        let held = self.parts.bytes();
        if bytes > held {
            self.parts.reserve(bytes - held)?;
            if let Err(error) = self.add_live(bytes - held) {
                self.parts.release(bytes - held);
                return Err(error);
            }
        } else {
            self.parts.release(held - bytes);
            self.remove_live(held - bytes);
        }
        Ok(())
    }

    /// Release the whole held parts charge (H1, after the retention charge
    /// exists, and every exit that abandons the parts).
    pub(crate) fn release_parts(&mut self) {
        let held = self.parts.bytes();
        self.parts.release_all();
        self.remove_live(held);
    }

    pub(crate) fn release_parts_since(&mut self, baseline: usize) {
        let held = self.parts.bytes();
        assert!(
            held >= baseline,
            "nested construction preserves its parent's charge"
        );
        self.parts.release(held - baseline);
        self.remove_live(held - baseline);
    }

    pub(crate) fn resize_parts_since(
        &mut self,
        baseline: usize,
        bytes: usize,
    ) -> Result<(), MemoryBudgetExceeded> {
        let total = baseline
            .checked_add(bytes)
            .ok_or_else(|| super::construction_memory::construction_overflow(baseline, bytes))?;
        self.resize_parts(total)
    }

    pub(crate) fn take_parts_since(
        &mut self,
        baseline: usize,
    ) -> brokk_bifrost_core::execution_memory_budget::MemoryReservation {
        let bytes = self
            .parts
            .bytes()
            .checked_sub(baseline)
            .expect("nested construction baseline");
        let result = self.parts.take_admitted_bytes(bytes);
        self.remove_live(bytes);
        result
    }
}

#[derive(Clone, Copy)]
enum TrackedArtifactAdmission {
    Performed,
    Resident,
    MemoDependency,
    MemoAcquired,
}

/// A demand-only cold body's resident admission bound. This is never persisted
/// and never changes ordinary replay snapshots or their observer lifetimes.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SemanticAdmissionPeak {
    pub required: SemanticWork,
    pub checks: usize,
    /// Relative credit is reusable only while inherited dependencies stayed live.
    pub replayable: bool,
}
#[derive(Debug)]
struct AdmissionPeakCapture {
    baseline: SemanticWork,
    owners: Arc<ResidentOwners>,
    artifacts: Arc<ResidentArtifacts>,
    receipt: SemanticAdmissionPeak,
}

/// The admission authority that produced a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SemanticRefusalOrigin {
    UnitResident,
    Other,
}

/// Origins accumulated across staging copies and child roots of one unit.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SemanticRefusalOrigins {
    resident: bool,
    other: bool,
}

impl SemanticRefusalOrigins {
    pub fn resident_only(self) -> bool {
        self.resident && !self.other
    }
}

/// The unowned part of a ledger's resident balance at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScratchMark {
    resident: SemanticWork,
    raw_memo_fills: Arc<HashSet<u64>>,
}

/// The parts of a semantic ledger's resident balance, by holder kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResidentCensus {
    pub balance: SemanticWork,
    pub unowned: SemanticWork,
    pub live_artifacts: SemanticWork,
    pub live_owners: SemanticWork,
}

/// One charge a semantic budget refused, and the code that asked for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SemanticBudgetRefusal {
    pub exceeded: SemanticBudgetExceeded,
    pub site: &'static std::panic::Location<'static>,
}

/// Complete refusal state for one logical semantic ledger. A counted refusal
/// always includes its first real dimension and source location.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SemanticBudgetRefusalState {
    #[default]
    NotRefused,
    Refused {
        first: SemanticBudgetRefusal,
        count: usize,
    },
}

impl SemanticBudgetRefusalState {
    const fn count(self) -> usize {
        match self {
            Self::NotRefused => 0,
            Self::Refused { count, .. } => count,
        }
    }
}

/// Refusals belong to the work that recorded them, not another unit sharing
/// the lifetime ledger. Nested scopes forward the same value to their parent.
struct SemanticRefusalCapture {
    observed: Mutex<(Option<SemanticBudgetRefusal>, ReuseVerdict)>,
    parent: Option<Arc<Self>>,
}

impl SemanticRefusalCapture {
    fn record(&self, refusal: SemanticBudgetRefusal, reuse: ReuseVerdict) {
        let mut capture = Some(self);
        while let Some(current) = capture {
            {
                let mut observed = current.observed.lock().unwrap_or_else(|poisoned| {
                    current.observed.clear_poison();
                    poisoned.into_inner()
                });
                observed.0.get_or_insert(refusal);
                observed.1.join_in(reuse);
            }
            capture = current.parent.as_deref();
        }
    }

    fn observed(&self) -> (Option<SemanticBudgetRefusal>, ReuseVerdict) {
        *self.observed.lock().unwrap_or_else(|poisoned| {
            self.observed.clear_poison();
            poisoned.into_inner()
        })
    }
}

/// Run `build` and judge its value by the semantic-ledger refusals recorded
/// while it ran, on this thread and in work it hands out with its carried
/// context. Each refusal forwards the ambient cause recorded at that moment;
/// later resident pressure cannot reclassify it. Use this at a capture whose computation charges a
/// `SemanticBudget` directly rather than through a [`SemanticRequest`].
pub fn judge_semantic_refusals<T>(
    build: impl FnOnce() -> T,
) -> (Judged<T>, Option<SemanticBudgetRefusal>) {
    use brokk_bifrost_core::analyzer::carried_context;
    let capture = Arc::new(SemanticRefusalCapture {
        observed: Mutex::default(),
        parent: carried_context::refusal_observer(),
    });
    let value = {
        let _scope = carried_context::push_refusal_observer(Arc::clone(&capture));
        build()
    };
    let (refusal, reuse) = capture.observed();
    (Judged { value, reuse }, refusal)
}

#[derive(Debug)]
struct SemanticBudgetScope;

/// Lightweight identity for one logical semantic-budget scope.
///
/// Unlike [`SemanticBudgetScopeSnapshot`], this token deliberately retains no
/// charged-artifact set. Long-lived optimizations can therefore validate
/// scope continuity without pinning copy-on-write accounting state.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct SemanticBudgetScopeIdentity {
    scope: Arc<SemanticBudgetScope>,
}

/// Artifact censuses already paid within one logical semantic-budget scope.
///
/// Scalar work alone is not a complete scope snapshot: a later cache hit in the same
/// scope must know which immutable artifact censuses the scope already paid so
/// it can charge only the repeat-lookup work. The snapshot is opaque because it
/// is accounting identity, not an artifact cache or a public result identity.
#[derive(Debug, Clone)]
pub struct SemanticBudgetScopeSnapshot {
    refusal_origins: Arc<Mutex<SemanticRefusalOrigins>>,
    admitted_artifacts: Arc<ResidentArtifacts>,
    scope: Arc<SemanticBudgetScope>,
    charged_artifacts: Arc<HashSet<StableDigest>>,
    shared_summary_expansion_limit: Option<usize>,
    lowered: Arc<Mutex<HashSet<StableDigest>>>,
    /// The request's execution byte budget, carried so child ledgers of this
    /// scope reserve construction memory from the same request.
    execution_memory: Option<Arc<ExecutionMemoryBudget>>,
    shared_artifact_construction: bool,
}

#[derive(Debug)]
pub struct SemanticBudgetCharge {
    resident: SemanticWork,
    resident_artifacts: Arc<ResidentArtifacts>,
    resident_owners: Arc<ResidentOwners>,
    raw_memo_fills: Arc<HashSet<u64>>,
    // Memo receipt identities re-anchored to allocations held in this region.
    reanchored_owners: Arc<HashMap<usize, usize>>,
    reacquired: Arc<Vec<MemoDependencyGuard>>,
    scope: Arc<SemanticBudgetScope>,
    work: SemanticWork,
    performed: SemanticWork,
    resident_peak: SemanticWork,
    /// The most rows the child itself held at once, apart from any it inherited.
    resident_transient_peak: SemanticWork,
    used_inherited_components: Arc<HashMap<usize, ResidentComponent>>,
    /// Whether the child was granted room beside its parent's holders, so its
    /// peak must fit on top of the parent's balance when the charge is applied.
    resident_coexists: bool,
    root_work_peak: SemanticWork,
    charged_artifacts: Arc<HashSet<StableDigest>>,
    construction_receipt: Arc<ArtifactConstructionReceipt>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidSemanticBudget {
    dimension: SemanticBudgetDimension,
}

impl InvalidSemanticBudget {
    pub const fn dimension(self) -> SemanticBudgetDimension {
        self.dimension
    }
}

impl fmt::Display for InvalidSemanticBudget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "semantic budget limit `{}` must be positive",
            self.dimension.public_lane().label()
        )
    }
}

impl std::error::Error for InvalidSemanticBudget {}

fn summary_expansion_count(work: SemanticWork) -> usize {
    work.call_sites
        .saturating_add(work.memory_locations)
        .saturating_add(work.captures)
}

impl SemanticBudget {
    pub fn new(limits: SemanticWork) -> Result<Self, InvalidSemanticBudget> {
        for dimension in SemanticBudgetDimension::ALL {
            if limits.get(dimension) == 0 {
                return Err(InvalidSemanticBudget { dimension });
            }
        }
        Ok(Self {
            ledger: BudgetLedger::new(limits, SemanticWork::default()),
            window_open: false,
            window_default_limits: None,
            cumulative: SemanticWork::default(),
            performed: SemanticWork::default(),
            root_work: SemanticWork::default(),
            root_work_peak: SemanticWork::default(),
            replay_observers: Vec::new(),
            lowering_work: None,
            admission_peak: None,
            resident_peak: SemanticWork::default(),
            own: ResidentInterval::independent(),
            resident_artifacts: Arc::default(),
            resident_owners: Arc::default(),
            raw_memo_fills: Arc::default(),
            reanchored_owners: Arc::default(),
            reacquired: Arc::default(),
            inherited_artifacts: Arc::default(),
            scope: Arc::new(SemanticBudgetScope),
            charged_artifacts: Arc::new(HashSet::new()),
            shared_summary_expansion_limit: None,
            refusals: Arc::default(),
            refusal_origins: Arc::default(),
            unit_resident_lane: false,
            speculative: false,
            construction_receipt: PersistentConstructionReceipt::default(),
            deferred_receipt: PersistentConstructionReceipt::default(),
            lowered: Arc::default(),
            execution_memory: None,
            shared_artifact_construction: false,
            lowering_memory: Some(Arc::new(Mutex::new(LoweringMemory::default()))),
        })
    }

    /// Attach the request's execution byte budget. CFG builders built from
    /// this budget (or its clones) reserve their construction memory from it,
    /// and one lowering's finished parts reservations and construction peak
    /// accumulate in a shared handle that publication releases after the
    /// retention charge. Returns the budget for chaining.
    pub fn with_execution_memory(self, budget: Arc<ExecutionMemoryBudget>) -> Self {
        self.attach_execution_memory(budget, false)
    }

    pub fn with_shared_artifact_execution_memory(self, budget: Arc<ExecutionMemoryBudget>) -> Self {
        self.attach_execution_memory(budget, true)
    }

    fn attach_execution_memory(
        mut self,
        budget: Arc<ExecutionMemoryBudget>,
        shared_artifact_construction: bool,
    ) -> Self {
        if let Some(existing) = &self.execution_memory {
            assert!(
                Arc::ptr_eq(existing, &budget),
                "re-attaching a different execution memory budget strands held reservations"
            );
            assert_eq!(
                self.shared_artifact_construction, shared_artifact_construction,
                "cannot change a live construction accounting domain"
            );
            return self;
        }
        let lowering = self
            .lowering_memory
            .as_ref()
            .expect("every semantic budget has lowering memory");
        {
            let lowering = lowering.lock().expect("lowering memory poisoned");
            assert_eq!(lowering.live, 0, "attach execution memory before lowering");
        }
        // Clones without an execution budget may still be used by a separate
        // producer. Attaching this clone must not change their admission.
        self.lowering_memory = Some(Arc::new(Mutex::new(LoweringMemory::for_execution(
            Some(&budget),
            shared_artifact_construction,
        ))));
        self.execution_memory = Some(budget);
        self.shared_artifact_construction = shared_artifact_construction;
        self
    }

    /// The request's execution byte budget, when attached.
    pub fn execution_memory(&self) -> Option<&Arc<ExecutionMemoryBudget>> {
        self.execution_memory.as_ref()
    }

    pub fn is_construction_receipt_unproven_since(
        &self,
        snapshot: &SemanticBudgetReplaySnapshot,
    ) -> bool {
        snapshot
            .construction_peak
            .as_ref()
            .is_some_and(|peak| peak.is_receipt_unproven())
            || snapshot
                .owner
                .lock()
                .expect("memo dependency receipt poisoned")
                .construction_receipt
                .unproven
    }

    pub fn construction_receipt_since(
        &self,
        snapshot: &SemanticBudgetReplaySnapshot,
    ) -> Arc<ArtifactConstructionReceipt> {
        let touches = snapshot
            .owner
            .lock()
            .expect("memo dependency receipt poisoned");
        let mut builder = ArtifactConstructionReceiptBuilder::default();
        if let Some(peak) = &snapshot.construction_peak {
            builder.merge(&peak.finalize_construction_receipt(), 0);
        }
        builder.merge(&touches.construction_receipt.finish(), 0);
        builder.finish()
    }

    pub fn construction_receipt(&self) -> Arc<ArtifactConstructionReceipt> {
        self.construction_receipt.finish()
    }

    pub fn observe_consumed_artifact(&mut self, artifact: &Arc<SemanticArtifact>) {
        self.record_artifact_peak(
            *artifact.construction_peak_key().as_bytes(),
            artifact.construction_peak(),
        );
        if crate::analyzer::semantic::leases::artifact_resident_refused(artifact) {
            self.mark_unproven_logical_artifact_peak();
        }
    }

    fn record_artifact_peak(&mut self, key: [u8; 32], peak: u64) {
        if peak == 0 {
            return;
        }
        let entry = ArtifactReceiptEntry {
            key_fingerprint: key,
            construction_peak: peak,
            live_offset_bytes: 0,
        };
        if self.speculative {
            self.deferred_receipt.record(entry);
            return;
        }
        self.construction_receipt.record(entry);
        for observer in &self.replay_observers {
            if let Some(owner) = observer.owner.upgrade() {
                owner
                    .lock()
                    .expect("memo dependency receipt poisoned")
                    .construction_receipt
                    .record(entry);
            }
        }
        if let Some(memory) = self.execution_memory() {
            memory.record_scoped_artifact_peak(key, peak);
        }
    }

    pub fn record_construction_receipt(&mut self, receipt: &Arc<ArtifactConstructionReceipt>) {
        if receipt.is_empty() {
            return;
        }
        if self.speculative {
            self.deferred_receipt.merge_receipt(receipt);
            return;
        }
        self.construction_receipt.merge_receipt(receipt);
        for observer in &self.replay_observers {
            if let Some(owner) = observer.owner.upgrade() {
                owner
                    .lock()
                    .expect("memo dependency receipt poisoned")
                    .construction_receipt
                    .merge(receipt, 0);
            }
        }
        if let Some(memory) = self.execution_memory() {
            memory.record_scoped_construction_receipt(receipt);
        }
    }

    pub fn mark_unproven_logical_artifact_peak(&mut self) {
        if self.speculative {
            self.deferred_receipt.mark_unproven();
            return;
        }
        self.construction_receipt.mark_unproven();
        for observer in &self.replay_observers {
            if let Some(owner) = observer.owner.upgrade() {
                owner
                    .lock()
                    .expect("memo dependency receipt poisoned")
                    .construction_receipt
                    .unproven = true;
            }
        }
        if let Some(memory) = self.execution_memory() {
            memory.mark_scoped_replay_peak_unproven();
        }
    }

    /// Reserve a pre-builder or overlapping construction phase against the
    /// same budget and peak as this artifact's builders.
    #[doc(hidden)]
    pub fn construction_reservation(&self) -> ArtifactConstructionReservation {
        ArtifactConstructionReservation {
            reservation: super::construction_memory::ConstructionReservation::tracked(
                self.execution_memory(),
                self.lowering_memory().cloned(),
            ),
        }
    }

    /// Count a resident construction's canonical bytes without admitting its
    /// already-owned backing to the live execution budget a second time.
    #[doc(hidden)]
    pub fn construction_tracker_only_reservation(&self) -> ArtifactConstructionReservation {
        ArtifactConstructionReservation {
            reservation: super::construction_memory::ConstructionReservation::tracked(
                None,
                self.lowering_memory().cloned(),
            ),
        }
    }

    /// Observe a preparation's relative high-water mark independently of
    /// earlier construction, while preserving the outer accumulator.
    #[doc(hidden)]
    pub fn construction_peak_scope(&self) -> Result<ConstructionPeakScope, MemoryBudgetExceeded> {
        let lowering = Arc::clone(
            self.lowering_memory()
                .expect("every semantic budget has lowering memory"),
        );
        let baseline = lowering.lock().expect("lowering memory poisoned").live;
        let mut bookkeeping = self.construction_reservation();
        let bytes =
            brokk_bifrost_core::allocation_size::conservative_heap_bytes(std::mem::size_of::<
                ConstructionPeakEntry,
            >());
        bookkeeping.reserve(bytes)?;
        let id = {
            let mut state = lowering.lock().expect("lowering memory poisoned");
            let id = state.next_peak_scope;
            state.next_peak_scope =
                state
                    .next_peak_scope
                    .checked_add(1)
                    .ok_or(MemoryBudgetExceeded {
                        scope:
                            brokk_bifrost_core::execution_memory_budget::MemoryBudgetScope::Request,
                        attempted_bytes: usize::MAX,
                        live_bytes: state.live,
                        capacity_bytes: usize::MAX,
                    })?;
            let initial_peak = state.live.saturating_sub(baseline);
            let next = state.peak_scopes.take();
            state.peak_scopes = Some(Box::new(ConstructionPeakEntry {
                id,
                baseline,
                peak: initial_peak,
                next,
            }));
            id
        };
        Ok(ConstructionPeakScope {
            lowering,
            id,
            baseline,
            bookkeeping,
            active: true,
        })
    }

    /// Release only this producer's finished parts on every abandoned path.
    #[doc(hidden)]
    pub fn construction_scope(&self) -> ArtifactConstructionScope {
        let lowering = Arc::clone(
            self.lowering_memory()
                .expect("every semantic budget has lowering memory"),
        );
        let baseline = lowering
            .lock()
            .expect("lowering memory poisoned")
            .held_parts_bytes();
        ArtifactConstructionScope {
            lowering,
            baseline,
            execution: self.execution_memory().cloned(),
        }
    }

    /// Keep a staged row ledger on the same construction accumulator and
    /// execution budget as the producer whose parts it will validate.
    pub(crate) fn share_construction_from(&mut self, source: &Self) {
        if let (Some(current), Some(incoming)) = (&self.lowering_memory, &source.lowering_memory) {
            if Arc::ptr_eq(current, incoming) {
                return;
            }
            assert_eq!(
                current.lock().expect("lowering memory poisoned").live,
                0,
                "cannot replace live construction reservations"
            );
        }
        self.execution_memory = source.execution_memory.clone();
        self.shared_artifact_construction = source.shared_artifact_construction;
        self.lowering_memory = source.lowering_memory.clone();
    }

    /// Transfer a pre-decode admission into this lowering's publication guard.
    #[doc(hidden)]
    pub fn adopt_decode_reservation(
        &self,
        reservation: brokk_bifrost_core::execution_memory_budget::MemoryReservation,
    ) -> Result<(), MemoryBudgetExceeded> {
        let mut lowering = self
            .lowering_memory
            .as_ref()
            .expect("every semantic budget has lowering memory")
            .lock()
            .expect("lowering memory poisoned");
        assert_eq!(
            lowering.held_parts_bytes(),
            0,
            "a decode has one publication guard"
        );
        let bytes = reservation.bytes();
        lowering.add_live(bytes).inspect_err(|failure| {
            // dual-write: failure
            brokk_bifrost_core::analyzer::carried_context::mark_budget_refusal();
            debug_assert_eq!(
                failure.reuse_verdict(),
                ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
            );
        })?;
        lowering.parts =
            super::construction_memory::ConstructionReservation::from_admitted(reservation);
        Ok(())
    }

    /// Replace only the completed item's census. A producer may have attached
    /// additional rows after finishing its builder. Admit any shortfall without
    /// holding the tracker lock, then transfer it like other builder charges.
    pub(crate) fn settle_procedure_parts(
        &self,
        baseline: usize,
        weight: usize,
    ) -> Result<(), MemoryBudgetExceeded> {
        let mut lowering = self
            .lowering_memory()
            .expect("every semantic budget has lowering memory")
            .lock()
            .expect("lowering memory poisoned");
        let census = lowering
            .held_parts_bytes()
            .checked_sub(baseline)
            .expect("a procedure preserves earlier parts");
        if weight <= census {
            return lowering.resize_parts_since(baseline, weight);
        }
        drop(lowering);
        let mut extra = self.construction_reservation();
        extra.reserve(weight - census)?;
        extra.hand_over(self);
        Ok(())
    }

    /// The SQLite decode guard already includes the recorded cold peak.
    /// If a newly computed validation bound exceeds it, grow that guard in
    /// place instead of adding a second charge for the same allocations.
    pub(crate) fn ensure_decode_reservation(
        &self,
        bytes: usize,
    ) -> Result<(), MemoryBudgetExceeded> {
        let mut lowering = self
            .lowering_memory()
            .expect("every semantic budget has lowering memory")
            .lock()
            .expect("lowering memory poisoned");
        let target = lowering.held_parts_bytes().max(bytes);
        lowering.resize_parts(target).inspect_err(|failure| {
            // dual-write: failure
            brokk_bifrost_core::analyzer::carried_context::mark_budget_refusal();
            debug_assert_eq!(
                failure.reuse_verdict(),
                ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
            );
        })
    }

    /// Release decode admission when publication returned without an artifact.
    #[doc(hidden)]
    pub fn release_decode_reservation(&self) {
        let mut lowering = self
            .lowering_memory
            .as_ref()
            .expect("every semantic budget has lowering memory")
            .lock()
            .expect("lowering memory poisoned");
        lowering.release_parts();
        lowering.parts = super::construction_memory::ConstructionReservation::new(
            self.execution_memory(),
            self.shared_artifact_construction,
        );
    }

    /// The shared lowering-memory accumulator, on every budget. Clones share it.
    #[doc(hidden)]
    pub fn lowering_memory(&self) -> Option<&Arc<Mutex<LoweringMemory>>> {
        self.lowering_memory.as_ref()
    }

    /// Share one cap across call-site, memory-location, and capture rows.
    #[doc(hidden)]
    pub fn with_shared_summary_expansion_limit(mut self, limit: usize) -> Self {
        assert!(limit > 0, "shared summary expansion limit must be positive");
        self.shared_summary_expansion_limit = Some(limit);
        self
    }

    pub fn uniform(limit: usize) -> Result<Self, InvalidSemanticBudget> {
        Self::new(SemanticWork::uniform(limit))
    }

    pub const fn limits(&self) -> SemanticWork {
        self.ledger.limits()
    }

    /// Open a window in which charged artifacts may expand row grants.
    pub fn start_artifact_window(&mut self, _file: &ProjectFile) {
        assert!(!self.window_open);
        self.window_open = true;
        self.window_default_limits = Some(self.ledger.limits());
    }

    /// Artifact rows are grant-neutral while a file window is open.
    fn grant_artifact_rows(&mut self, work: SemanticWork) {
        if !self.window_open {
            return;
        }
        let defaults = self.ledger.limits();
        let limits = SemanticWork {
            procedures: defaults.procedures.saturating_add(work.procedures),
            blocks: defaults.blocks.saturating_add(work.blocks),
            program_points: defaults.program_points.saturating_add(work.program_points),
            values: defaults.values.saturating_add(work.values),
            allocations: defaults.allocations.saturating_add(work.allocations),
            call_sites: defaults.call_sites.saturating_add(work.call_sites),
            memory_locations: defaults
                .memory_locations
                .saturating_add(work.memory_locations),
            captures: defaults.captures.saturating_add(work.captures),
            source_mappings: defaults
                .source_mappings
                .saturating_add(work.source_mappings),
            evidence: defaults.evidence.saturating_add(work.evidence),
            gaps: defaults.gaps.saturating_add(work.gaps),
            events: defaults.events.saturating_add(work.events),
            control_edges: defaults.control_edges.saturating_add(work.control_edges),
            ..defaults
        };
        self.ledger = self.ledger.with_limits(limits);
    }

    pub fn release_artifact_window(&mut self) {
        if let Some(defaults) = self.window_default_limits.take() {
            self.ledger = self.ledger.with_limits(defaults);
        }
        self.window_open = false;
    }

    pub const fn used(&self) -> SemanticWork {
        self.cumulative
    }

    /// Cumulative performed work, excluding resident holds that only move an
    /// already-counted census into a later region's ledger.
    pub const fn performed(&self) -> SemanticWork {
        self.performed
    }

    /// Live admissions, excluding references owned only by materialization caches.
    pub fn resident(&self) -> SemanticWork {
        self.retire_expired_reacquisitions();
        let mut used = self.ledger.used();
        used = used.saturating_sub(self.resident_artifacts.expired_census());
        for (source, work) in self.resident_owners.values() {
            if source.strong_count() == 0 {
                used = used.saturating_sub(*work);
            }
        }
        used
    }

    /// What the resident balance is made of, without changing it. The
    /// balance equals the three parts below: rows no registered holder owns
    /// (scratch that was never closed, or rows of a returned value its caller
    /// keeps), the census of artifacts a consumer still holds, and the census
    /// of live cache or source owners.
    pub fn resident_census(&self) -> ResidentCensus {
        self.retire_expired_reacquisitions();
        let live_artifacts = self.resident_artifacts.live_total();
        let mut live_owners = SemanticWork::default();
        for (owner, work) in self.resident_owners.values() {
            if owner.strong_count() > 0 {
                live_owners = live_owners.conservative_add(*work);
            }
        }
        ResidentCensus {
            balance: self.resident(),
            unowned: self.raw_resident(),
            live_artifacts,
            live_owners,
        }
    }

    pub const fn resident_peak(&self) -> SemanticWork {
        self.resident_peak
    }

    /// Release a closed file/root window without refunding performed work.
    pub fn release_resident(&mut self) {
        let used = SemanticWork::default();
        self.ledger = self.ledger.with_used(used);
        self.resident_artifacts = Arc::default();
        self.resident_owners = Arc::default();
        self.raw_memo_fills = Arc::default();
        self.reanchored_owners = Arc::default();
        self.reacquired = Arc::default();
        self.inherited_artifacts = Arc::default();
        // Nothing inherited is left to count on.
        self.own.base = SemanticWork::default();
        for observer in &mut self.replay_observers {
            observer.resident.base = SemanticWork::default();
        }
    }

    /// A returned root releases resolver sessions and other transient rows,
    /// while the owning file and live root/window consumers stay admitted.
    pub fn release_transient_residency(&mut self) {
        self.reconcile_residency();
        let retained = self.resident_artifacts.total();
        let retained = self
            .resident_owners
            .values()
            .fold(retained, |sum, (_, work)| sum.conservative_add(*work));
        self.ledger = self.ledger.with_used(retained);
        self.raw_memo_fills = Arc::default();
    }

    /// A closed query window refunds only allocations it did not promote
    /// into the caller's bounded lease continuation.
    pub fn release_unleased_artifacts(&mut self, leases: &SemanticArtifactLeaseChild) {
        self.reconcile_residency();
        let used = self.ledger.used();
        let unleased: Vec<_> = self
            .resident_artifacts
            .iter()
            .filter_map(|(key, (allocation, _))| {
                (!allocation
                    .upgrade()
                    .is_some_and(|artifact| leases.contains_exact(&artifact)))
                .then_some(*key)
            })
            .collect();
        let mut retired = RetiredComponents::default();
        for key in unleased {
            retired.append(
                Arc::make_mut(&mut self.resident_artifacts)
                    .remove(&key)
                    .expect("entry exists"),
            );
        }
        let refunded_artifacts = retired.census;
        assert!(
            SemanticBudgetDimension::ALL
                .iter()
                .all(|dimension| { refunded_artifacts.get(*dimension) <= used.get(*dimension) })
        );
        // Prepared sessions and cached results have their own holders. A
        // pooled source has no active session token after return, so its
        // admission is refunded independently of pool occupancy.
        self.ledger = self
            .ledger
            .with_used(used.saturating_sub(refunded_artifacts));
        self.note_retired_artifact_components(&retired.components);
        self.refund_artifact_grants(refunded_artifacts);
    }

    /// Refund exactly one tracked artifact allocation that no holder will keep,
    /// for example a re-acquired artifact rejected because its source moved.
    pub fn release_artifact_allocation(&mut self, artifact: &Arc<SemanticArtifact>) {
        self.reconcile_residency();
        let key = (artifact.key().fingerprint(), Arc::as_ptr(artifact) as usize);
        let Some(retired) = Arc::make_mut(&mut self.resident_artifacts).remove(&key) else {
            return;
        };
        let work = retired.census;
        let used = self.ledger.used();
        assert!(
            SemanticBudgetDimension::ALL
                .iter()
                .all(|dimension| work.get(*dimension) <= used.get(*dimension))
        );
        self.ledger = self.ledger.with_used(used.saturating_sub(work));
        self.note_retired_artifact_components(&retired.components);
        self.refund_artifact_grants(work);
    }

    /// Associate admitted census with its allocation without pinning it.
    #[doc(hidden)]
    pub fn track_resident_artifact(&mut self, artifact: &Arc<SemanticArtifact>) {
        if self
            .resident_artifacts
            .contains_key(&(artifact.key().fingerprint(), Arc::as_ptr(artifact) as usize))
        {
            return;
        }
        let resident = ResidentArtifact::new(artifact);
        self.record_inherited_components(&resident);
        Arc::make_mut(&mut self.resident_artifacts).insert(
            (artifact.key().fingerprint(), Arc::as_ptr(artifact) as usize),
            (resident, artifact.work()),
        );
    }

    /// Admit and register one holder against the same reconciled component set.
    #[track_caller]
    fn admit_tracked_holder(
        &mut self,
        key: ResidentArtifactKey,
        artifact: ResidentArtifact,
        full_work: SemanticWork,
        pre_admitted: SemanticWork,
        kind: TrackedArtifactAdmission,
    ) -> Result<(), SemanticBudgetExceeded> {
        let mut staged = self.clone();
        let holders: Vec<_> = staged
            .resident_artifacts
            .values()
            .filter_map(|(owner, _)| owner.consumer())
            .collect();
        let pinned: HashSet<_> = holders
            .iter()
            .map(|holder| Arc::as_ptr(holder) as usize)
            .collect();
        staged.reconcile_residency_with(|owner| {
            pinned.contains(&(owner.allocation.as_ptr() as usize))
        });
        let marginal = staged.resident_artifacts.marginal(&artifact);
        assert!(
            SemanticBudgetDimension::ALL
                .iter()
                .all(|dimension| pre_admitted.get(*dimension) <= marginal.get(*dimension))
        );
        let work = marginal.saturating_sub(pre_admitted);
        if matches!(kind, TrackedArtifactAdmission::MemoDependency) {
            staged.check_admission_without_recording(work)?;
        }
        staged.grant_artifact_rows(work);
        staged.require_room(work)?;
        staged.charge_resident_checked(work)?;
        if matches!(kind, TrackedArtifactAdmission::Performed) {
            staged.cumulative = staged.cumulative.saturating_add(work);
            staged.performed = staged.performed.saturating_add(work);
        }
        if matches!(
            kind,
            TrackedArtifactAdmission::Performed | TrackedArtifactAdmission::Resident
        ) {
            staged.record_inherited_components(&artifact);
        }
        // Commit before registering: replacing `self` drops its share of the
        // registry, so the insertion below copies it only when a snapshot
        // still holds it. Registration cannot fail.
        *self = staged;
        Arc::make_mut(&mut self.resident_artifacts).insert(key, (artifact, full_work));
        drop(holders);
        Ok(())
    }

    pub(crate) fn admit_guarded_base(
        &mut self,
        base: &Arc<crate::analyzer::semantic::ir::ArtifactBase>,
        extra: SemanticWork,
    ) -> Result<(), SemanticBudgetExceeded> {
        self.reconcile_residency();
        let key = Arc::as_ptr(base) as usize;
        let work = if self.resident_artifacts.has_component(key) {
            extra
        } else {
            extra.conservative_add(base.base_work())
        };
        self.admit_artifact_rows(work)
    }

    pub(crate) fn admit_projection_base(
        &mut self,
        base: &Arc<SemanticArtifact>,
        extra: SemanticWork,
    ) -> Result<(), SemanticBudgetExceeded> {
        self.reconcile_residency();
        let holder = ResidentArtifact::new(base);
        self.admit_artifact_rows(extra.conservative_add(self.resident_artifacts.marginal(&holder)))
    }

    /// Release a caller's own explicit temporary or replaceable admission.
    /// Memo-fill raw rows are released by their enclosing scratch or region
    /// scope, not by passing their census here.
    pub fn release_admission(&mut self, work: SemanticWork) {
        if work == SemanticWork::default() {
            return;
        }
        self.reconcile_residency();
        let mut used = self.ledger.used();
        assert!(
            SemanticBudgetDimension::ALL
                .iter()
                .all(|dimension| work.get(*dimension) <= used.get(*dimension))
        );
        used = used.saturating_sub(work);
        self.ledger = self.ledger.with_used(used);
    }

    /// Run a derivation whose unowned admissions are scratch. Keep performed
    /// work, peaks and separately owned artifacts, and refund scratch on both
    /// success and error before the caller admits the returned value's census.
    pub fn with_temporary_admissions<T>(&mut self, derive: impl FnOnce(&mut Self) -> T) -> T {
        let mark = self.scratch_mark();
        let result = derive(self);
        self.release_scratch_since(&mark);
        result
    }

    /// Remember the admissions that no registered holder owns, so a stretch of
    /// code that leaves nothing behind but scratch can refund exactly its own.
    /// Use this where the stretch has early exits that a closure cannot span;
    /// otherwise use [`Self::with_temporary_admissions`].
    pub fn scratch_mark(&self) -> ScratchMark {
        ScratchMark {
            resident: self.raw_resident(),
            raw_memo_fills: Arc::clone(&self.raw_memo_fills),
        }
    }

    /// Refund the unowned admissions made since `mark`. Performed work,
    /// cumulative counters, peaks and the census of registered holders stay.
    pub fn release_scratch_since(&mut self, mark: &ScratchMark) {
        let scratch = self.raw_resident().saturating_sub(mark.resident);
        self.release_admission(scratch);
        self.raw_memo_fills = Arc::clone(&mark.raw_memo_fills);
    }

    /// Bind retained prepared source to the session that owns it. Weak tokens
    /// follow the active session, not handoffs into the prepared-dispatch cache.
    #[track_caller]
    #[doc(hidden)]
    pub fn admit_source<T: Send + Sync + 'static>(
        &mut self,
        owner: &Arc<T>,
        bytes: usize,
    ) -> Result<(), SemanticBudgetExceeded> {
        let Some(work) = self.pending_source_admission(owner, bytes) else {
            return Ok(());
        };
        self.admit(work)?;
        self.record_source_owner(owner, work);
        Ok(())
    }

    /// Hold a source snapshot whose read and parse are charged as work
    /// separately. The hold advances residency and cumulative telemetry, but
    /// not the performed read/hash/parse lane.
    #[track_caller]
    #[doc(hidden)]
    pub fn hold_source<T: Send + Sync + 'static>(
        &mut self,
        owner: &Arc<T>,
        bytes: usize,
    ) -> Result<(), SemanticBudgetExceeded> {
        let Some(work) = self.pending_source_admission(owner, bytes) else {
            return Ok(());
        };
        self.admit_held(work)?;
        self.record_source_owner(owner, work);
        Ok(())
    }

    /// Re-admit a retained source snapshot into a new region's resident ledger.
    ///
    /// The snapshot was read and parsed once. A later region re-enters it into
    /// its own finite resident allowance, which is another admission for
    /// cumulative telemetry, but another read did not happen, so the transfer
    /// must not advance the performed read/hash/parse lane.
    #[track_caller]
    #[doc(hidden)]
    pub fn readmit_source<T: Send + Sync + 'static>(
        &mut self,
        owner: &Arc<T>,
        bytes: usize,
    ) -> Result<(), SemanticBudgetExceeded> {
        let Some(work) = self.pending_source_admission(owner, bytes) else {
            return Ok(());
        };
        self.admit_held(work)?;
        self.record_source_owner(owner, work);
        Ok(())
    }

    fn pending_source_admission<T: Send + Sync + 'static>(
        &self,
        owner: &Arc<T>,
        bytes: usize,
    ) -> Option<SemanticWork> {
        let key = Arc::as_ptr(owner) as usize;
        if self
            .resident_owners
            .get(&key)
            .is_some_and(|(owner, _)| owner.strong_count() > 0)
        {
            self.touch_owner(key);
            return None;
        }
        Some(SemanticWork {
            source_bytes: bytes,
            ..SemanticWork::default()
        })
    }

    /// Attach the exact source acquisition address after the normal admission.
    #[doc(hidden)]
    pub fn record_source_reacquisition<T: Send + Sync + 'static>(
        &mut self,
        owner: &Arc<T>,
        key: MemoSourceDependency,
    ) {
        if let Some((receipt, _)) =
            Arc::make_mut(&mut self.resident_owners).get_mut(&(Arc::as_ptr(owner) as usize))
        {
            receipt.dependency = Some(MemoOwnerDependency::Source(key));
        }
    }

    /// Attach the exact projection contents to an already-admitted owner.
    #[doc(hidden)]
    pub fn record_payload_projection_reacquisition<T: Send + Sync + 'static>(
        &mut self,
        owner: &Arc<T>,
        procedure: crate::analyzer::semantic::DurableProcedureKey,
        digest: StableDigest,
        artifacts: impl Into<Arc<Vec<Weak<SemanticArtifact>>>>,
        arenas: impl Into<Arc<Vec<Weak<crate::analyzer::semantic::OracleRelationArena>>>>,
        provenance: impl Into<Arc<Vec<StableDigest>>>,
    ) {
        if let Some((receipt, _)) =
            Arc::make_mut(&mut self.resident_owners).get_mut(&(Arc::as_ptr(owner) as usize))
        {
            receipt.dependency = Some(MemoOwnerDependency::PayloadProjection {
                procedure,
                digest,
                artifacts: artifacts.into(),
                arenas: arenas.into(),
                provenance: provenance.into(),
            });
        }
    }

    fn record_source_owner<T: Send + Sync + 'static>(
        &mut self,
        owner: &Arc<T>,
        work: SemanticWork,
    ) {
        let key = Arc::as_ptr(owner) as usize;
        Arc::make_mut(&mut self.resident_owners).insert(key, (weak_resident_owner(owner), work));
    }

    fn retire_expired_reacquisitions(&self) {
        for guard in self.reacquired.iter() {
            guard.retain_while_provider_lives();
        }
    }

    fn reconcile_residency(&mut self) {
        self.reconcile_residency_with(|owner| owner.has_consumer());
    }

    fn reconcile_residency_with(&mut self, mut is_live: impl FnMut(&ResidentArtifact) -> bool) {
        // A prepared source stops coexisting with the region when its cold
        // provider drops the sessions. Retire the real allocation before the
        // ordinary weak registry computes its refund.
        Arc::make_mut(&mut self.reacquired).retain(|guard| guard.retain_while_provider_lives());
        // Consumer state can change when another policy takes a cached artifact.
        // Decide retention and refund together: a second observation could keep
        // an artifact whose census the first observation already refunded.
        let mut resident = self.ledger.used();
        let mut expired_owners = Vec::new();
        refund_expired_residents_noting(
            Arc::make_mut(&mut self.resident_owners),
            &mut resident,
            |owner| owner.strong_count() > 0,
            |key, census| expired_owners.push((*key, *census)),
        );
        self.prune_reanchored_owners();
        let expired_keys: Vec<_> = self
            .resident_artifacts
            .iter()
            .filter_map(|(key, (owner, _))| (!is_live(owner)).then_some(*key))
            .collect();
        let mut refunded_artifacts = SemanticWork::default();
        let mut retired_components = Vec::new();
        for key in expired_keys {
            let retired = Arc::make_mut(&mut self.resident_artifacts)
                .remove(&key)
                .expect("entry exists");
            resident = resident.saturating_sub(retired.census);
            refunded_artifacts = refunded_artifacts.conservative_add(retired.census);
            retired_components.extend(retired.components);
        }
        self.ledger = self.ledger.with_used(resident);
        // Rows an interval inherited are no longer there to count on.
        for (key, census) in &expired_owners {
            self.own.owner_expired(key, *census);
            for observer in &mut self.replay_observers {
                observer.resident.owner_expired(key, *census);
            }
        }
        self.note_retired_artifact_components(&retired_components);
        self.refund_artifact_grants(refunded_artifacts);
    }

    fn note_retired_artifact_components(&mut self, retired: &[ResidentComponent]) {
        for component in retired {
            self.own
                .artifact_component_expired(component.key(), component.census);
            for observer in &mut self.replay_observers {
                observer
                    .resident
                    .artifact_component_expired(component.key(), component.census);
            }
        }
    }

    fn prune_reanchored_owners(&mut self) {
        let live = |resident_owners: &ResidentOwners, target: &usize| {
            resident_owners
                .get(target)
                .is_some_and(|(owner, _)| owner.strong_count() > 0)
        };
        // Keep the map shared with speculative copies unless a target died.
        if self.reanchored_owners.is_empty()
            || self
                .reanchored_owners
                .values()
                .all(|target| live(&self.resident_owners, target))
        {
            return;
        }
        Arc::make_mut(&mut self.reanchored_owners)
            .retain(|_, target| live(&self.resident_owners, target));
    }

    fn refund_artifact_grants(&mut self, work: SemanticWork) {
        if self.window_open {
            let defaults = self
                .window_default_limits
                .expect("open window has defaults");
            let limits = self
                .ledger
                .limits()
                .saturating_sub(work)
                .component_max(defaults);
            self.ledger = self.ledger.with_limits(limits);
        }
    }

    pub fn remaining(&self) -> SemanticWork {
        self.limits().saturating_sub(self.resident())
    }

    /// Check one atomic charge without mutating this budget.
    pub fn refusal_origins(&self) -> SemanticRefusalOrigins {
        *self.refusal_origins.lock().expect("refusal origins lock")
    }

    fn note_refusal_origin(&self, origin: SemanticRefusalOrigin) {
        let mut origins = self.refusal_origins.lock().expect("refusal origins lock");
        if origin == SemanticRefusalOrigin::UnitResident && self.unit_resident_lane {
            origins.resident = true;
        } else {
            origins.other = true;
        }
    }

    pub fn refusal_count(&self) -> usize {
        self.refusal_state().count()
    }

    /// The refusals observed so far. A request built with
    /// [`SemanticRequest::observing_refusals_since`] treats a refusal before
    /// this mark as another unit's, not its own.
    pub fn refusal_mark(&self) -> SemanticBudgetRefusalMark {
        SemanticBudgetRefusalMark {
            refusals: Arc::clone(&self.refusals),
            base: self.refusal_count(),
        }
    }

    /// Refusals recorded since `mark`; all of this budget's refusals when the
    /// mark belongs to another logical budget.
    pub fn refusals_since(&self, mark: &SemanticBudgetRefusalMark) -> usize {
        let count = self.refusal_count();
        if Arc::ptr_eq(&self.refusals, &mark.refusals) {
            count.saturating_sub(mark.base)
        } else {
            count
        }
    }

    /// Record a bounded proof's deadline as a budget stop without inventing
    /// retained rows. The first refusal remains the request's stop cause.
    #[doc(hidden)]
    #[track_caller]
    pub fn note_external_stop(&self, dimension: SemanticBudgetDimension) {
        let limit = match dimension {
            SemanticBudgetDimension::SourceBytes => self.limits().source_bytes,
            SemanticBudgetDimension::NestedEntries => self.limits().nested_entries,
            _ => unreachable!("only bounded source and structured proof scans use this stop"),
        };
        let exceeded = SemanticBudgetExceeded::new(dimension, limit, limit.saturating_add(1));
        self.note_refusal_origin(SemanticRefusalOrigin::Other);
        self.record_refusal(exceeded, std::panic::Location::caller());
    }

    /// Record a refused provider admission with the evidence its bounded read
    /// actually established. Successful probes do not enter the resident ledger.
    #[doc(hidden)]
    #[track_caller]
    pub fn note_admission_refusal(&self, exceeded: SemanticBudgetExceeded) {
        assert_eq!(exceeded.dimension(), SemanticBudgetDimension::SourceBytes);
        assert!(exceeded.attempted() > exceeded.limit());
        self.note_refusal_origin(SemanticRefusalOrigin::UnitResident);
        self.record_refusal(exceeded, std::panic::Location::caller());
    }

    /// Observe one lowering body, including staging clones that are discarded.
    /// Cost: one small Arc/Mutex and two shared registry references per opted
    /// body; each admission inspects those existing registries under one lock.
    /// Receipt storage is constant, and ordinary callers opt into nothing.
    #[doc(hidden)]
    pub fn with_admission_peak<R>(
        &self,
        run: impl FnOnce(&Self) -> R,
    ) -> (R, SemanticAdmissionPeak) {
        assert!(
            self.admission_peak.is_none(),
            "nested demand admission capture"
        );
        let capture = Arc::new(Mutex::new(AdmissionPeakCapture {
            baseline: self.resident(),
            owners: self.resident_owners.clone(),
            artifacts: self.resident_artifacts.clone(),
            receipt: SemanticAdmissionPeak {
                replayable: true,
                ..Default::default()
            },
        }));
        let tracked = Self {
            admission_peak: Some(capture.clone()),
            ..self.clone()
        };
        let result = run(&tracked);
        let receipt = capture.lock().expect("admission peak capture").receipt;
        (result, receipt)
    }

    #[track_caller]
    pub fn check_admission(&self, work: SemanticWork) -> Result<(), SemanticBudgetExceeded> {
        let site = std::panic::Location::caller();
        if let Some(capture) = &self.admission_peak {
            let requested = self.resident().conservative_add(work);
            let mut capture = capture.lock().expect("admission peak capture");
            if capture
                .owners
                .values()
                .any(|(owner, _)| owner.strong_count() == 0)
                || capture
                    .artifacts
                    .values()
                    .any(|(artifact, _)| !artifact.has_consumer())
            {
                // A relative baseline cannot lend credit that expired. The
                // consumer must execute the bounded cold body instead.
                capture.receipt.replayable = false;
            }
            capture.receipt.required = capture
                .receipt
                .required
                .component_max(requested.saturating_sub(capture.baseline));
            capture.receipt.checks = capture.receipt.checks.saturating_add(1);
        }
        self.check_admission_without_recording(work)
            .inspect_err(|exceeded| {
                self.record_refusal(*exceeded, site);
            })
    }

    /// Every refusing path records one complete transition. Emit attribution
    /// after releasing the lock; it must not run callbacks under this mutex.
    fn record_refusal(
        &self,
        exceeded: SemanticBudgetExceeded,
        site: &'static std::panic::Location<'static>,
    ) -> SemanticBudgetRefusal {
        let refusal = SemanticBudgetRefusal { exceeded, site };
        {
            let mut state = self.refusal_state_guard();
            *state = match *state {
                SemanticBudgetRefusalState::NotRefused => SemanticBudgetRefusalState::Refused {
                    first: refusal,
                    count: 1,
                },
                SemanticBudgetRefusalState::Refused { first, count } => {
                    SemanticBudgetRefusalState::Refused {
                        first,
                        count: count
                            .checked_add(1)
                            .expect("semantic refusal count overflow"),
                    }
                }
            };
        }
        if self.speculative {
            return refusal;
        }
        let refused = BudgetRefused::record::<SemanticWork>();
        if let Some(capture) = brokk_bifrost_core::analyzer::carried_context::refusal_observer::<
            SemanticRefusalCapture,
        >() {
            capture.record(refusal, refused.reuse_verdict());
        }
        refusal
    }

    fn refusal_state_guard(&self) -> std::sync::MutexGuard<'_, SemanticBudgetRefusalState> {
        self.refusals.lock().unwrap_or_else(|poisoned| {
            // Each transition assigns a complete Copy value. An interrupted
            // transition therefore leaves valid state, which can be recovered.
            self.refusals.clear_poison();
            poisoned.into_inner()
        })
    }

    /// Probe optional retained metadata without recording a refusal or its origin.
    pub fn admission_fits(&self, work: SemanticWork) -> bool {
        self.ledger
            .with_used(self.resident())
            .check_without_recording(work)
            .is_ok()
            && self.shared_summary_expansion_limit.is_none_or(|limit| {
                summary_expansion_count(self.resident())
                    .saturating_add(summary_expansion_count(work))
                    <= limit
            })
    }

    fn check_admission_without_recording(
        &self,
        work: SemanticWork,
    ) -> Result<(), SemanticBudgetExceeded> {
        self.ledger
            .with_used(self.resident())
            .check_without_recording(work)
            .map_err(|error| {
                self.note_refusal_origin(SemanticRefusalOrigin::UnitResident);
                SemanticBudgetExceeded::from(error)
            })?;
        let Some(limit) = self.shared_summary_expansion_limit else {
            return Ok(());
        };
        let attempted =
            summary_expansion_count(self.resident()).saturating_add(summary_expansion_count(work));
        if attempted <= limit {
            return Ok(());
        }
        let dimension = if work.call_sites > 0 {
            SemanticBudgetDimension::CallSites
        } else if work.memory_locations > 0 {
            SemanticBudgetDimension::MemoryLocations
        } else {
            assert!(work.captures > 0, "summary expansion charge is non-empty");
            SemanticBudgetDimension::Captures
        };
        self.note_refusal_origin(SemanticRefusalOrigin::Other);
        Err(SemanticBudgetExceeded::new(dimension, limit, attempted))
    }

    /// Admit retained rows or source; a failed admission leaves the budget unchanged
    /// apart from recording the first refusal and its caller.
    ///
    /// The resident ledger is the only part that can refuse. Performed work
    /// also advances the cumulative counters.
    #[track_caller]
    pub fn admit(&mut self, work: SemanticWork) -> Result<(), SemanticBudgetExceeded> {
        self.admit_held(work)?;
        self.performed = self.performed.saturating_add(work);
        Ok(())
    }

    /// Charge a complete artifact census and its matching window grant together.
    pub fn admit_artifact_rows(
        &mut self,
        work: SemanticWork,
    ) -> Result<(), SemanticBudgetExceeded> {
        let mut staged = self.clone();
        staged.grant_artifact_rows(work);
        staged.admit(work)?;
        *self = staged;
        Ok(())
    }

    /// Admit a census that is held but not performed: a source snapshot is
    /// retained for later calls, and its read and parse are charged as work
    /// where they happen. Holding it is cumulative telemetry, not another
    /// read.
    #[track_caller]
    fn admit_held(&mut self, work: SemanticWork) -> Result<(), SemanticBudgetExceeded> {
        self.admit_resident(work)?;
        self.cumulative = self.cumulative.saturating_add(work);
        Ok(())
    }

    /// Admit a resident census without advancing cumulative performed-work
    /// telemetry.
    ///
    /// A census that moves between ledgers was already counted where it was
    /// first admitted, and a repeat lookup of a paid identity holds its
    /// allocation until the consumer releases it. This charges the receiving
    /// ledger's residency so its finite bounds still hold, and leaves the
    /// cumulative counters alone.
    #[track_caller]
    fn admit_resident(&mut self, work: SemanticWork) -> Result<(), SemanticBudgetExceeded> {
        self.require_room(work)?;
        self.reconcile_residency();
        self.charge_resident_checked(work)
    }

    #[track_caller]
    fn charge_resident_checked(
        &mut self,
        work: SemanticWork,
    ) -> Result<(), SemanticBudgetExceeded> {
        let site = std::panic::Location::caller();
        self.ledger
            .charge_without_recording(work)
            .map_err(|shortfall| {
                self.note_refusal_origin(SemanticRefusalOrigin::UnitResident);
                let exceeded = SemanticBudgetExceeded::from(shortfall);
                self.record_refusal(exceeded, site);
                exceeded
            })?;
        let used = self.ledger.used();
        self.resident_peak = self.resident_peak.component_max(used);
        self.observe_resident(used);
        Ok(())
    }

    /// Refuse, and remember the refusing code, when `work` would not fit the
    /// resident balance. Nothing is admitted.
    #[track_caller]
    fn require_room(&self, work: SemanticWork) -> Result<(), SemanticBudgetExceeded> {
        self.check_admission(work)
    }

    /// Record the highest resident balance every open measurement interval saw,
    /// so a replay can later check the peak a computation needed, not only the
    /// rows it kept.
    fn observe_resident(&mut self, used: SemanticWork) {
        self.own.observe(used);
        for observer in &mut self.replay_observers {
            observer.resident.observe(used);
        }
    }

    /// Record performed work as telemetry. Only retained admissions can refuse.
    pub fn charge_work(&mut self, work: SemanticWork) {
        self.root_work = self.root_work.saturating_add(work);
        self.cumulative = self.cumulative.saturating_add(work);
        self.performed = self.performed.saturating_add(work);
        self.root_work_peak = self.root_work_peak.component_max(self.root_work);
        self.observe_root_work();
    }

    /// Record performed work that is not part of a solver root, such as
    /// preparing source before an artifact cache lookup.
    #[doc(hidden)]
    pub fn record_performed_work(&mut self, work: SemanticWork) {
        self.cumulative = self.cumulative.saturating_add(work);
        self.performed = self.performed.saturating_add(work);
    }

    pub const fn root_work_peak(&self) -> SemanticWork {
        self.root_work_peak
    }

    /// Record actual lowering traversal independently of publication rollback.
    /// Builder checks still use value ledgers; this recorder records performed
    /// steps only, never speculative census checks on staging copies.
    #[doc(hidden)]
    pub fn start_lowering_work(&mut self) {
        self.lowering_work = Some(Arc::new(Mutex::new(SemanticWork::default())));
    }

    #[doc(hidden)]
    pub fn note_lowering_work(&self, work: SemanticWork) {
        if let Some(recorded) = &self.lowering_work {
            let mut recorded = recorded.lock().expect("lowering work recorder");
            *recorded = recorded.conservative_add(work);
        }
    }

    #[doc(hidden)]
    pub fn finish_lowering_work(&mut self) {
        if let Some(recorded) = self.lowering_work.take() {
            let work = *recorded.lock().expect("lowering work recorder");
            self.charge_work(work);
        }
    }

    /// A fresh resident ledger for one Output unit of a batch, under this
    /// ledger's limits and logical scope.
    ///
    /// The ledger shares the paid artifact identities (so a repeat touch of an
    /// artifact is charged as a lookup in work) but inherits no live artifact
    /// credit: an artifact the unit touches is admitted into its own balance
    /// whether or not an earlier unit, or a cache that still pins it, already
    /// holds it. What a unit is charged therefore depends on the rows it holds
    /// itself, not on how many units ran before it. It has its own refusal
    /// count and first refusal. Fold it back with [`Self::absorb_unit`].
    pub fn unit_ledger(&self) -> Self {
        let mut unit = Self::new_child(self.limits(), &self.scope_snapshot());
        unit.refusal_origins = Arc::default();
        unit.unit_resident_lane = true;
        unit.resident_artifacts = Arc::default();
        unit.inherited_artifacts = Arc::default();
        unit.shared_summary_expansion_limit = self.shared_summary_expansion_limit;
        unit
    }

    /// Fold a finished unit ledger into this one: cumulative and performed
    /// work, the largest work and resident peaks, and the paid artifact
    /// identities. A unit's resident rows die with the unit, so none are
    /// imported, and its refusals stay its own.
    pub fn absorb_unit(&mut self, unit: Self) {
        assert!(
            Arc::ptr_eq(&self.scope, &unit.scope),
            "unit belongs to this semantic scope"
        );
        self.cumulative = self.cumulative.saturating_add(unit.cumulative);
        self.performed = self.performed.saturating_add(unit.performed);
        self.root_work_peak = self.root_work_peak.component_max(unit.root_work_peak);
        self.resident_peak = self.resident_peak.component_max(unit.resident_peak);
        self.observe_completed_root(unit.root_work_peak);
        if !Arc::ptr_eq(&self.charged_artifacts, &unit.charged_artifacts) {
            Arc::make_mut(&mut self.charged_artifacts)
                .extend(unit.charged_artifacts.iter().copied());
        }
    }

    /// Replay a stored unit product the way a fresh unit leaves this ledger: on
    /// an empty unit ledger, which must have room for the unit's peak, with only
    /// its work and peaks folded in. Whether it fits depends on the product and
    /// the limits alone.
    pub fn replay_unit(
        &mut self,
        replay: SemanticBudgetReplay,
    ) -> Result<(), SemanticBudgetExceeded> {
        let mut unit = self.unit_ledger();
        unit.replay_product(replay)?;
        self.absorb_unit(unit);
        Ok(())
    }

    /// Whether [`Self::replay_unit`] would succeed, without changing anything.
    pub fn replay_unit_fits(&self, replay: SemanticBudgetReplay) -> bool {
        self.unit_ledger().replay_product_fits(replay)
    }

    pub fn replay_snapshot(&mut self) -> SemanticBudgetReplaySnapshot {
        #[cfg(any(test, feature = "test-support"))]
        REPLAY_SNAPSHOT_TEST_COUNTS.with(|counts| {
            let (snapshots, copies) = counts.get();
            let owners_copy =
                !self.resident_owners.is_empty() && Arc::strong_count(&self.resident_owners) > 1;
            let artifacts_copy = !self.resident_artifacts.is_empty()
                && Arc::strong_count(&self.resident_artifacts) > 1;
            counts.set((
                snapshots + 1,
                copies + usize::from(owners_copy) + usize::from(artifacts_copy),
            ));
        });
        self.replay_observers
            .retain(|observer| observer.owner.strong_count() > 0);
        self.reconcile_residency();
        let owner = Arc::new(Mutex::new(MemoDependencyTouches::default()));
        let resident = ResidentInterval::beginning(
            self.ledger.used(),
            &self.resident_owners,
            &self.resident_artifacts,
            false,
        );
        self.replay_observers.push(ReplayObserver {
            owner: Arc::downgrade(&owner),
            base: self.root_work,
            peak: SemanticWork::default(),
            resident,
        });
        SemanticBudgetReplaySnapshot {
            construction_peak: if self.speculative {
                None
            } else {
                self.execution_memory
                    .as_ref()
                    .map(|memory| memory.begin_scope_peak())
            },
            owner,
            cumulative: self.used(),
            performed: self.performed,
            artifacts: Arc::clone(&self.resident_artifacts),
            owners: Arc::clone(&self.resident_owners),
            raw_resident: self.raw_resident(),
        }
    }

    /// Test-only counts of replay snapshots and nonempty registry copies caused
    /// by their initial reconciliation, scoped to the calling thread.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn replay_snapshot_test_counts(reset: bool) -> (usize, usize) {
        REPLAY_SNAPSHOT_TEST_COUNTS.with(|counts| {
            let result = counts.get();
            if reset {
                counts.set((0, 0));
            }
            result
        })
    }

    /// Capture the cold fill's live dependencies and its scratch bound.
    /// The returned holder pays its own census through the ordinary replay.
    pub fn memo_admission_since<T: Send + Sync + 'static>(
        &self,
        before: &SemanticBudgetReplaySnapshot,
        returned_holder: &Arc<T>,
    ) -> SemanticMemoAdmission {
        self.retire_expired_reacquisitions();
        let touched = before
            .owner
            .lock()
            .expect("memo dependency receipt poisoned");
        let holder_key = Arc::as_ptr(returned_holder) as usize;
        let owners: ResidentOwners = self
            .resident_owners
            .iter()
            .filter(|(key, (owner, _))| {
                **key != holder_key
                    && (!before.owners.contains_key(key) || touched.owners.contains(key))
                    && owner.strong_count() > 0
            })
            .map(|(key, value)| (*key, value.clone()))
            .collect();
        let mut artifacts = ResidentArtifacts::default();
        artifacts.extend(
            self.resident_artifacts
                .iter()
                .filter(|(key, (artifact, _))| {
                    (!before.artifacts.contains_key(key) || touched.artifacts.contains(key))
                        && artifact.has_consumer()
                })
                .map(|(key, value)| (*key, value.clone())),
        );
        // Borrowed dependencies are carried by inherited_components; this
        // registry is only iterated for its artifact descriptors during replay.
        // An inherited dependency that expired inside the interval was part
        // of the cold fill too. Its census was excluded from the interval's
        // baseline-relative peak; conservatively restore it as transient room.
        let mut transient_peak = self.replay_since(before).resident_peak;
        for (key, (_, census)) in before.owners.iter() {
            if touched.owners.contains(key)
                && !owners.contains_key(key)
                && *key != Arc::as_ptr(returned_holder) as usize
            {
                transient_peak = transient_peak.conservative_add(*census);
            }
        }
        let mut missing_components = HashSet::new();
        for (key, (artifact, _)) in before.artifacts.iter() {
            if touched.artifacts.contains(key) && !artifacts.contains_key(key) {
                for component in &artifact.components {
                    if !artifacts.components.contains_key(&component.key())
                        && missing_components.insert(component.key())
                    {
                        transient_peak = transient_peak.conservative_add(component.census);
                    }
                }
            }
        }
        let acquired_owners = owners
            .keys()
            .filter(|key| !before.owners.contains_key(key))
            .copied()
            .collect();
        let acquired_artifacts: HashSet<_> = artifacts
            .keys()
            .filter(|key| !before.artifacts.contains_key(key))
            .copied()
            .collect();
        // Released inherited components already restored to the scalar peak
        // must not also enter the missing-component replay check.
        let inherited_components = touched
            .inherited_components
            .iter()
            .filter(|(key, _)| !missing_components.contains(key))
            .map(|(key, component)| (*key, component.clone()))
            .collect();
        SemanticMemoAdmission {
            acquired_owners,
            acquired_artifacts,
            owners,
            artifacts,
            inherited_components,
            transient_peak,
            construction_receipt: {
                let mut builder = ArtifactConstructionReceiptBuilder::default();
                if let Some(peak) = &before.construction_peak {
                    builder.merge(&peak.finalize_construction_receipt(), 0);
                }
                builder.merge(&touched.construction_receipt.finish(), 0);
                builder.finish()
            },
        }
    }

    /// Capture work, dependencies and unregistered rows left by a memo fill.
    pub fn capture_memo_fill(&self, before: &SemanticBudgetReplaySnapshot) -> SemanticMemoFill {
        let mut work = self.replay_since(before);
        work.retained = self.raw_resident().saturating_sub(before.raw_resident);
        work.resident_peak = SemanticWork::default();
        SemanticMemoFill {
            id: NEXT_MEMO_FILL_ID
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
                .expect("memo fill identity exhausted"),
            admission: self.memo_admission_since(before, &Arc::new(())),
            work,
        }
    }

    /// Record a cold fill whose raw rows are already in this ledger.
    #[doc(hidden)]
    pub fn mark_memo_fill(&mut self, fill: &SemanticMemoFill) {
        if fill.work.retained != SemanticWork::default() {
            Arc::make_mut(&mut self.raw_memo_fills).insert(fill.id);
        }
    }

    /// A private copy for an admission that may be rejected. Everything a
    /// failed admission writes to state shared with this budget (the refusal
    /// state and origins) goes to the copy, and it emits no refusal
    /// observation, so a miss leaves no trace. Hand the shared state back with
    /// [`Self::commit_probe`] only when the probe is accepted.
    pub fn speculative(&self) -> Self {
        Self {
            ledger: self.ledger.clone(),
            window_open: self.window_open,
            window_default_limits: self.window_default_limits,
            cumulative: self.cumulative,
            performed: self.performed,
            root_work: self.root_work,
            root_work_peak: self.root_work_peak,
            replay_observers: self.replay_observers.clone(),
            lowering_work: self.lowering_work.clone(),
            admission_peak: self.admission_peak.clone(),
            resident_peak: self.resident_peak,
            own: self.own.clone(),
            resident_artifacts: Arc::clone(&self.resident_artifacts),
            resident_owners: Arc::clone(&self.resident_owners),
            raw_memo_fills: Arc::clone(&self.raw_memo_fills),
            reanchored_owners: Arc::clone(&self.reanchored_owners),
            reacquired: Arc::clone(&self.reacquired),
            inherited_artifacts: Arc::clone(&self.inherited_artifacts),
            scope: Arc::clone(&self.scope),
            charged_artifacts: Arc::clone(&self.charged_artifacts),
            shared_summary_expansion_limit: self.shared_summary_expansion_limit,
            refusals: Arc::default(),
            refusal_origins: Arc::default(),
            unit_resident_lane: self.unit_resident_lane,
            speculative: true,
            construction_receipt: self.construction_receipt.clone(),
            deferred_receipt: PersistentConstructionReceipt::default(),
            lowered: Arc::clone(&self.lowered),
            execution_memory: self.execution_memory.clone(),
            shared_artifact_construction: self.shared_artifact_construction,
            lowering_memory: self.lowering_memory.clone(),
        }
    }

    /// Accept a probe made by [`Self::speculative`]: take its budget and keep
    /// this budget's own shared refusal state.
    pub fn commit_probe(&mut self, probe: Self) {
        let deferred = (!self.speculative && !probe.deferred_receipt.is_empty())
            .then(|| probe.deferred_receipt.finish());
        let receipt = std::mem::take(&mut self.construction_receipt);
        let mut deferred_receipt = std::mem::take(&mut self.deferred_receipt);
        if self.speculative {
            deferred_receipt.merge_persistent(&probe.deferred_receipt);
        }
        *self = Self {
            refusals: Arc::clone(&self.refusals),
            refusal_origins: Arc::clone(&self.refusal_origins),
            speculative: self.speculative,
            construction_receipt: receipt,
            deferred_receipt,
            ..probe
        };
        if let Some(deferred) = deferred {
            self.record_construction_receipt(&deferred);
        }
    }

    /// Restore a fill transactionally. A rejected probe is a cache miss, not a
    /// stop, and every step is fallible: another policy can pin a cached
    /// artifact between the dependency admission and the replay, which changes
    /// the resident balance the replay lands on.
    #[track_caller]
    pub fn replay_memo_fill_with(
        &mut self,
        fill: &SemanticMemoFill,
        reacquirer: Option<&dyn MemoDependencyReacquirer>,
    ) -> Result<(), SemanticMemoAdmissionMiss> {
        self.stage_memo_fill_with(fill, reacquirer)?.commit();
        Ok(())
    }

    /// Stage a memo fill until the caller has completed its own hit checks.
    /// Dropping the guard leaves the caller's ledger and dependency observers
    /// unchanged; committing it publishes both together.
    #[doc(hidden)]
    #[track_caller]
    pub fn stage_memo_fill_with<'budget, 'fill>(
        &'budget mut self,
        fill: &'fill SemanticMemoFill,
        reacquirer: Option<&dyn MemoDependencyReacquirer>,
    ) -> Result<StagedSemanticMemoFill<'budget, 'fill>, SemanticMemoAdmissionMiss> {
        let mut staged = self.speculative();
        let already_paid = staged.raw_memo_fills.contains(&fill.id);
        let peak = if already_paid {
            SemanticWork::default()
        } else {
            fill.admission.transient_peak
        };
        let touched_owners = staged.admit_memo_hit_untouched(&fill.admission, reacquirer, peak)?;
        #[cfg(test)]
        run_memo_hit_hook();
        // A paid fill's rows and work are already in this balance; the repeat
        // lookup admits its dependencies and replays nothing else.
        if !already_paid {
            staged
                .replay_continuation(fill.work)
                .map_err(SemanticMemoAdmissionMiss::Residency)?;
        }
        Ok(StagedSemanticMemoFill {
            target: self,
            staged,
            admission: &fill.admission,
            touched_owners,
            newly_paid: (!already_paid).then_some(fill),
        })
    }

    /// Speculative hit admission. A miss must recompute without recording a
    /// refusal: only that cold path can establish that the answer is incomplete.
    /// The caller evicts a rejected entry before recomputing, so cache-only
    /// holders cannot inflate the cold fill's balance. Live dependencies are
    /// restored transactionally; expired dependencies can use the active provider.
    /// Restoration imports residency only. The caller's replay owns cumulative
    /// work telemetry; this probe must not count the dependency's work again.
    #[track_caller]
    pub fn admit_memo_hit(
        &mut self,
        admission: &SemanticMemoAdmission,
    ) -> Result<(), SemanticMemoAdmissionMiss> {
        self.admit_memo_hit_with(admission, None)
    }

    /// Admit with the active provider's exact dependency acquisition paths.
    #[track_caller]
    pub fn admit_memo_hit_with(
        &mut self,
        admission: &SemanticMemoAdmission,
        reacquirer: Option<&dyn MemoDependencyReacquirer>,
    ) -> Result<(), SemanticMemoAdmissionMiss> {
        let touched_owners =
            self.admit_memo_hit_untouched(admission, reacquirer, admission.transient_peak)?;
        self.touch_memo_dependencies(admission, &touched_owners);
        Ok(())
    }

    /// Admit a hit's dependencies without telling the open measurement
    /// intervals, so a caller that can still reject the hit touches them only
    /// once it commits.
    #[track_caller]
    fn admit_memo_hit_untouched(
        &mut self,
        admission: &SemanticMemoAdmission,
        reacquirer: Option<&dyn MemoDependencyReacquirer>,
        transient_peak: SemanticWork,
    ) -> Result<Vec<usize>, SemanticMemoAdmissionMiss> {
        let site = std::panic::Location::caller();
        let mut probe = self.speculative();
        // Pin live consumers before reconciliation, and keep them pinned until
        // all marginal admissions and registrations have completed.
        let mut artifact_holders: Vec<_> = probe
            .resident_artifacts
            .values()
            .filter_map(|(owner, _)| owner.consumer())
            .collect();
        let pinned: HashSet<_> = artifact_holders
            .iter()
            .map(|artifact| Arc::as_ptr(artifact) as usize)
            .collect();
        probe.reconcile_residency_with(|owner| {
            pinned.contains(&(owner.allocation.as_ptr() as usize))
        });
        let mut acquired_owners = Vec::new();
        let mut acquired_artifacts = Vec::new();
        let mut reanchored_owners = Vec::new();
        let mut touched_owners = Vec::new();
        for (key, (owner, census)) in &admission.owners {
            if probe.resident_owners.contains_key(key) {
                touched_owners.push(*key);
                continue;
            }
            if let Some(target) = probe.reanchored_owners.get(key).copied() {
                if probe
                    .resident_owners
                    .get(&target)
                    .is_some_and(|(live, held)| {
                        held == census
                            && live.strong_count() > 0
                            && match (&owner.dependency, &live.dependency) {
                                (
                                    Some(MemoOwnerDependency::Source(expected)),
                                    Some(MemoOwnerDependency::Source(actual)),
                                ) => expected == actual,
                                (Some(expected), Some(actual)) => expected.same_projection(actual),
                                _ => false,
                            }
                    })
                {
                    touched_owners.push(target);
                    continue;
                }
                Arc::make_mut(&mut probe.reanchored_owners).remove(key);
            }
            let mut owner = owner.clone();
            let mut resident_key = *key;
            if owner.upgrade().is_none() {
                let dependency = owner
                    .dependency
                    .as_ref()
                    .ok_or(SemanticMemoAdmissionMiss::MissingDependency)?;
                let guard = reacquirer.ok_or(SemanticMemoAdmissionMiss::MissingDependency)?;
                let guard = match dependency {
                    MemoOwnerDependency::Source(source) => match source.acquisition {
                        MemoSourceAcquisition::Admit => {
                            guard.admit_source(source, probe.limits().source_bytes)
                        }
                        MemoSourceAcquisition::Hold => {
                            guard.hold_source(source, probe.limits().source_bytes)
                        }
                        MemoSourceAcquisition::Readmit => {
                            guard.readmit_source(source, probe.limits().source_bytes)
                        }
                    },
                    MemoOwnerDependency::PayloadProjection {
                        procedure,
                        artifacts,
                        ..
                    } => guard.resident_payload_projection(
                        procedure,
                        artifacts
                            .first()
                            .ok_or(SemanticMemoAdmissionMiss::MissingDependency)?,
                    ),
                }
                .map_err(|_| SemanticMemoAdmissionMiss::MissingDependency)?;
                if guard.census != *census {
                    return Err(SemanticMemoAdmissionMiss::MissingDependency);
                }
                let allocation = guard
                    .allocation()
                    .ok_or(SemanticMemoAdmissionMiss::MissingDependency)?;
                resident_key = Arc::as_ptr(&allocation).cast::<()>() as usize;
                if probe
                    .resident_owners
                    .get(&resident_key)
                    .is_some_and(|(_, held)| held != census)
                {
                    return Err(SemanticMemoAdmissionMiss::MissingDependency);
                }
                let already_resident = probe
                    .resident_owners
                    .get(&resident_key)
                    .is_some_and(|(_, held)| held == census);
                if matches!(dependency, MemoOwnerDependency::PayloadProjection { .. })
                    && (!already_resident
                        || !probe
                            .resident_owners
                            .get(&resident_key)
                            .and_then(|(receipt, _)| receipt.dependency.as_ref())
                            .is_some_and(|resident| dependency.same_projection(resident)))
                {
                    return Err(SemanticMemoAdmissionMiss::MissingDependency);
                }
                if resident_key != *key {
                    reanchored_owners.push((*key, resident_key));
                }
                if already_resident {
                    touched_owners.push(resident_key);
                    continue;
                }
                owner.allocation = Arc::downgrade(&allocation);
                probe.pin_reacquired(guard);
            }
            touched_owners.push(resident_key);
            if admission.acquired_owners.contains(key) {
                acquired_owners.push((resident_key, owner.clone(), *census));
                continue;
            }
            probe
                .check_admission_without_recording(*census)
                .map_err(SemanticMemoAdmissionMiss::Residency)?;
            probe
                .admit_resident(*census)
                .map_err(SemanticMemoAdmissionMiss::Residency)?;
            Arc::make_mut(&mut probe.resident_owners)
                .insert(resident_key, (owner.clone(), *census));
        }
        for (key, (artifact, census)) in &admission.artifacts {
            if probe.resident_artifacts.contains_key(key) {
                continue;
            }
            // The cold ledger also holds a weak registry entry. Restore it
            // only while a real consumer keeps the allocation resident. A
            // cache-only allocation needs cold acquisition to own its lifetime.
            let mut artifact = artifact.clone();
            if let Some(holder) = artifact.consumer() {
                artifact_holders.push(holder);
            } else {
                let live = reacquirer
                    .ok_or(SemanticMemoAdmissionMiss::MissingDependency)?
                    .artifact(&artifact.key, &artifact.capabilities)
                    .map_err(|_| SemanticMemoAdmissionMiss::MissingDependency)?;
                if live.key() != &artifact.key
                    || live.capabilities() != &artifact.capabilities
                    || live.work() != *census
                {
                    return Err(SemanticMemoAdmissionMiss::MissingDependency);
                }
                artifact = ResidentArtifact::new(&live);
                probe.pin_reacquired(MemoDependencyGuard::new(live, *census, None));
            }
            if admission.acquired_artifacts.contains(key) {
                acquired_artifacts.push((*key, artifact.clone(), *census));
                continue;
            }
            probe
                .admit_tracked_holder(
                    *key,
                    artifact,
                    *census,
                    SemanticWork::default(),
                    TrackedArtifactAdmission::MemoDependency,
                )
                .map_err(SemanticMemoAdmissionMiss::Residency)?;
        }
        let missing_inherited = admission.inherited_components.iter().fold(
            SemanticWork::default(),
            |sum, (key, component)| {
                if probe.resident_artifacts.has_component(*key) {
                    sum
                } else {
                    sum.conservative_add(component.census)
                }
            },
        );
        let transient_peak = transient_peak.conservative_add(missing_inherited);
        probe
            .check_admission_without_recording(transient_peak)
            .map_err(|exceeded| {
                brokk_bifrost_core::profiling::note_with(|| {
                    format!("semantic.memo_hit[{}].residency_miss", site)
                });
                SemanticMemoAdmissionMiss::Residency(exceeded)
            })?;
        let high = probe.ledger.used().conservative_add(transient_peak);
        for (key, owner, census) in acquired_owners {
            probe
                .admit_resident(census)
                .map_err(SemanticMemoAdmissionMiss::Residency)?;
            Arc::make_mut(&mut probe.resident_owners).insert(key, (owner, census));
        }
        for (key, artifact, census) in acquired_artifacts {
            probe
                .admit_tracked_holder(
                    key,
                    artifact,
                    census,
                    SemanticWork::default(),
                    TrackedArtifactAdmission::MemoAcquired,
                )
                .map_err(SemanticMemoAdmissionMiss::Residency)?;
        }
        // Admissions reconcile residency before registering their new owner.
        // Publish associations only after all target registrations are in place.
        if !reanchored_owners.is_empty() {
            Arc::make_mut(&mut probe.reanchored_owners).extend(reanchored_owners);
        }
        brokk_bifrost_core::profiling::note_with(|| {
            format!("semantic.memo_hit[{}].admitted", site)
        });
        self.commit_probe(probe);
        self.resident_peak = self.resident_peak.component_max(high);
        self.observe_resident(high);
        #[cfg(test)]
        run_memo_hit_hook();
        Ok(touched_owners)
    }

    fn touch_memo_dependencies(
        &mut self,
        admission: &SemanticMemoAdmission,
        touched_owners: &[usize],
    ) {
        self.record_construction_receipt(&admission.construction_receipt);
        for key in touched_owners {
            self.touch_owner(*key);
        }
        for key in admission.artifacts.keys() {
            if let Some(components) = self
                .resident_artifacts
                .get(key)
                .map(|(artifact, _)| artifact.components.clone())
            {
                self.record_components(&components);
                self.own.record_components(&components);
            }
            if !self.touch_artifact(*key)
                && let Some((artifact, _)) = admission.artifacts.get(key)
            {
                self.record_artifact_peak(
                    artifact.construction_peak_key,
                    artifact.construction_peak,
                );
            }
        }
        self.record_components(admission.inherited_components.values());
        self.own
            .record_components(admission.inherited_components.values());
    }

    fn pin_reacquired(&mut self, guard: MemoDependencyGuard) {
        if !self
            .reacquired
            .iter()
            .any(|existing| Arc::ptr_eq(&existing.allocation, &guard.allocation))
        {
            Arc::make_mut(&mut self.reacquired).push(guard);
        }
    }

    fn raw_resident(&self) -> SemanticWork {
        // The raw balance and registry describe the same admissions. Remove
        // every registered census once, without polling mutable consumer state.
        let mut raw = self.ledger.used();
        raw = raw.saturating_sub(self.resident_artifacts.total());
        for (_, census) in self.resident_owners.values() {
            raw = raw.saturating_sub(*census);
        }
        raw
    }

    /// Bind already-admitted result rows to the cache entry that now holds
    /// them. Artifact and source identities retain their own exact weak owners.
    pub fn bind_replay_holder<T: Send + Sync + 'static>(
        &mut self,
        owner: &Arc<T>,
        before: &SemanticBudgetReplaySnapshot,
    ) -> SemanticWork {
        let census = self.raw_resident().saturating_sub(before.raw_resident);
        let key = Arc::as_ptr(owner) as usize;
        if let Some((_, retained)) = Arc::make_mut(&mut self.resident_owners).get_mut(&key) {
            *retained = retained.conservative_add(census);
        } else {
            self.track_replay_holder(owner, census);
        }
        census
    }

    /// The descriptor to replay for a cached derivation that `owner` holds.
    ///
    /// Call `admit_memo_hit` first to check the cold fill's transient room
    /// and dependencies. This descriptor then imports work and admits only
    /// returned rows; it does not repeat that peak check. An already-resident
    /// holder retains no additional rows. Returns whether the holder was
    /// already resident, so the caller registers it only once. Independent
    /// policy products use their full replay descriptor instead.
    pub fn replay_for_holder<T: Send + Sync + 'static>(
        &self,
        owner: &Arc<T>,
        mut replay: SemanticBudgetReplay,
    ) -> (SemanticBudgetReplay, bool) {
        let already_held = self.has_replay_holder(owner);
        replay.resident_peak = SemanticWork::default();
        if already_held {
            replay.retained = SemanticWork::default();
        }
        (replay, already_held)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn memo_touch_counts_for_test(&self) -> Vec<(usize, usize)> {
        self.replay_observers
            .iter()
            .filter_map(|observer| observer.owner.upgrade())
            .map(|owner| {
                let owner = owner.lock().expect("memo dependency receipt poisoned");
                (owner.owners.len(), owner.artifacts.len())
            })
            .collect()
    }

    /// Isolate shared dependency receipts until a speculative replay commits.
    pub fn isolate_memo_touches(&mut self) -> MemoTouchTransaction {
        let mut transaction = MemoTouchTransaction(Vec::new());
        for observer in &mut self.replay_observers {
            let local = Arc::new(Mutex::new(MemoDependencyTouches::default()));
            transaction.0.push(MemoTouchBranch {
                original: observer.owner.clone(),
                local: Arc::clone(&local),
            });
            observer.owner = Arc::downgrade(&local);
        }
        transaction
    }

    /// Publish only after the caller has revalidated its selected inputs.
    pub fn commit_memo_touches(&mut self, transaction: MemoTouchTransaction) {
        for MemoTouchBranch { original, local } in transaction.0 {
            if let Some(owner) = original.upgrade() {
                let local = local.lock().expect("memo dependency receipt poisoned");
                let mut owner = owner.lock().expect("memo dependency receipt poisoned");
                if !local.construction_receipt.is_empty() {
                    owner
                        .construction_receipt
                        .merge(&local.construction_receipt.finish(), 0);
                }
                owner.owners.extend(&local.owners);
                owner.artifacts.extend(&local.artifacts);
                owner
                    .inherited_components
                    .extend(local.inherited_components.clone());
            }
            for observer in &mut self.replay_observers {
                if observer.owner.ptr_eq(&Arc::downgrade(&local)) {
                    observer.owner = original.clone();
                }
            }
        }
    }

    fn touch_owner(&self, key: usize) {
        for observer in &self.replay_observers {
            if let Some(owner) = observer.owner.upgrade() {
                owner
                    .lock()
                    .expect("memo dependency receipt poisoned")
                    .owners
                    .insert(key);
            }
        }
    }

    fn touch_artifact(&mut self, key: (StableDigest, usize)) -> bool {
        for observer in &self.replay_observers {
            if let Some(owner) = observer.owner.upgrade() {
                owner
                    .lock()
                    .expect("memo dependency receipt poisoned")
                    .artifacts
                    .insert(key);
            }
        }
        let artifact = self
            .resident_artifacts
            .get(&key)
            .or_else(|| self.inherited_artifacts.get(&key))
            .map(|(artifact, _)| artifact.clone());
        if let Some(artifact) = artifact {
            self.record_artifact_peak(artifact.construction_peak_key, artifact.construction_peak);
            if artifact.resident_refused
                || artifact.upgrade().is_some_and(|live| {
                    crate::analyzer::semantic::leases::artifact_resident_refused(&live)
                })
            {
                self.mark_unproven_logical_artifact_peak();
            }
            true
        } else {
            false
        }
    }

    fn record_inherited_components(&mut self, artifact: &ResidentArtifact) {
        self.record_components(&artifact.components);
        self.own.record_components(&artifact.components);
    }

    fn record_components<'a>(
        &self,
        components: impl IntoIterator<Item = &'a ResidentComponent> + Clone,
    ) {
        for observer in &self.replay_observers {
            if let Some(owner) = observer.owner.upgrade() {
                let mut touched = owner.lock().expect("memo dependency receipt poisoned");
                for component in components.clone() {
                    if self.resident_artifacts.borrowed.contains(&component.key())
                        || (observer.resident.holds_inherited_component(component.key())
                            && self
                                .resident_artifacts
                                .components
                                .contains_key(&component.key()))
                    {
                        touched
                            .inherited_components
                            .entry(component.key())
                            .or_insert_with(|| component.clone());
                    }
                }
            }
        }
    }

    pub fn has_replay_holder<T: Send + Sync + 'static>(&self, owner: &Arc<T>) -> bool {
        let key = Arc::as_ptr(owner) as usize;
        let resident = self
            .resident_owners
            .get(&key)
            .is_some_and(|(allocation, _)| allocation.strong_count() > 0);
        if resident {
            self.touch_owner(key);
        }
        resident
    }

    pub fn track_replay_holder<T: Send + Sync + 'static>(
        &mut self,
        owner: &Arc<T>,
        census: SemanticWork,
    ) {
        let key = Arc::as_ptr(owner) as usize;
        assert!(
            !self.resident_owners.contains_key(&key),
            "an entry is admitted once per ledger"
        );
        Arc::make_mut(&mut self.resident_owners).insert(key, (weak_resident_owner(owner), census));
    }

    pub fn replay_since(&self, before: &SemanticBudgetReplaySnapshot) -> SemanticBudgetReplay {
        let observer = self
            .replay_observers
            .iter()
            .find(|observer| observer.owner.ptr_eq(&Arc::downgrade(&before.owner)))
            .expect("the measurement interval belongs to this ledger");
        // A holder released during this interval cannot cancel a different
        // new admission of the same size. Compare identities, not net balances.
        let mut retained = self.raw_resident().saturating_sub(before.raw_resident);
        let live = self.resident_artifacts.live_component_keys();
        for (key, (component, _)) in &self.resident_artifacts.components {
            if !before.artifacts.components.contains_key(key)
                && !self.resident_artifacts.borrowed.contains(key)
                && self.resident_artifacts.component_is_live(*key, &live)
            {
                retained = retained.conservative_add(component.census);
            }
        }
        for (key, (owner, census)) in self.resident_owners.iter() {
            if owner.strong_count() > 0 && !before.owners.contains_key(key) {
                retained = retained.conservative_add(*census);
            }
        }
        SemanticBudgetReplay {
            cumulative: self.used().saturating_sub(before.cumulative),
            performed: self.performed.saturating_sub(before.performed),
            root_work_peak: observer.peak,
            retained,
            resident_peak: observer.resident.peak.component_max(retained),
        }
    }

    fn observe_root_work(&mut self) {
        let current = self.root_work;
        self.replay_observers.retain_mut(|observer| {
            observer.peak = observer
                .peak
                .component_max(current.saturating_sub(observer.base));
            observer.owner.strong_count() > 0
        });
    }

    fn observe_completed_root(&mut self, peak: SemanticWork) {
        self.replay_observers.retain_mut(|observer| {
            observer.peak = observer.peak.component_max(peak);
            observer.owner.strong_count() > 0
        });
    }

    /// A completed product may cover several independent roots. Import their
    /// work telemetry and admit only the census the replay actually retains.
    #[track_caller]
    pub fn replay_product(
        &mut self,
        replay: SemanticBudgetReplay,
    ) -> Result<(), SemanticBudgetExceeded> {
        let mut staged = self.clone();
        // Expired holders are not part of the balance this replay lands on.
        staged.reconcile_residency();
        // A fresh computation would have needed its peak, scratch included,
        // before it kept its retained rows, so a replay is refused where the
        // computation would have been (#10530).
        staged.require_room(replay.resident_peak)?;
        let high = staged.ledger.used().conservative_add(replay.resident_peak);
        staged.resident_peak = staged.resident_peak.component_max(high);
        staged.observe_resident(high);
        staged.admit(replay.retained)?;
        staged.cumulative = self.cumulative.saturating_add(replay.cumulative);
        staged.performed = self.performed.saturating_add(replay.performed);
        staged.root_work_peak = staged.root_work_peak.component_max(replay.root_work_peak);
        staged.observe_completed_root(replay.root_work_peak);
        *self = staged;
        Ok(())
    }

    /// Check replay's peak and retained admissions without changing budget or
    /// refusal state. The peak covers the retained rows.
    pub fn replay_product_fits(&self, replay: SemanticBudgetReplay) -> bool {
        self.check_admission_without_recording(replay.resident_peak.component_max(replay.retained))
            .is_ok()
    }

    /// A cached derivation continues the current root rather than completing
    /// independent roots; its original work also advances this root's telemetry.
    #[track_caller]
    pub fn replay_continuation(
        &mut self,
        replay: SemanticBudgetReplay,
    ) -> Result<(), SemanticBudgetExceeded> {
        let mut staged = self.clone();
        staged.charge_work(replay.root_work_peak);
        staged.replay_product(replay)?;
        staged.cumulative = self.cumulative.saturating_add(replay.cumulative);
        *self = staged;
        Ok(())
    }

    /// Preserve performed accounting when a projection discards its staged
    /// result. Its temporary admissions close, while accepted work and the
    /// observed high-water marks remain part of this same root.
    #[doc(hidden)]
    pub fn retain_performed_work(&mut self, staged: &Self) {
        assert!(Arc::ptr_eq(&self.scope, &staged.scope));
        self.root_work = self.root_work.component_max(staged.root_work);
        self.cumulative = self.cumulative.component_max(staged.cumulative);
        self.performed = self.performed.component_max(staged.performed);
        self.resident_peak = self.resident_peak.component_max(staged.resident_peak);
        self.root_work_peak = self.root_work_peak.component_max(staged.root_work_peak);
        self.observe_root_work();
        // The staged copy saw resident peaks of its own that this ledger never
        // admitted. Its own peak is what a parent is told this ledger needed,
        // and a measurement interval that both copies share keeps them too.
        self.own.peak = self.own.peak.component_max(staged.own.peak);
        self.record_components(staged.own.used_inherited_components.values());
        self.own
            .record_components(staged.own.used_inherited_components.values());
        for observer in &mut self.replay_observers {
            if let Some(seen) = staged
                .replay_observers
                .iter()
                .find(|seen| seen.owner.ptr_eq(&observer.owner))
            {
                observer.resident.peak = observer.resident.peak.component_max(seen.resident.peak);
            }
        }
    }

    /// Start another independent solver root while preserving query counters.
    pub fn begin_root(&mut self) {
        self.root_work = SemanticWork::default();
        for observer in &mut self.replay_observers {
            observer.base = SemanticWork::default();
        }
    }

    /// A finished root contributes counters and peaks, never another root's allowance.
    pub fn absorb_root_work(&mut self, child: Self) {
        child.retire_expired_reacquisitions();
        let same_budget = matches!((self.execution_memory(), child.execution_memory()), (Some(a), Some(b)) if Arc::ptr_eq(a, b));
        let child_receipt = child.construction_receipt();
        if !child_receipt.is_empty() {
            if same_budget && !child.speculative && !self.speculative {
                self.construction_receipt
                    .merge_persistent(&child.construction_receipt);
                for observer in &self.replay_observers {
                    if let Some(owner) = observer.owner.upgrade() {
                        owner
                            .lock()
                            .expect("memo dependency receipt poisoned")
                            .construction_receipt
                            .merge(&child_receipt, 0);
                    }
                }
                if child_receipt.unproven
                    && let Some(memory) = self.execution_memory()
                {
                    memory.mark_scoped_replay_peak_unproven();
                }
            } else {
                self.record_construction_receipt(&child_receipt);
            }
        }
        assert!(
            Arc::ptr_eq(&self.scope, &child.scope),
            "root belongs to this semantic scope"
        );
        self.record_components(child.own.used_inherited_components.values());
        self.own
            .record_components(child.own.used_inherited_components.values());
        // Root-local artifact handles close with the solve, but prepared
        // source and cached result owners may survive in the query's bounded
        // caches. Transfer only those admissions that still have a holder.
        let cumulative = self.cumulative;
        let performed = self.performed;
        // A root child ran beside what this ledger held, so a measurement
        // interval open here saw the root's own peak on top of the balance that
        // is still here once expired holders are gone. The child's own peak
        // leaves out the rows it inherited, including any that expired while
        // it ran (#10530). A child under an allowance of its own is not bound
        // to fit beside this ledger, so it adds nothing to the interval.
        self.reconcile_residency();
        if child.own.coexists {
            let high = self.ledger.used().conservative_add(child.own.peak);
            self.resident_peak = self.resident_peak.component_max(high);
            self.observe_resident(high);
        }
        for (key, (owner, census)) in child.resident_owners.iter() {
            if owner.strong_count() > 0 && !self.resident_owners.contains_key(key) {
                self.admit(*census)
                    .expect("a root admitted its live owners against the parent's grant");
                Arc::make_mut(&mut self.resident_owners).insert(*key, (owner.clone(), *census));
            }
        }
        for guard in child.reacquired.iter() {
            if self.resident_owners.values().any(|(receipt, _)| {
                receipt.upgrade().is_some_and(|owner| {
                    guard
                        .allocation()
                        .is_some_and(|allocation| Arc::ptr_eq(&owner, &allocation))
                })
            }) {
                self.pin_reacquired(guard.clone());
            }
        }
        Arc::make_mut(&mut self.reanchored_owners).extend(
            child
                .reanchored_owners
                .iter()
                .map(|(key, target)| (*key, *target)),
        );
        self.prune_reanchored_owners();
        self.observe_completed_root(child.root_work_peak);
        self.cumulative = cumulative.saturating_add(child.cumulative);
        self.performed = performed.saturating_add(child.performed);
        self.resident_peak = self.resident_peak.component_max(child.resident_peak);
        self.root_work_peak = self.root_work_peak.component_max(child.root_work_peak);
    }

    /// The first charge this ledger, or a staging copy of it, refused.
    pub fn first_refusal(&self) -> Option<SemanticBudgetRefusal> {
        match self.refusal_state() {
            SemanticBudgetRefusalState::NotRefused => None,
            SemanticBudgetRefusalState::Refused { first, .. } => Some(first),
        }
    }

    /// Snapshot the count and first cause under their one owner.
    pub fn refusal_state(&self) -> SemanticBudgetRefusalState {
        *self.refusal_state_guard()
    }

    /// Snapshot this budget's logical scope and paid artifact identities.
    ///
    /// A child created from this snapshot starts with the same paid identities
    /// but an independent scalar ledger. It can therefore charge only repeat
    /// work for an overlapping complete artifact.
    pub fn scope_snapshot(&self) -> SemanticBudgetScopeSnapshot {
        let mut admitted_artifacts = Arc::clone(&self.inherited_artifacts);
        if admitted_artifacts.is_empty() {
            admitted_artifacts = Arc::clone(&self.resident_artifacts);
        } else if !self.resident_artifacts.is_empty() {
            Arc::make_mut(&mut admitted_artifacts).extend(
                self.resident_artifacts
                    .iter()
                    .map(|(key, value)| (*key, value.clone())),
            );
        }
        // Cache-only identities cannot grant a continuation free residency.
        // A later lookup creates a new consumer and must admit it in that
        // continuation rather than inherit a census no parent currently holds.
        if admitted_artifacts
            .values()
            .any(|(owner, _)| !owner.has_consumer())
        {
            Arc::make_mut(&mut admitted_artifacts).retain(|_, (owner, _)| owner.has_consumer());
        }
        SemanticBudgetScopeSnapshot {
            refusal_origins: Arc::clone(&self.refusal_origins),
            admitted_artifacts,
            scope: Arc::clone(&self.scope),
            charged_artifacts: Arc::clone(&self.charged_artifacts),
            shared_summary_expansion_limit: self
                .shared_summary_expansion_limit
                .map(|limit| limit.saturating_sub(summary_expansion_count(self.resident()))),
            lowered: Arc::clone(&self.lowered),
            execution_memory: self.execution_memory.clone(),
            shared_artifact_construction: self.shared_artifact_construction,
        }
    }

    /// Capture only this ledger's logical scope identity, without retaining
    /// its copy-on-write charged-artifact set.
    #[doc(hidden)]
    pub fn scope_identity(&self) -> SemanticBudgetScopeIdentity {
        SemanticBudgetScopeIdentity {
            scope: Arc::clone(&self.scope),
        }
    }

    /// Whether this ledger belongs to the same logical accounting scope as a
    /// previously captured identity. Cloned and child ledgers share a scope;
    /// a newly constructed budget does not.
    #[doc(hidden)]
    pub fn shares_scope_with(&self, identity: &SemanticBudgetScopeIdentity) -> bool {
        Arc::ptr_eq(&self.scope, &identity.scope)
    }

    /// Create an independently bounded child ledger in the same logical scope.
    ///
    /// The child starts with no resident census or scalar work, but inherits
    /// the live artifact allocations its parent already paid for, as well as
    /// paid identities for work telemetry.
    /// Source sessions have no artifact lease, so a continuation receives no
    /// source-identity credit from this snapshot.
    /// Only source admissions it actually holds transfer with its child charge.
    /// A root child below takes over the parent's live census and identities.
    pub fn new_child(limits: SemanticWork, parent: &SemanticBudgetScopeSnapshot) -> Self {
        Self {
            ledger: BudgetLedger::new(limits, SemanticWork::default()),
            window_open: false,
            window_default_limits: None,
            cumulative: SemanticWork::default(),
            performed: SemanticWork::default(),
            root_work: SemanticWork::default(),
            root_work_peak: SemanticWork::default(),
            replay_observers: Vec::new(),
            lowering_work: None,
            admission_peak: None,
            resident_peak: SemanticWork::default(),
            own: ResidentInterval::independent(),
            resident_artifacts: Arc::default(),
            resident_owners: Arc::default(),
            raw_memo_fills: Arc::default(),
            reanchored_owners: Arc::default(),
            reacquired: Arc::default(),
            inherited_artifacts: Arc::clone(&parent.admitted_artifacts),
            scope: Arc::clone(&parent.scope),
            charged_artifacts: Arc::clone(&parent.charged_artifacts),
            shared_summary_expansion_limit: parent.shared_summary_expansion_limit,
            refusals: Arc::default(),
            refusal_origins: Arc::clone(&parent.refusal_origins),
            unit_resident_lane: false,
            speculative: false,
            construction_receipt: PersistentConstructionReceipt::default(),
            deferred_receipt: PersistentConstructionReceipt::default(),
            lowered: Arc::clone(&parent.lowered),
            execution_memory: parent.execution_memory.clone(),
            shared_artifact_construction: parent.shared_artifact_construction,
            lowering_memory: Some(Arc::new(Mutex::new(LoweringMemory::for_execution(
                parent.execution_memory.as_ref(),
                parent.shared_artifact_construction,
            )))),
        }
    }

    /// A child carved from the allowance its parent had left, to run beside the
    /// parent's holders: unlike an independent child (a class-set root or a
    /// prepass under an allowance of its own), its peak must fit on top of the
    /// parent's balance when its charge is applied, and siblings carved from the
    /// same remainder that do not fit together are refused (#10530).
    pub fn new_carved_child(limits: SemanticWork, parent: &SemanticBudgetScopeSnapshot) -> Self {
        let mut child = Self::new_child(limits, parent);
        Arc::make_mut(&mut child.resident_artifacts).borrowed = parent
            .admitted_artifacts
            .components
            .keys()
            .copied()
            .collect();
        child.own = ResidentInterval::beginning(
            SemanticWork::default(),
            &child.resident_owners,
            &parent.admitted_artifacts,
            true,
        );
        child
    }

    /// A root's callee admissions coexist with the parent's current file.
    /// Unlike a child granted the parent's remaining allowance, this root
    /// receives the full cap and starts with the already resident census.
    pub fn new_root_child(parent: &Self) -> Self {
        let mut child = Self::new_child(parent.limits(), &parent.scope_snapshot());
        // Copy the raw balance with its raw weak registry, then refund once.
        // An effective balance with expired entries would refund them twice.
        child.ledger = parent.ledger.with_used(parent.ledger.used());
        child.refusals = Arc::clone(&parent.refusals);
        child.shared_summary_expansion_limit = parent.shared_summary_expansion_limit;
        child.resident_artifacts = Arc::clone(&parent.resident_artifacts);
        child.resident_owners = Arc::clone(&parent.resident_owners);
        child.raw_memo_fills = Arc::clone(&parent.raw_memo_fills);
        child.reanchored_owners = Arc::clone(&parent.reanchored_owners);
        child.reacquired = Arc::clone(&parent.reacquired);
        child.reconcile_residency();
        child.resident_peak = child.ledger.used();
        child.own = ResidentInterval::beginning(
            child.ledger.used(),
            &child.resident_owners,
            &child.resident_artifacts,
            true,
        );
        child
    }

    /// Atomically charge one child ledger's scalar work and import its exact
    /// artifact identities.
    ///
    /// The caller supplies the scalar charge because a coordinator may expose
    /// a different retained-memory measure than the provider's owned-text
    /// lane. Identities become paid only if that scalar charge succeeds.
    pub fn into_child_charge(mut self) -> SemanticBudgetCharge {
        self.reconcile_residency();
        let work = self.used();
        SemanticBudgetCharge {
            resident: self.ledger.used(),
            resident_artifacts: self.resident_artifacts,
            resident_owners: self.resident_owners,
            raw_memo_fills: self.raw_memo_fills,
            reanchored_owners: self.reanchored_owners,
            reacquired: self.reacquired,
            scope: self.scope,
            work,
            performed: self.performed,
            resident_peak: self.resident_peak,
            resident_transient_peak: self.own.peak,
            used_inherited_components: self.own.used_inherited_components,
            resident_coexists: self.own.coexists,
            root_work_peak: self.root_work_peak,
            charged_artifacts: self.charged_artifacts,
            construction_receipt: self.construction_receipt.finish(),
        }
    }

    fn child_resident_addition(&self, charge: &SemanticBudgetCharge) -> SemanticWork {
        for guard in charge.reacquired.iter() {
            guard.retain_while_provider_lives();
        }
        let mut resident = charge
            .resident
            .saturating_sub(charge.resident_artifacts.total());
        let live = charge.resident_artifacts.live_component_keys();
        let parent_live = self.resident_artifacts.live_component_keys();
        for (key, (component, _)) in &charge.resident_artifacts.components {
            if charge.resident_artifacts.component_is_live(*key, &live)
                && !self
                    .resident_artifacts
                    .component_is_live(*key, &parent_live)
            {
                resident = resident.conservative_add(component.census);
            }
        }
        for (key, (owner, census)) in charge.resident_owners.iter() {
            if owner.strong_count() == 0 || self.resident_owners.contains_key(key) {
                resident = resident.saturating_sub(*census);
            }
        }
        resident
    }

    fn child_missing_inherited_artifacts(&self, charge: &SemanticBudgetCharge) -> SemanticWork {
        let parent_live = self.resident_artifacts.live_component_keys();
        // Only borrowed components a surviving child holder still references
        // must coexist with this ledger after import. A transient use ran
        // while this ledger held the component, inside the carved grant that
        // already excluded it, so it needs no top-up here.
        let surviving: HashSet<usize> = charge
            .resident_artifacts
            .values()
            .filter(|(owner, _)| owner.has_consumer())
            .flat_map(|(owner, _)| owner.components.iter().map(ResidentComponent::key))
            .collect();
        charge
            .used_inherited_components
            .iter()
            .filter(|(key, _)| surviving.contains(*key))
            .fold(SemanticWork::default(), |sum, (key, component)| {
                if self
                    .resident_artifacts
                    .component_is_live(*key, &parent_live)
                {
                    sum
                } else {
                    sum.conservative_add(component.census)
                }
            })
    }

    #[track_caller]
    pub fn apply_child_charge(
        &mut self,
        work: SemanticWork,
        charge: SemanticBudgetCharge,
    ) -> Result<(), SemanticBudgetExceeded> {
        assert!(
            Arc::ptr_eq(&self.scope, &charge.scope),
            "semantic child charge belongs to a different logical scope"
        );
        let mut charge = charge;
        for guard in charge.reacquired.iter() {
            guard.retain_while_provider_lives();
        }
        // A cache can evict between producing and importing this receipt.
        // Keep live allocations held until their admission registry commits.
        let mut artifact_holders = Vec::new();
        artifact_holders.extend(
            self.resident_artifacts
                .values()
                .filter_map(|(owner, _)| owner.consumer()),
        );
        let mut cache_holders = Vec::new();
        let resident = &mut charge.resident;
        let mut expired = Vec::new();
        for (key, (owner, _)) in charge.resident_artifacts.iter() {
            if let Some(holder) = owner.consumer() {
                artifact_holders.push(holder);
            } else {
                expired.push(*key);
            }
        }
        let mut refunded = RetiredComponents::default();
        for key in expired {
            refunded.append(
                Arc::make_mut(&mut charge.resident_artifacts)
                    .remove(&key)
                    .expect("entry exists"),
            );
        }
        *resident = resident.saturating_sub(refunded.census);
        Arc::make_mut(&mut charge.resident_owners).retain(|_, (owner, census)| {
            if let Some(holder) = owner.upgrade() {
                cache_holders.push(holder);
                true
            } else {
                *resident = resident.saturating_sub(*census);
                false
            }
        });
        let mut staged = self.clone();
        for guard in charge.reacquired.iter() {
            staged.pin_reacquired(guard.clone());
        }
        staged.reconcile_residency();
        // The child ran beside what this ledger held, and siblings carved from
        // the same remaining allowance may not fit together. A live run that
        // went over must be refused here, or its replay would be refused where
        // the live run was not (#10530).
        if charge.resident_coexists {
            let peak = charge
                .resident_transient_peak
                .conservative_add(staged.child_missing_inherited_artifacts(&charge));
            staged.require_room(peak)?;
            let high = staged.ledger.used().conservative_add(peak);
            staged.resident_peak = staged.resident_peak.component_max(high);
            staged.observe_resident(high);
        }
        let total = work.component_max(charge.work);
        let performed = charge.performed;
        let bounded = staged
            .child_resident_addition(&charge)
            .conservative_add(work.saturating_sub(charge.work));
        staged.replay_product(SemanticBudgetReplay {
            cumulative: total,
            performed,
            root_work_peak: charge.root_work_peak,
            retained: bounded,
            resident_peak: SemanticWork::default(),
        })?;
        Arc::make_mut(&mut staged.resident_artifacts).extend(
            charge
                .resident_artifacts
                .iter()
                .map(|(key, value)| (*key, value.clone())),
        );
        for (artifact, _) in charge.resident_artifacts.values() {
            staged.record_inherited_components(artifact);
        }
        staged.record_components(charge.used_inherited_components.values());
        staged
            .own
            .record_components(charge.used_inherited_components.values());
        Arc::make_mut(&mut staged.resident_owners).extend(
            charge
                .resident_owners
                .iter()
                .map(|(key, value)| (*key, value.clone())),
        );
        Arc::make_mut(&mut staged.reanchored_owners).extend(
            charge
                .reanchored_owners
                .iter()
                .map(|(key, target)| (*key, *target)),
        );
        staged.prune_reanchored_owners();
        Arc::make_mut(&mut staged.raw_memo_fills).extend(charge.raw_memo_fills.iter().copied());
        staged.resident_peak = staged.resident_peak.component_max(charge.resident_peak);
        if !Arc::ptr_eq(&staged.charged_artifacts, &charge.charged_artifacts) {
            let charged = Arc::make_mut(&mut staged.charged_artifacts);
            charged.extend(charge.charged_artifacts.iter().copied());
        }
        staged.record_construction_receipt(&charge.construction_receipt);
        *self = staged;
        drop((artifact_holders, cache_holders));
        Ok(())
    }

    /// Check the conservative scalar charge required to import a child charge.
    ///
    /// A coordinator may price retained memory more conservatively than the
    /// provider's owned-text lane, but it may never import paid identities for
    /// less than the child ledger actually charged.
    pub fn check_child_charge(
        &self,
        work: SemanticWork,
        charge: &SemanticBudgetCharge,
    ) -> Result<(), SemanticBudgetExceeded> {
        assert!(
            Arc::ptr_eq(&self.scope, &charge.scope),
            "semantic child charge belongs to a different logical scope"
        );
        let bounded = self
            .child_resident_addition(charge)
            .conservative_add(work.saturating_sub(charge.work));
        let peak = if charge.resident_coexists {
            charge
                .resident_transient_peak
                .conservative_add(self.child_missing_inherited_artifacts(charge))
        } else {
            SemanticWork::default()
        };
        self.check_admission(bounded.component_max(peak))
    }

    #[doc(hidden)]
    pub fn record_lowering(&self, key: StableDigest) -> bool {
        !self
            .lowered
            .lock()
            .expect("lowering timing registry")
            .insert(key)
    }

    /// Whether this budget has already been charged one artifact's full
    /// retained-row census.
    pub fn has_charged_artifact(&self, artifact: StableDigest) -> bool {
        self.charged_artifacts.contains(&artifact)
    }

    pub(crate) fn has_charged_allocation(&mut self, artifact: &Arc<SemanticArtifact>) -> bool {
        let key = (artifact.key().fingerprint(), Arc::as_ptr(artifact) as usize);
        let resident = self
            .resident_artifacts
            .get(&key)
            .or_else(|| self.inherited_artifacts.get(&key))
            .is_some_and(|(allocation, _)| allocation.has_consumer());
        if resident {
            self.touch_artifact(key);
            if !self.resident_artifacts.borrowed.is_empty()
                && let Some((inherited, _)) = self.inherited_artifacts.get(&key)
            {
                let inherited = inherited.clone();
                self.record_inherited_components(&inherited);
            }
        }
        resident
    }

    #[track_caller]
    #[doc(hidden)]
    pub fn charge_complete_artifact(
        &mut self,
        artifact: &Arc<SemanticArtifact>,
    ) -> Result<(), SemanticBudgetExceeded> {
        self.charge_artifact_with_pre_admission(artifact, SemanticWork::default())
    }

    /// Bind rows already admitted while decoding into the returned artifact.
    #[doc(hidden)]
    pub fn charge_artifact_with_pre_admission(
        &mut self,
        artifact: &Arc<SemanticArtifact>,
        pre_admitted: SemanticWork,
    ) -> Result<(), SemanticBudgetExceeded> {
        let identity = artifact.key().fingerprint();
        if self.has_charged_allocation(artifact) {
            assert_eq!(pre_admitted, SemanticWork::default());
            self.charge_complete_artifact_hit(identity, artifact.work())?;
            self.observe_consumed_artifact(artifact);
            return Ok(());
        }
        let resident = ResidentArtifact::new(artifact);
        let key = (identity, Arc::as_ptr(artifact) as usize);
        if self.has_charged_artifact(identity) {
            // The scope already performed this census. The returned
            // allocation is live until its consumer releases it, so it spends
            // residency, but a repeat lookup is the only new work.
            self.admit_tracked_holder(
                key,
                resident,
                artifact.work(),
                pre_admitted,
                TrackedArtifactAdmission::Resident,
            )?;
            self.observe_consumed_artifact(artifact);
            return self.charge_complete_artifact_hit(identity, artifact.work());
        }
        self.admit_tracked_holder(
            key,
            resident,
            artifact.work(),
            pre_admitted,
            TrackedArtifactAdmission::Performed,
        )?;
        self.observe_consumed_artifact(artifact);
        self.record_charged_artifact(identity);
        Ok(())
    }

    /// Admit an artifact whose handle the caller already holds, so no lookup
    /// happens and none is charged. A live allocation already admitted in this
    /// budget costs nothing more. A census this budget paid for an allocation
    /// that is not resident here spends residency again. An artifact this
    /// budget never paid for pays its full census.
    #[track_caller]
    pub fn admit_held_artifact(
        &mut self,
        artifact: &Arc<SemanticArtifact>,
    ) -> Result<(), SemanticBudgetExceeded> {
        if self.has_charged_allocation(artifact) {
            self.observe_consumed_artifact(artifact);
            return Ok(());
        }
        if self.has_charged_artifact(artifact.key().fingerprint()) {
            let resident = ResidentArtifact::new(artifact);
            let key = (artifact.key().fingerprint(), Arc::as_ptr(artifact) as usize);
            self.admit_tracked_holder(
                key,
                resident,
                artifact.work(),
                SemanticWork::default(),
                TrackedArtifactAdmission::Resident,
            )?;
            self.observe_consumed_artifact(artifact);
            return Ok(());
        }
        self.charge_complete_artifact(artifact)
    }

    /// Record that this budget has paid one artifact's full retained-row
    /// census, so a later cache hit on the same artifact is charged as the
    /// lookup it is.
    pub fn record_charged_artifact(&mut self, artifact: StableDigest) {
        if self.charged_artifacts.contains(&artifact) {
            return;
        }
        Arc::make_mut(&mut self.charged_artifacts).insert(artifact);
    }

    /// A cached, handle-free index remembers a file window's census but holds
    /// no executable rows. Preserve its historical counter and cold admission
    /// guard without pretending the released artifact is still resident.
    #[track_caller]
    pub fn replay_released_artifact_census(
        &mut self,
        artifact: StableDigest,
        census: SemanticWork,
    ) -> Result<(), SemanticBudgetExceeded> {
        let mut staged = self.speculative();
        staged.check_admission(census)?;
        let lookup = SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        };
        staged.charge_work(lookup);
        if !staged.has_charged_artifact(artifact) {
            staged.replay_product(SemanticBudgetReplay {
                cumulative: census,
                performed: census,
                root_work_peak: SemanticWork::default(),
                retained: SemanticWork::default(),
                resident_peak: SemanticWork::default(),
            })?;
            staged.record_charged_artifact(artifact);
        }
        self.commit_probe(staged);
        Ok(())
    }

    /// Charge the canonical complete-artifact cache-hit cost atomically.
    #[doc(hidden)]
    #[track_caller]
    pub fn charge_complete_artifact_hit(
        &mut self,
        artifact: StableDigest,
        full_work: SemanticWork,
    ) -> Result<(), SemanticBudgetExceeded> {
        let mut staged = self.clone();
        if staged.has_charged_artifact(artifact) {
            // Looking up a live admission performs work without retaining
            // another row. Even an artifact at the resident limit can be read.
            staged.charge_work(SemanticWork {
                nested_entries: 1,
                ..SemanticWork::default()
            });
        } else {
            staged.admit_artifact_rows(full_work)?;
            staged.record_charged_artifact(artifact);
        }
        *self = staged;
        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn charged_artifact_count(&self) -> usize {
        self.charged_artifacts.len()
    }
}

impl Default for SemanticBudget {
    fn default() -> Self {
        Self::new(SemanticWork::default_limits()).expect("default semantic budgets are positive")
    }
}

impl SemanticBudget {
    /// Every semantic artifact is lowered under this budget, so its contents
    /// depend only on source content and producer identity. Parse-time and
    /// on-demand publication must use the same producer budget.
    ///
    /// No work dimension is bounded, so production is never refused because
    /// a work count grew with a large file; only cancellation stops it
    /// (#12363). Retaining the finished artifact still needs its owner's
    /// admission. Transient structures built while lowering, such as the Rust
    /// embedded-syntax forest, are not charged to any memory admission.
    pub fn producer() -> Self {
        Self::new(SemanticWork::uniform(usize::MAX)).expect("producer semantic limits are positive")
    }
}

/// Cross-provider accounting for distinct workspace files entered and traversal
/// steps performed while resolving them. Ordinary execution ledgers record
/// traversal as non-refusing telemetry; a dedicated fixpoint ledger also bounds it.
///
/// The shared ledger is deliberately request-scoped. Nested oracle requests
/// clone the handle, not the allowance, so dispatch cannot reset the caller's
/// file cap when it materializes candidate targets.
#[derive(Debug, Clone)]
pub struct SemanticExecutionBudget {
    state: Arc<Mutex<SemanticExecutionBudgetState>>,
}

#[derive(Debug)]
struct SemanticExecutionBudgetState {
    max_materialized_files: usize,
    max_traversal_steps: Option<usize>,

    materialized_files: Arc<BTreeSet<ProjectFile>>,
    externally_materialized_files: usize,
    traversal_steps: usize,
    exhausted: bool,
    /// Refused charges and replays, which `SemanticRequest::judged` reads to
    /// judge the work it ran. It is not part of the snapshot: two ledgers
    /// that differ only in it admit the same work.
    refusals: usize,
    touches: Vec<Weak<Mutex<BTreeSet<ProjectFile>>>>,
}

/// Exact in-process identity of the provider work already charged to one
/// request-scoped execution budget.
///
/// The materialized file identities are retained instead of being collapsed
/// to a count: files already admitted can be revisited without consuming
/// another slot, so two ledgers with equal remaining counts are not
/// behaviorally interchangeable.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SemanticExecutionBudgetSnapshot {
    max_materialized_files: usize,
    max_traversal_steps: Option<usize>,

    materialized_files: Arc<BTreeSet<ProjectFile>>,
    externally_materialized_files: usize,
    traversal_steps: usize,
    exhausted: bool,
}

impl SemanticExecutionBudgetSnapshot {
    fn from_state(state: &SemanticExecutionBudgetState) -> Self {
        Self {
            max_materialized_files: state.max_materialized_files,
            max_traversal_steps: state.max_traversal_steps,

            materialized_files: Arc::clone(&state.materialized_files),
            externally_materialized_files: state.externally_materialized_files,
            traversal_steps: state.traversal_steps,
            exhausted: state.exhausted,
        }
    }

    pub fn retained_bytes(&self) -> usize {
        // The set owns B-tree nodes in addition to one cloned `ProjectFile`
        // handle per identity. Rust does not expose node allocations, so use a
        // deliberately sparse-tree upper estimate rather than the old flat
        // slice size; a COW snapshot can be the last owner of the old tree.
        const ARC_HEADER_BYTES: usize = 2 * std::mem::size_of::<usize>();
        const BTREE_NODE_BYTES_PER_FILE: usize = 32 * std::mem::size_of::<usize>();
        let container_bytes = std::mem::size_of::<Self>()
            .saturating_add(ARC_HEADER_BYTES)
            .saturating_add(std::mem::size_of::<BTreeSet<ProjectFile>>());
        self.materialized_files
            .iter()
            .fold(container_bytes, |bytes, file| {
                bytes
                    .saturating_add(BTREE_NODE_BYTES_PER_FILE)
                    .saturating_add(file.retained_bytes())
            })
    }

    pub fn contains_materialized_file(&self, file: &ProjectFile) -> bool {
        self.materialized_files.contains(file)
    }
}

/// Provider-execution work that an exact cached result must replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticExecutionBudgetCharge {
    materialized_files: Box<[ProjectFile]>,
    externally_materialized_files: usize,
    traversal_steps: usize,
    exhausted: bool,
}

impl SemanticExecutionBudgetCharge {
    pub fn retained_bytes(&self) -> usize {
        self.materialized_files
            .iter()
            .fold(std::mem::size_of::<Self>(), |bytes, file| {
                bytes.saturating_add(file.retained_bytes())
            })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SemanticExecutionWork {
    pub materialized_files: usize,
    pub traversal_steps: usize,
    pub exhausted: bool,
}

/// Scoped observation of all files touched by a fill, including revisits.
/// Dropping it closes the observation; the execution ledger holds only weak refs.
#[derive(Debug)]
pub struct SemanticExecutionTouches {
    owner: Weak<Mutex<SemanticExecutionBudgetState>>,
    max_materialized_files: usize,
    max_traversal_steps: Option<usize>,
    externally_materialized_files: usize,
    traversal_steps: usize,
    exhausted: bool,
    files: Arc<Mutex<BTreeSet<ProjectFile>>>,
}

impl SemanticExecutionBudgetState {
    fn record_touches<'a>(&mut self, files: impl IntoIterator<Item = &'a ProjectFile> + Clone) {
        self.touches.retain(|capture| {
            let Some(capture) = capture.upgrade() else {
                return false;
            };
            capture
                .lock()
                .expect("execution touch capture lock")
                .extend(files.clone().into_iter().cloned());
            true
        });
    }
}

impl SemanticExecutionBudget {
    /// Begin recording a fill's complete materialization footprint.
    pub fn capture_touches(&self) -> SemanticExecutionTouches {
        let mut state = self.state.lock().expect("semantic execution budget lock");
        state.touches.retain(|capture| capture.strong_count() != 0);
        let files = Arc::new(Mutex::new(BTreeSet::new()));
        state.touches.push(Arc::downgrade(&files));
        SemanticExecutionTouches {
            owner: Arc::downgrade(&self.state),
            max_materialized_files: state.max_materialized_files,
            max_traversal_steps: state.max_traversal_steps,
            externally_materialized_files: state.externally_materialized_files,
            traversal_steps: state.traversal_steps,
            exhausted: state.exhausted,
            files,
        }
    }

    /// The full touched-file set and ordinary anonymous/traversal deltas.
    pub fn charge_for_touches(
        &self,
        capture: &SemanticExecutionTouches,
    ) -> Option<SemanticExecutionBudgetCharge> {
        if !Weak::ptr_eq(&capture.owner, &Arc::downgrade(&self.state)) {
            return None;
        }
        let state = self.state.lock().expect("semantic execution budget lock");
        if state.max_materialized_files > capture.max_materialized_files
            || state.max_traversal_steps != capture.max_traversal_steps
        {
            return None;
        }
        let externally_materialized_files = state
            .externally_materialized_files
            .checked_sub(capture.externally_materialized_files)?;
        let traversal_steps = state.traversal_steps.checked_sub(capture.traversal_steps)?;
        let materialized_files = capture
            .files
            .lock()
            .expect("execution touch capture lock")
            .iter()
            .cloned()
            .collect();
        Some(SemanticExecutionBudgetCharge {
            materialized_files,
            externally_materialized_files,
            traversal_steps,
            exhausted: state.exhausted && !capture.exhausted,
        })
    }

    /// Stage the companion ledger only after the union fits. The callback
    /// must not access this execution ledger. Its successful result and the
    /// union commit together under this ledger's lock.
    pub fn replay_union_charge_with<T>(
        &self,
        charge: &SemanticExecutionBudgetCharge,
        stage: impl FnOnce() -> Option<T>,
    ) -> Option<T> {
        let mut state = self.state.lock().expect("semantic execution budget lock");
        let new_files = charge
            .materialized_files
            .iter()
            .filter(|file| !state.materialized_files.contains(*file))
            .count();
        let files = state
            .externally_materialized_files
            .checked_add(state.materialized_files.len())
            .and_then(|n| n.checked_add(charge.externally_materialized_files))
            .and_then(|n| n.checked_add(new_files));
        let steps = state.traversal_steps.checked_add(charge.traversal_steps);
        if charge.exhausted
            || files.is_none_or(|n| n > state.max_materialized_files)
            || steps.is_none_or(|n| state.max_traversal_steps.is_some_and(|limit| n > limit))
        {
            return None;
        }
        let staged = stage()?;
        state.record_touches(charge.materialized_files.iter());
        Arc::make_mut(&mut state.materialized_files)
            .extend(charge.materialized_files.iter().cloned());
        state.externally_materialized_files += charge.externally_materialized_files;
        state.traversal_steps = steps.expect("checked above");
        Some(staged)
    }

    pub fn new(max_materialized_files: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(SemanticExecutionBudgetState {
                max_materialized_files,
                max_traversal_steps: None,

                materialized_files: Arc::new(BTreeSet::new()),
                externally_materialized_files: 0,
                traversal_steps: 0,
                exhausted: max_materialized_files == 0,
                refusals: 0,
                touches: Vec::new(),
            })),
        }
    }

    /// A fresh per-fixpoint traversal allowance, independent of other solves.
    /// The caller's request retains its ordinary file accounting and also
    /// records the traversal work.
    pub fn for_fixpoint(max_traversal_steps: usize) -> Self {
        let execution = Self::new(usize::MAX);
        execution
            .state
            .lock()
            .expect("semantic execution budget lock")
            .max_traversal_steps = Some(max_traversal_steps);
        execution
    }

    pub fn work(&self) -> SemanticExecutionWork {
        let state = self.state.lock().expect("semantic execution budget lock");
        SemanticExecutionWork {
            materialized_files: state
                .externally_materialized_files
                .saturating_add(state.materialized_files.len()),
            traversal_steps: state.traversal_steps,
            exhausted: state.exhausted,
        }
    }

    pub fn snapshot(&self) -> SemanticExecutionBudgetSnapshot {
        let state = self.state.lock().expect("semantic execution budget lock");
        SemanticExecutionBudgetSnapshot::from_state(&state)
    }

    /// Fork an independently mutable child from one exact parent state.
    ///
    /// The snapshot and child are captured under the same lock. The child can
    /// revisit already-admitted files at zero new-file cost, and its exact
    /// delta can later be imported with [`Self::replay_charge`].
    pub fn fork(&self) -> (SemanticExecutionBudgetSnapshot, Self) {
        self.fork_with_materialized_file_limit(usize::MAX)
    }

    /// Fork an exact child whose new-file allowance is capped for one nested
    /// consumer. A dedicated fixpoint's traversal allowance is inherited.
    ///
    /// The pair is captured and the narrower maxima are derived under one
    /// parent lock, so callers cannot mismatch a snapshot and child. Reaching
    /// a narrower maximum remains complete; only a refused operation marks the
    /// child exhausted, which a replay records as performed incomplete work.
    pub fn fork_with_materialized_file_limit(
        &self,
        max_new_materialized_files: usize,
    ) -> (SemanticExecutionBudgetSnapshot, Self) {
        let state = self.state.lock().expect("semantic execution budget lock");
        let before = SemanticExecutionBudgetSnapshot::from_state(&state);
        let used_files = state
            .externally_materialized_files
            .saturating_add(state.materialized_files.len());
        let child = Self {
            state: Arc::new(Mutex::new(SemanticExecutionBudgetState {
                max_materialized_files: state
                    .max_materialized_files
                    .min(used_files.saturating_add(max_new_materialized_files)),
                max_traversal_steps: state.max_traversal_steps,
                materialized_files: Arc::clone(&state.materialized_files),
                externally_materialized_files: state.externally_materialized_files,
                traversal_steps: state.traversal_steps,
                exhausted: state.exhausted,
                refusals: 0,
                touches: state.touches.clone(),
            })),
        };
        (before, child)
    }

    pub fn charge_since(
        &self,
        before: &SemanticExecutionBudgetSnapshot,
    ) -> Option<SemanticExecutionBudgetCharge> {
        #[cfg(test)]
        EXECUTION_FULL_DELTA_TEST_COUNT.with(|count| count.set(count.get() + 1));
        let state = self.state.lock().expect("semantic execution budget lock");
        if state.max_materialized_files > before.max_materialized_files
            || state.max_traversal_steps != before.max_traversal_steps
            || state.externally_materialized_files < before.externally_materialized_files
            || state.traversal_steps < before.traversal_steps
            || before
                .materialized_files
                .iter()
                .any(|file| !state.materialized_files.contains(file))
        {
            return None;
        }
        let mut materialized_files =
            if Arc::ptr_eq(&state.materialized_files, &before.materialized_files) {
                Vec::new()
            } else {
                state
                    .materialized_files
                    .difference(&before.materialized_files)
                    .cloned()
                    .collect::<Vec<_>>()
            };
        materialized_files.sort_unstable_by(|left, right| {
            left.root()
                .cmp(right.root())
                .then_with(|| left.rel_path().cmp(right.rel_path()))
        });
        Some(SemanticExecutionBudgetCharge {
            materialized_files: materialized_files.into_boxed_slice(),
            externally_materialized_files: state
                .externally_materialized_files
                .saturating_sub(before.externally_materialized_files),
            traversal_steps: state.traversal_steps.saturating_sub(before.traversal_steps),
            exhausted: state.exhausted && !before.exhausted,
        })
    }

    fn replay_charge_totals(
        state: &SemanticExecutionBudgetState,
        expected_before: &SemanticExecutionBudgetSnapshot,
        charge: &SemanticExecutionBudgetCharge,
    ) -> Option<(usize, usize)> {
        if SemanticExecutionBudgetSnapshot::from_state(state) != *expected_before
            || charge
                .materialized_files
                .iter()
                .any(|file| state.materialized_files.contains(file))
        {
            return None;
        }
        let attempted_files = state
            .externally_materialized_files
            .checked_add(state.materialized_files.len())
            .and_then(|used| used.checked_add(charge.externally_materialized_files))
            .and_then(|used| used.checked_add(charge.materialized_files.len()))?;
        let attempted_traversal = state.traversal_steps.saturating_add(charge.traversal_steps);
        if attempted_files > state.max_materialized_files
            || state.max_traversal_steps.is_some_and(|limit| {
                charge.traversal_steps > limit.saturating_sub(state.traversal_steps)
            })
        {
            return None;
        }
        Some((attempted_files, attempted_traversal))
    }

    /// Whether [`Self::replay_charge`] can reproduce this exact child delta
    /// without mutating the execution ledger.
    pub fn can_replay_charge(
        &self,
        expected_before: &SemanticExecutionBudgetSnapshot,
        charge: &SemanticExecutionBudgetCharge,
    ) -> bool {
        let state = self.state.lock().expect("semantic execution budget lock");
        Self::replay_charge_totals(&state, expected_before, charge).is_some()
    }

    /// Atomically reproduce provider work from an exact cached solve.
    pub fn replay_charge(
        &self,
        expected_before: &SemanticExecutionBudgetSnapshot,
        charge: &SemanticExecutionBudgetCharge,
    ) -> bool {
        self.try_replay_charge(expected_before, charge).is_ok()
    }

    /// [`Self::replay_charge`], returning the refusal with its reuse verdict.
    pub fn try_replay_charge(
        &self,
        expected_before: &SemanticExecutionBudgetSnapshot,
        charge: &SemanticExecutionBudgetCharge,
    ) -> Result<(), ReplayRefusal> {
        let mut state = self.state.lock().expect("semantic execution budget lock");
        let Some((_, attempted_traversal)) =
            Self::replay_charge_totals(&state, expected_before, charge)
        else {
            state.refusals += 1;
            brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
            return Err(ReplayRefusal(()));
        };
        state.record_touches(charge.materialized_files.iter());
        if !charge.materialized_files.is_empty() {
            Arc::make_mut(&mut state.materialized_files)
                .extend(charge.materialized_files.iter().cloned());
        }
        state.externally_materialized_files += charge.externally_materialized_files;
        state.traversal_steps = attempted_traversal;
        state.exhausted |= charge.exhausted;
        Ok(())
    }

    /// Refused charges and replays so far, shared by every clone. A fork
    /// counts its own from zero.
    pub fn refusal_count(&self) -> usize {
        self.state
            .lock()
            .expect("semantic execution budget lock")
            .refusals
    }

    pub fn remaining_materialized_files(&self) -> usize {
        let state = self.state.lock().expect("semantic execution budget lock");
        state.max_materialized_files.saturating_sub(
            state
                .externally_materialized_files
                .saturating_add(state.materialized_files.len()),
        )
    }

    /// The one way to refuse a charge: the ledger becomes exhausted and the
    /// answer under construction is reported execution dependent, so it is
    /// never reused as content.
    fn refuse(state: &mut SemanticExecutionBudgetState) -> BudgetRefusal {
        state.exhausted = true;
        state.refusals += 1;
        brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
        BudgetRefusal(())
    }

    pub fn admit_materialization(&self, file: &ProjectFile) -> bool {
        self.try_admit_materialization(file).is_ok()
    }

    pub(crate) fn try_admit_materialization(
        &self,
        file: &ProjectFile,
    ) -> Result<(), BudgetRefusal> {
        let mut state = self.state.lock().expect("semantic execution budget lock");
        state.record_touches(std::iter::once(file));
        if state.materialized_files.contains(file) {
            return Ok(());
        }
        let used = state
            .externally_materialized_files
            .saturating_add(state.materialized_files.len());
        if used >= state.max_materialized_files {
            return Err(Self::refuse(&mut state));
        }
        Arc::make_mut(&mut state.materialized_files).insert(file.clone());
        Ok(())
    }

    pub fn charge_external_query_work(
        &self,
        materialized_files: usize,
        traversal_steps: usize,
    ) -> bool {
        // CodeQuery currently reports only a count, not the identities, of
        // semantic materializations. Keep those slots anonymous: associating
        // them with final result paths would be unsound for branches that
        // materialize one file while producing evidence from another.
        self.charge_external_work(materialized_files, traversal_steps)
            .is_ok()
    }

    pub fn external_query_work_fits(
        &self,
        materialized_files: usize,
        traversal_steps: usize,
    ) -> bool {
        let state = self.state.lock().expect("semantic execution budget lock");
        state
            .externally_materialized_files
            .checked_add(state.materialized_files.len())
            .and_then(|used| used.checked_add(materialized_files))
            .is_some_and(|attempted| attempted <= state.max_materialized_files)
            && state
                .max_traversal_steps
                .is_none_or(|limit| traversal_steps <= limit.saturating_sub(state.traversal_steps))
    }

    fn charge_external_work(
        &self,
        materialized_files: usize,
        traversal_steps: usize,
    ) -> Result<(), BudgetRefusal> {
        let mut state = self.state.lock().expect("semantic execution budget lock");
        let Some(attempted_files) = state
            .externally_materialized_files
            .checked_add(state.materialized_files.len())
            .and_then(|used| used.checked_add(materialized_files))
        else {
            return Err(Self::refuse(&mut state));
        };
        let attempted_traversal = state.traversal_steps.saturating_add(traversal_steps);
        if attempted_files > state.max_materialized_files
            || state
                .max_traversal_steps
                .is_some_and(|limit| traversal_steps > limit.saturating_sub(state.traversal_steps))
        {
            return Err(Self::refuse(&mut state));
        }
        state.externally_materialized_files += materialized_files;
        state.traversal_steps = attempted_traversal;
        Ok(())
    }

    pub fn charge_traversal(&self, steps: usize) -> bool {
        self.try_charge_traversal(steps).is_ok()
    }

    pub(crate) fn try_charge_traversal(&self, steps: usize) -> Result<(), BudgetRefusal> {
        self.charge_external_work(0, steps)
    }

    pub(crate) fn refuse_local_limit(&self) -> BudgetRefusal {
        let mut state = self.state.lock().expect("semantic execution budget lock");
        Self::refuse(&mut state)
    }
}

/// A charge a [`SemanticExecutionBudget`] refused. Only the ledger's
/// `refuse` builds one, so holding a refusal proves the ledger is exhausted
/// and the answer was reported execution dependent.
#[must_use = "a refused execution-budget charge stops the work that asked for it"]
#[derive(Debug)]
pub(crate) struct BudgetRefusal(());

/// `refuse` reports `Other` to the ambient channel, so the explicit verdict is
/// `Other` too. Counting it as a budget refusal is a later, deliberate change.
impl CarriesReuseVerdict for BudgetRefusal {
    fn reuse_verdict(&self) -> ReuseVerdict {
        ReuseVerdict::ExecutionDependent(ExecutionCause::Other)
    }
}

/// A cached solve's charge that [`SemanticExecutionBudget::try_replay_charge`]
/// could not reproduce. The caller recomputes, and the answer it was about to
/// reuse depended on the execution ledger's state.
#[must_use = "a refused replay means the cached solve cannot stand in for the work"]
#[derive(Debug)]
pub struct ReplayRefusal(());

impl CarriesReuseVerdict for ReplayRefusal {
    fn reuse_verdict(&self) -> ReuseVerdict {
        ReuseVerdict::ExecutionDependent(ExecutionCause::Other)
    }
}

/// A semantic result whose uncertainty, partial value, and work remain explicit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SemanticOutcome<T> {
    Complete {
        value: T,
        /// The work represented by the answer (recorded work for cached rows),
        /// not the charge to the caller's budget.
        work: SemanticWork,
    },
    Ambiguous {
        candidates: T,
        /// The work represented by the answer (recorded work for cached rows),
        /// not the charge to the caller's budget.
        work: SemanticWork,
    },
    Unknown {
        partial: Option<T>,
        /// The work represented by the answer (recorded work for cached rows),
        /// not the charge to the caller's budget.
        work: SemanticWork,
    },
    Unsupported {
        capability: SemanticCapability,
        partial: Option<T>,
        /// The work represented by the answer (recorded work for cached rows),
        /// not the charge to the caller's budget.
        work: SemanticWork,
    },
    Unproven {
        partial: T,
        /// The work represented by the answer (recorded work for cached rows),
        /// not the charge to the caller's budget.
        work: SemanticWork,
    },
    ExceededBudget {
        partial: Option<T>,
        exceeded: SemanticBudgetExceeded,
        /// The work represented by the answer (recorded work for cached rows),
        /// not the charge to the caller's budget.
        work: SemanticWork,
    },
    Cancelled {
        partial: Option<T>,
        /// The work represented by the answer (recorded work for cached rows),
        /// not the charge to the caller's budget.
        work: SemanticWork,
    },
}

impl<T> SemanticOutcome<T> {
    /// Stable lowercase label for this outcome variant.
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Complete { .. } => "complete",
            Self::Ambiguous { .. } => "ambiguous",
            Self::Unknown { .. } => "unknown",
            Self::Unsupported { .. } => "unsupported",
            Self::Unproven { .. } => "unproven",
            Self::ExceededBudget { .. } => "exceeded_budget",
            Self::Cancelled { .. } => "cancelled",
        }
    }

    pub const fn work(&self) -> SemanticWork {
        match self {
            Self::Complete { work, .. }
            | Self::Ambiguous { work, .. }
            | Self::Unknown { work, .. }
            | Self::Unsupported { work, .. }
            | Self::Unproven { work, .. }
            | Self::ExceededBudget { work, .. }
            | Self::Cancelled { work, .. } => *work,
        }
    }

    pub const fn is_complete(&self) -> bool {
        matches!(self, Self::Complete { .. })
    }

    pub const fn budget_exceeded(&self) -> Option<SemanticBudgetExceeded> {
        match self {
            Self::ExceededBudget { exceeded, .. } => Some(*exceeded),
            Self::Complete { .. }
            | Self::Ambiguous { .. }
            | Self::Unknown { .. }
            | Self::Unsupported { .. }
            | Self::Unproven { .. }
            | Self::Cancelled { .. } => None,
        }
    }

    pub fn available_value(&self) -> Option<&T> {
        match self {
            Self::Complete { value, .. } => Some(value),
            Self::Ambiguous { candidates, .. } => Some(candidates),
            Self::Unknown { partial, .. }
            | Self::Unsupported { partial, .. }
            | Self::ExceededBudget { partial, .. }
            | Self::Cancelled { partial, .. } => partial.as_ref(),
            Self::Unproven { partial, .. } => Some(partial),
        }
    }

    /// Clone a finished provider verdict for zero-work replay.
    ///
    /// Budget exhaustion and cancellation describe the request, not the
    /// semantic input, so they cannot become cache entries. A value-less
    /// `Unknown` or `Unsupported` has no retained result worth replaying.
    pub fn completed_replay(&self) -> Option<Self>
    where
        T: Clone,
    {
        let work = SemanticWork::default();
        match self {
            Self::Complete { value, .. } => Some(Self::Complete {
                value: value.clone(),
                work,
            }),
            Self::Ambiguous { candidates, .. } => Some(Self::Ambiguous {
                candidates: candidates.clone(),
                work,
            }),
            Self::Unproven { partial, .. } => Some(Self::Unproven {
                partial: partial.clone(),
                work,
            }),
            Self::Unknown {
                partial: Some(partial),
                ..
            } => Some(Self::Unknown {
                partial: Some(partial.clone()),
                work,
            }),
            Self::Unsupported {
                capability,
                partial: Some(partial),
                ..
            } => Some(Self::Unsupported {
                capability: *capability,
                partial: Some(partial.clone()),
                work,
            }),
            Self::Unknown { partial: None, .. }
            | Self::Unsupported { partial: None, .. }
            | Self::ExceededBudget { .. }
            | Self::Cancelled { .. } => None,
        }
    }

    pub fn map<U>(self, mapper: impl FnOnce(T) -> U) -> SemanticOutcome<U> {
        match self.try_map(|value| Ok::<_, std::convert::Infallible>(mapper(value))) {
            Ok(outcome) => outcome,
            Err(never) => match never {},
        }
    }

    pub fn try_map<U, E>(
        self,
        mapper: impl FnOnce(T) -> Result<U, E>,
    ) -> Result<SemanticOutcome<U>, E> {
        Ok(match self {
            Self::Complete { value, work } => SemanticOutcome::Complete {
                value: mapper(value)?,
                work,
            },
            Self::Ambiguous { candidates, work } => SemanticOutcome::Ambiguous {
                candidates: mapper(candidates)?,
                work,
            },
            Self::Unknown { partial, work } => SemanticOutcome::Unknown {
                partial: partial.map(mapper).transpose()?,
                work,
            },
            Self::Unsupported {
                capability,
                partial,
                work,
            } => SemanticOutcome::Unsupported {
                capability,
                partial: partial.map(mapper).transpose()?,
                work,
            },
            Self::Unproven { partial, work } => SemanticOutcome::Unproven {
                partial: mapper(partial)?,
                work,
            },
            Self::ExceededBudget {
                partial,
                exceeded,
                work,
            } => SemanticOutcome::ExceededBudget {
                partial: partial.map(mapper).transpose()?,
                exceeded,
                work,
            },
            Self::Cancelled { partial, work } => SemanticOutcome::Cancelled {
                partial: partial.map(mapper).transpose()?,
                work,
            },
        })
    }
}

type SemanticRequestMemos = std::sync::Arc<
    std::sync::OnceLock<
        std::sync::Mutex<
            std::collections::HashMap<
                std::any::TypeId,
                std::sync::Arc<dyn std::any::Any + Send + Sync>,
            >,
        >,
    >,
>;

/// Ancestry shared by a request and its staged descendants.
#[doc(hidden)]
#[derive(Clone)]
pub struct HeapAncestry(Arc<Mutex<HeapAncestryState>>);

struct HeapAncestryState {
    /// Each active query with its position in the ancestry.
    active: std::collections::HashMap<crate::analyzer::semantic::ValueAtPoint, usize>,
    /// Open re-entries: entries that began a new boundary below another query.
    reentries: usize,
    max_reentries: usize,
    cap_hits: u64,
}

impl HeapAncestry {
    fn root() -> Self {
        Self(Arc::new(Mutex::new(HeapAncestryState {
            active: std::collections::HashMap::new(),
            reentries: 0,
            max_reentries: 0,
            cap_hits: 0,
        })))
    }

    /// Maximum open re-entries and number of entries refused at the cap.
    pub fn statistics(&self) -> (usize, u64) {
        let state = self.0.lock().expect("heap ancestry poisoned");
        (state.max_reentries, state.cap_hits)
    }

    pub fn depth(&self) -> usize {
        self.0.lock().expect("heap ancestry poisoned").active.len()
    }

    /// Enter `query`, which belongs to the boundary that began when the
    /// ancestry held `boundary` queries. A repeat reports whether the earlier
    /// entry lies before that boundary. The first entry of a boundary below
    /// another query is a re-entry. An entry is refused when it would make
    /// more than `reentry_cap` open re-entries or more than `entry_cap` open
    /// entries in all.
    pub fn enter(
        &self,
        query: &crate::analyzer::semantic::ValueAtPoint,
        reentry_cap: usize,
        entry_cap: usize,
        boundary: usize,
    ) -> Result<HeapAncestryGuard, HeapAncestryCut> {
        let mut state = self.0.lock().expect("heap ancestry poisoned");
        if let Some(&position) = state.active.get(query) {
            return Err(HeapAncestryCut::Repeated {
                cross_boundary: position < boundary,
            });
        }
        let position = state.active.len();
        let reentry = boundary > 0 && position == boundary;
        if position >= entry_cap || (reentry && state.reentries >= reentry_cap) {
            state.cap_hits = state.cap_hits.saturating_add(1);
            return Err(HeapAncestryCut::Cap);
        }
        if reentry {
            state.reentries += 1;
            state.max_reentries = state.max_reentries.max(state.reentries);
        }
        assert!(state.active.insert(query.clone(), position).is_none());
        Ok(HeapAncestryGuard {
            ancestry: self.clone(),
            query: query.clone(),
            reentry,
        })
    }
}

#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeapAncestryCut {
    Repeated { cross_boundary: bool },
    Cap,
}

#[doc(hidden)]
pub struct HeapAncestryGuard {
    ancestry: HeapAncestry,
    query: crate::analyzer::semantic::ValueAtPoint,
    reentry: bool,
}

impl Drop for HeapAncestryGuard {
    fn drop(&mut self) {
        let mut state = self.ancestry.0.lock().expect("heap ancestry poisoned");
        assert!(state.active.remove(&self.query).is_some());
        if self.reentry {
            state.reentries -= 1;
        }
    }
}

/// Request-local controls for one semantic materialization.
///
/// The provider borrows both values so cancellation and retained-payload
/// accounting remain owned by the caller rather than hidden in an adapter.
pub struct SemanticRequest<'a> {
    pub budget: &'a mut SemanticBudget,
    pub cancellation: &'a CancellationToken,
    execution: Option<SemanticExecutionBudget>,
    value_type_barrier_context: Option<&'a dyn crate::analyzer::semantic::ValueTypeBarrierContext>,
    #[doc(hidden)]
    pub artifact_collector: Option<SemanticArtifactCollector>,
    /// Where this request's own refusals start counting; `None` counts all of
    /// the budget's refusals.
    refusal_mark: Option<SemanticBudgetRefusalMark>,
    request_memos: SemanticRequestMemos,
    heap_ancestry: HeapAncestry,
}

impl<'a> SemanticRequest<'a> {
    #[doc(hidden)]
    pub fn heap_ancestry(&self) -> &HeapAncestry {
        &self.heap_ancestry
    }

    pub fn new(budget: &'a mut SemanticBudget, cancellation: &'a CancellationToken) -> Self {
        Self::from_ancestry(budget, cancellation, None, HeapAncestry::root())
    }

    pub fn with_execution_budget(
        budget: &'a mut SemanticBudget,
        cancellation: &'a CancellationToken,
        execution: &SemanticExecutionBudget,
    ) -> Self {
        Self::from_ancestry(budget, cancellation, Some(execution), HeapAncestry::root())
    }

    pub(crate) fn from_ancestry(
        budget: &'a mut SemanticBudget,
        cancellation: &'a CancellationToken,
        execution: Option<&SemanticExecutionBudget>,
        heap_ancestry: HeapAncestry,
    ) -> Self {
        Self {
            budget,
            cancellation,
            execution: execution.cloned(),
            artifact_collector: None,
            value_type_barrier_context: None,
            refusal_mark: None,
            request_memos: std::sync::Arc::new(std::sync::OnceLock::new()),
            heap_ancestry,
        }
    }

    /// Count only the refusals recorded after `mark` as this request's own for
    /// [`Self::stop_observed`]. A caller that runs independent units on one
    /// ledger takes the mark when a unit starts, so a refusal that truncated an
    /// earlier unit is not read as a stop of this one. A request staged over a
    /// child budget, which counts from zero, sees all of that budget's refusals.
    pub fn observing_refusals_since(mut self, mark: SemanticBudgetRefusalMark) -> Self {
        self.refusal_mark = Some(mark);
        self
    }

    pub(crate) fn refusal_mark(&self) -> Option<&SemanticBudgetRefusalMark> {
        self.refusal_mark.as_ref()
    }

    /// Observe complete artifacts materialized by this request and its staged
    /// descendants.
    pub fn with_artifact_collector(mut self, collector: &SemanticArtifactCollector) -> Self {
        self.artifact_collector = Some(collector.clone());
        self
    }

    pub fn staged<'b>(&self, budget: &'b mut SemanticBudget) -> SemanticRequest<'b>
    where
        'a: 'b,
    {
        SemanticRequest {
            budget,
            cancellation: self.cancellation,
            execution: self.execution.clone(),
            artifact_collector: self.artifact_collector.clone(),
            value_type_barrier_context: self.value_type_barrier_context,
            refusal_mark: self.refusal_mark.clone(),
            request_memos: self.request_memos.clone(),
            heap_ancestry: self.heap_ancestry.clone(),
        }
    }

    /// Reborrow this request while replacing its execution ledger.
    ///
    /// Policy adapters use this form when one evaluation region owns a
    /// narrower execution budget. The scalar budget, cancellation token, and
    /// complete-artifact observer remain those of the surrounding request.
    pub fn staged_with_execution_budget<'b>(
        &'b mut self,
        execution: &SemanticExecutionBudget,
    ) -> SemanticRequest<'b>
    where
        'a: 'b,
    {
        SemanticRequest {
            budget: &mut *self.budget,
            cancellation: self.cancellation,
            execution: Some(execution.clone()),
            artifact_collector: self.artifact_collector.clone(),
            value_type_barrier_context: self.value_type_barrier_context,
            refusal_mark: self.refusal_mark.clone(),
            request_memos: self.request_memos.clone(),
            heap_ancestry: self.heap_ancestry.clone(),
        }
    }

    /// A typed memo shared only by this request and its staged descendants.
    #[doc(hidden)]
    pub fn request_memo<T: Send + Sync + 'static>(
        &self,
        create: impl FnOnce() -> T,
    ) -> std::sync::Arc<T> {
        let mut memos = self
            .request_memos
            .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
            .lock()
            .expect("request memo poisoned");
        let value = memos
            .entry(std::any::TypeId::of::<T>())
            .or_insert_with(|| std::sync::Arc::new(create()))
            .clone();
        value
            .downcast::<T>()
            .unwrap_or_else(|_| panic!("request memo type matches its key"))
    }

    /// Borrow a native context whose operation and memos end with this request.
    pub fn with_value_type_barrier_context(
        mut self,
        context: &'a dyn crate::analyzer::semantic::ValueTypeBarrierContext,
    ) -> Self {
        self.value_type_barrier_context = Some(context);
        self
    }

    pub fn value_type_barrier_context(
        &self,
    ) -> Option<&'a dyn crate::analyzer::semantic::ValueTypeBarrierContext> {
        self.value_type_barrier_context
    }

    pub fn classify_value_type_barrier(
        &mut self,
        observation: &crate::analyzer::semantic::BarrierObservation,
        predicate: crate::analyzer::semantic::ValueTypePredicate,
    ) -> Result<
        crate::analyzer::semantic::ValueTypeBarrierDecision,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        let Some(context) = self.value_type_barrier_context() else {
            return Ok(
                crate::analyzer::semantic::ValueTypeBarrierDecision::Undecided(
                    crate::analyzer::semantic::ValueTypeBarrierReason::UnavailableObservation,
                ),
            );
        };
        context.classify(observation, predicate, self)
    }

    pub fn execution_budget(&self) -> Option<&SemanticExecutionBudget> {
        self.execution.as_ref()
    }

    /// Run `build` and judge its value by the stops this request observed
    /// while it ran, each with the cause its ambient mark reports: a refusal
    /// of the semantic ledger is `BudgetRefusal`; a refusal of the execution
    /// ledger and a cancellation are `Other` (an execution-ledger refusal
    /// is not yet `BudgetRefusal`). The verdict comes from the ledgers and
    /// the token, never from the shape of the value: an `ExceededBudget`
    /// outcome may have either cause.
    pub fn judged<T>(&mut self, build: impl FnOnce(&mut Self) -> T) -> Judged<T> {
        self.judged_with_refusal(build).0
    }

    /// Judge the work and return its own recorded refusal by value. Lifetime
    /// counters and first causes cannot identify which concurrent unit refused.
    pub fn judged_with_refusal<T>(
        &mut self,
        build: impl FnOnce(&mut Self) -> T,
    ) -> (Judged<T>, Option<SemanticBudgetRefusal>) {
        let execution = self.execution.clone();
        let execution_refusals = |execution: &Option<SemanticExecutionBudget>| {
            execution
                .as_ref()
                .map_or(0, SemanticExecutionBudget::refusal_count)
        };
        let execution_refusals_before = execution_refusals(&execution);
        let (Judged { value, mut reuse }, refusal) = judge_semantic_refusals(|| build(self));
        if execution_refusals(&execution) > execution_refusals_before
            || self.cancellation.is_cancelled()
        {
            reuse.join_in(ReuseVerdict::ExecutionDependent(ExecutionCause::Other));
        }
        (Judged { value, reuse }, refusal)
    }

    /// A query-local proof stopped before it could establish complete data.
    /// Capture-scoped memos must not retain values produced under this state.
    pub fn stop_observed(&self) -> bool {
        self.cancellation.is_cancelled()
            || match &self.refusal_mark {
                Some(mark) => self.budget.refusals_since(mark) > 0,
                None => self.budget.refusal_count() > 0,
            }
            || self
                .execution
                .as_ref()
                .is_some_and(|budget| budget.work().exhausted)
    }

    #[doc(hidden)]
    pub fn artifact_collector(&self) -> Option<&SemanticArtifactCollector> {
        self.artifact_collector.as_ref()
    }

    pub(crate) fn observe_complete_artifact(
        &self,
        file: &ProjectFile,
        artifact: &Arc<SemanticArtifact>,
    ) {
        if let Some(collector) = &self.artifact_collector {
            collector.observe_complete(file, artifact);
        }
    }

    pub fn admit_materialization(&self, file: &ProjectFile) -> bool {
        self.execution
            .as_ref()
            .is_none_or(|execution| execution.admit_materialization(file))
    }

    pub fn charge_execution_traversal(&self, steps: usize) -> bool {
        self.try_charge_execution_traversal(steps).is_ok()
    }

    pub(crate) fn try_charge_execution_traversal(&self, steps: usize) -> Result<(), BudgetRefusal> {
        self.execution
            .as_ref()
            .map_or(Ok(()), |execution| execution.try_charge_traversal(steps))
    }
}

/// A source acquisition preserves a proven refusal separately from an absent
/// provider. Source-byte attempted counts are known minima from bounded reads.
#[derive(Debug)]
#[doc(hidden)]
pub enum SemanticArtifactSourceOutcome<T> {
    Held(T),
    Refused(SemanticBudgetExceeded),
    Unavailable,
}

impl<T> SemanticArtifactSourceOutcome<T> {
    pub fn map<U>(self, map: impl FnOnce(T) -> U) -> SemanticArtifactSourceOutcome<U> {
        match self {
            Self::Held(value) => SemanticArtifactSourceOutcome::Held(map(value)),
            Self::Refused(exceeded) => SemanticArtifactSourceOutcome::Refused(exceeded),
            Self::Unavailable => SemanticArtifactSourceOutcome::Unavailable,
        }
    }

    /// Convert a source probe without recording a refusal. Request consumers
    /// acquiring uncharged source must use `on_budget` instead; the held-source
    /// acquisition already records its own admission refusal.
    pub fn held_or_refused(self) -> Result<Option<T>, SemanticProviderError> {
        match self {
            Self::Held(value) => Ok(Some(value)),
            Self::Refused(_) => Ok(None),
            Self::Unavailable => Err(SemanticProviderError::invalid_identity(
                "selected source has no provider context",
            )),
        }
    }

    /// Record an actual source admission refusal without charging a successful
    /// probe. The consumer separately owns the source's live resident hold.
    #[track_caller]
    pub fn on_budget(
        self,
        budget: &SemanticBudget,
    ) -> Result<Result<T, SemanticBudgetExceeded>, SemanticProviderError> {
        match self {
            Self::Held(value) => Ok(Ok(value)),
            Self::Refused(exceeded) => {
                budget.note_admission_refusal(exceeded);
                Ok(Err(exceeded))
            }
            Self::Unavailable => Err(SemanticProviderError::invalid_identity(
                "selected source has no provider context",
            )),
        }
    }
}

/// Operational failure while a provider reads source, derives identity, or
/// validates a materialized artifact.  Semantic uncertainty remains in
/// [`SemanticOutcome`] and must not be used to disguise these failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SemanticProviderError {
    Memory(MemoryBudgetExceeded),
    IndexOverflow(Box<str>),
    CandidateLocatorRefusal(super::CandidateLocatorRefusal),
    SourceAccess(Box<str>),
    Operational {
        cause: brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause,
        detail: Box<str>,
    },
    SourceAdmissionRefused {
        file: brokk_bifrost_core::analyzer::model::ProjectFile,
        reason: crate::analyzer::semantic::source_admission::SourceAdmissionRefusal,
    },
    InvalidIdentity(Box<str>),
    InvalidArtifact(SemanticIrError),
    /// The lowerer cannot represent the file's source.
    Lowering(Box<str>),
    Internal(Box<str>),
}

impl SemanticProviderError {
    pub fn invalid_artifact(error: SemanticIrError) -> Self {
        error.into()
    }

    pub fn source_admission_refused(
        file: brokk_bifrost_core::analyzer::model::ProjectFile,
        reason: crate::analyzer::semantic::source_admission::SourceAdmissionRefusal,
    ) -> Self {
        if !reason.is_intrinsic_source_rejection() {
            brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
        }
        Self::SourceAdmissionRefused { file, reason }
    }

    /// Whether the failure is a property of the one file being lowered. A
    /// consumer may then go on without that file, if it reports the gap.
    /// `Internal` does not qualify: it also carries store failures, including
    /// a panic that a store worker caught.
    pub fn is_file_scoped(&self) -> bool {
        matches!(self, Self::InvalidArtifact(_) | Self::Lowering(_))
            || self.is_intrinsic_source_rejection()
    }

    pub fn lowering(detail: impl Into<String>) -> Self {
        // dual-write: Self::Lowering
        brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
        Self::Lowering(detail.into().into_boxed_str())
    }

    pub fn is_intrinsic_source_rejection(&self) -> bool {
        matches!(self, Self::SourceAdmissionRefused { reason, .. } if reason.is_intrinsic_source_rejection())
    }

    pub fn source_access(detail: impl Into<String>) -> Self {
        brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
        Self::SourceAccess(detail.into().into_boxed_str())
    }

    pub fn operational(
        cause: brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause,
        detail: impl Into<String>,
    ) -> Self {
        // dual-write: Self::Operational
        brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
        Self::Operational {
            cause,
            detail: detail.into().into_boxed_str(),
        }
    }

    pub fn execution_cause(
        &self,
    ) -> Option<brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause> {
        match self {
            Self::Operational { cause, .. } => Some(*cause),
            _ => None,
        }
    }

    pub fn invalid_identity(detail: impl Into<String>) -> Self {
        brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
        Self::InvalidIdentity(detail.into().into_boxed_str())
    }

    pub fn internal(detail: impl Into<String>) -> Self {
        brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
        Self::Internal(detail.into().into_boxed_str())
    }
}

/// The verdict each constructor reports to the ambient channel: every
/// operational failure is `Other` except memory budget refusal. A locator refusal and an intrinsic source
/// rejection are properties of the source, so they are content.
impl CarriesReuseVerdict for SemanticProviderError {
    fn reuse_verdict(&self) -> ReuseVerdict {
        match self {
            Self::CandidateLocatorRefusal(_) => ReuseVerdict::Content,
            Self::SourceAdmissionRefused { reason, .. }
                if reason.is_intrinsic_source_rejection() =>
            {
                ReuseVerdict::Content
            }
            Self::Memory(_) => ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal),
            Self::SourceAdmissionRefused { .. }
            | Self::IndexOverflow(_)
            | Self::SourceAccess(_)
            | Self::Operational { .. }
            | Self::InvalidIdentity(_)
            | Self::InvalidArtifact(_)
            | Self::Lowering(_)
            | Self::Internal(_) => ReuseVerdict::ExecutionDependent(ExecutionCause::Other),
        }
    }
}

impl From<SemanticIrError> for SemanticProviderError {
    fn from(error: SemanticIrError) -> Self {
        brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
        Self::InvalidArtifact(error)
    }
}

impl fmt::Display for SemanticProviderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !matches!(self, Self::CandidateLocatorRefusal(_))
            && !self.is_intrinsic_source_rejection()
        {
            brokk_bifrost_core::analyzer::carried_context::debug_assert_evaluation_execution_dependent();
        }
        match self {
            Self::Memory(error) => {
                write!(formatter, "semantic execution memory exceeded: {error:?}")
            }
            Self::IndexOverflow(detail) => {
                write!(formatter, "semantic index cannot be represented: {detail}")
            }
            Self::CandidateLocatorRefusal(refusal) => write!(formatter, "{refusal}"),
            Self::SourceAdmissionRefused { file, reason } => {
                write!(formatter, "{file}: {reason}")
            }
            Self::SourceAccess(detail) => {
                write!(formatter, "semantic source access failed: {detail}")
            }
            Self::Operational { detail, .. } => {
                write!(formatter, "semantic source access failed: {detail}")
            }
            Self::InvalidIdentity(detail) => {
                write!(formatter, "semantic artifact identity is invalid: {detail}")
            }
            Self::InvalidArtifact(error) => write!(formatter, "{error}"),
            Self::Lowering(detail) | Self::Internal(detail) => {
                write!(formatter, "semantic provider failed: {detail}")
            }
        }
    }
}

impl std::error::Error for SemanticProviderError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidArtifact(error) => Some(error),
            Self::CandidateLocatorRefusal(refusal) => Some(refusal),
            Self::Memory(_)
            | Self::IndexOverflow(_)
            | Self::SourceAdmissionRefused { .. }
            | Self::SourceAccess(_)
            | Self::Operational { .. }
            | Self::InvalidIdentity(_)
            | Self::Lowering(_)
            | Self::Internal(_) => None,
        }
    }
}

/// One current source snapshot and the complete semantic artifact identity
/// derived from that same atomic project read.
///
/// This is not a materialized artifact and does not retain syntax or IR. It is
/// the source-bearing freshness proof used when a semantic handle crosses
/// provider calls and its exact source must be consumed by a downstream
/// resolver without a second, racing read.
#[derive(Debug, Clone)]
pub struct SemanticArtifactSourceSnapshot {
    key: SemanticArtifactKey,
    source: Arc<str>,
}

impl SemanticArtifactSourceSnapshot {
    pub fn new(key: SemanticArtifactKey, source: Arc<str>) -> Self {
        Self { key, source }
    }

    /// Complete artifact identity for this exact source snapshot.
    pub const fn key(&self) -> &SemanticArtifactKey {
        &self.key
    }

    /// Exact disk or overlay source used to derive [`Self::key`].
    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn into_parts(self) -> (SemanticArtifactKey, Arc<str>) {
        (self.key, self.source)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FootprintAdmission {
    Admitted {
        call_target_obligations: Vec<crate::analyzer::semantic::CallTargetObligation>,
    },
    /// The stored coverage refuses only a deferrable call-result conversion.
    /// The rows are the same obligations an admitted procedure publishes, but
    /// the admission is not proven until the consumer runs the language's
    /// query-time proof. Consumers that cannot run it must treat this exactly
    /// like `Refused`.
    DeferredCallResultConversion {
        call_target_obligations: Vec<crate::analyzer::semantic::CallTargetObligation>,
        residual_conversions: Vec<crate::analyzer::semantic::ResidualConversionSite>,
    },
    Refused(FootprintAdmissionRefusal),
}

impl FootprintAdmission {
    /// Whether the coverage is admitted, optionally after a consumer
    /// discharged the deferrable conversion its rows keep open.
    pub fn admitted(&self, deferred_discharged: bool) -> bool {
        match self {
            Self::Admitted { .. } => true,
            Self::DeferredCallResultConversion { .. } => deferred_discharged,
            Self::Refused(_) => false,
        }
    }

    /// The call-target obligations an admitted or deferred coverage publishes.
    pub fn call_target_obligations(
        &self,
    ) -> Option<&[crate::analyzer::semantic::CallTargetObligation]> {
        match self {
            Self::Admitted {
                call_target_obligations,
            }
            | Self::DeferredCallResultConversion {
                call_target_obligations,
                ..
            } => Some(call_target_obligations),
            Self::Refused(_) => None,
        }
    }

    /// Whether the coverage stores a deferrable call-result conversion.
    pub fn is_deferred(&self) -> bool {
        matches!(self, Self::DeferredCallResultConversion { .. })
    }

    pub fn residual_conversions(
        &self,
    ) -> Option<&[crate::analyzer::semantic::ResidualConversionSite]> {
        match self {
            Self::DeferredCallResultConversion {
                residual_conversions,
                ..
            } => Some(residual_conversions),
            _ => None,
        }
    }
}

/// Compact live coverage for one procedure's independent full and scoped
/// call/control admission decisions.
#[doc(hidden)]
#[derive(Debug, Hash)]
pub struct LiveInvocationCoverage {
    footprint: FootprintAdmission,
    call_control: FootprintAdmission,
}

impl LiveInvocationCoverage {
    /// Cheap precondition used before constructing coverage indexes.
    pub(crate) fn candidate(parts: &crate::analyzer::semantic::ProcedureSemanticsParts) -> bool {
        use crate::analyzer::semantic::FootprintRefusal;
        use brokk_bifrost_core::analyzer::model::Language;

        let language = parts.locator.language().language();
        if !matches!(
            language,
            Language::JavaScript | Language::TypeScript | Language::Python
        ) || live_coverage_source_bounds(parts).is_none()
        {
            return false;
        }
        let footprint_unclassified = parts.footprint_coverage.boundary
            == Err(FootprintRefusal::UnclassifiedBranch)
            && parts.footprint_coverage.classes.iter().all(|class| {
                matches!(
                    class,
                    crate::analyzer::semantic::FootprintDisposition::Refused(
                        FootprintRefusal::UnclassifiedBranch
                    )
                )
            });
        let call_control_unclassified = parts.call_control_coverage.source_boundary
            == Err(FootprintRefusal::UnclassifiedBranch)
            && parts.call_control_coverage.admission == Err(FootprintRefusal::UnclassifiedBranch)
            && parts.call_control_coverage.branches.is_empty();
        !footprint_unclassified || !call_control_unclassified
    }

    /// Conservative peak scratch for the source-span and gap indexes built by
    /// `from_source_parts`, including the scoped accounting helper's own index
    /// and temporary obligation/gap sets.
    pub(crate) fn scratch_bytes(parts: &crate::analyzer::semantic::ProcedureSemanticsParts) -> u64 {
        if !Self::candidate(parts) {
            return 0;
        }
        live_invocation_scratch_bytes(parts)
    }

    /// Capture validated live coverage. Unsupported or wholly unclassified
    /// procedures have no compact live entry.
    pub(crate) fn from_source_parts(
        parts: &mut crate::analyzer::semantic::ProcedureSemanticsParts,
    ) -> Option<Box<Self>> {
        use crate::analyzer::semantic::CallTargetGapIndex;

        if !Self::candidate(parts) {
            return None;
        }
        let language = parts.locator.language().language();
        let bounds = live_coverage_source_bounds(parts)?;
        let call_spans = live_call_span_index(parts, bounds);
        let mut scoped = crate::analyzer::semantic::lowering::scoped_call_control_accounting(
            &parts.call_sites,
            &parts.gaps,
        );
        let gap_index = CallTargetGapIndex::new(&parts.gaps);
        let call_control =
            validate_live_call_control(parts, bounds, language, &call_spans, &gap_index, &scoped);
        let footprint = validate_live_footprint(
            parts,
            bounds,
            language,
            &call_spans,
            &gap_index,
            &mut scoped,
        );
        drop(gap_index);
        drop(call_spans);
        drop(scoped);

        fn decision(
            verdict: Result<bool, FootprintAdmissionRefusal>,
            obligations: &mut Vec<crate::analyzer::semantic::CallTargetObligation>,
            sites: &mut Vec<crate::analyzer::semantic::ResidualConversionSite>,
        ) -> FootprintAdmission {
            match verdict {
                Ok(true) => FootprintAdmission::DeferredCallResultConversion {
                    call_target_obligations: std::mem::take(obligations),
                    residual_conversions: std::mem::take(sites),
                },
                Ok(false) => FootprintAdmission::Admitted {
                    call_target_obligations: std::mem::take(obligations),
                },
                Err(reason) => FootprintAdmission::Refused(reason),
            }
        }
        let footprint = decision(
            footprint,
            &mut parts.footprint_coverage.call_target_obligations,
            &mut parts.footprint_coverage.residual_conversions,
        );
        let call_control = decision(
            call_control,
            &mut parts.call_control_coverage.call_target_obligations,
            &mut parts.call_control_coverage.residual_conversions,
        );
        if matches!(footprint, FootprintAdmission::Refused(_))
            && matches!(call_control, FootprintAdmission::Refused(_))
        {
            return None;
        }
        Some(Box::new(Self {
            footprint,
            call_control,
        }))
    }

    pub(crate) fn hash_into<H: std::hash::Hasher>(&self, state: &mut H) {
        std::hash::Hash::hash(self, state);
    }

    /// Conservative charge for the box and owned vector capacities.
    pub fn heap_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::conservative_heap_bytes;
        conservative_heap_bytes(std::mem::size_of::<Self>())
            .saturating_add(footprint_admission_heap_bytes(&self.footprint))
            .saturating_add(footprint_admission_heap_bytes(&self.call_control))
    }

    /// Materialize the selected decision after charging its output rows.
    /// Existing typed budget stops remain on the request ledger.
    pub fn admission(
        &self,
        fresh: bool,
        request: &mut SemanticRequest<'_>,
    ) -> Result<FootprintAdmission, SemanticProviderError> {
        if request.stop_observed() {
            return Ok(FootprintAdmission::Refused(
                FootprintAdmissionRefusal::CoverageUnavailable,
            ));
        }
        let selected = if fresh {
            &self.footprint
        } else {
            &self.call_control
        };
        let rows = footprint_admission_rows(selected);
        if rows > 0
            && request
                .budget
                .admit(SemanticWork {
                    nested_entries: rows,
                    ..SemanticWork::default()
                })
                .is_err()
        {
            // SemanticBudget::admit recorded the exact refused dimension.
            return Ok(FootprintAdmission::Refused(
                FootprintAdmissionRefusal::CoverageUnavailable,
            ));
        }
        Ok(selected.clone())
    }
}

fn live_coverage_source_bounds(
    parts: &crate::analyzer::semantic::ProcedureSemanticsParts,
) -> Option<(usize, usize)> {
    use crate::analyzer::semantic::SourceMappingKind;
    let mapping = parts.source_mappings.get(parts.source.index())?;
    let span = mapping.locator.anchor().span();
    let bounds = (span.start_byte() as usize, span.end_byte() as usize);
    (mapping.id == parts.source
        && mapping.kind == SourceMappingKind::Exact
        && mapping.locator.mount() == parts.locator.mount()
        && mapping.locator.path() == parts.locator.path()
        && mapping.locator.language() == parts.locator.language()
        && bounds.0 < bounds.1)
        .then_some(bounds)
}

fn live_invocation_scratch_bytes(
    parts: &crate::analyzer::semantic::ProcedureSemanticsParts,
) -> u64 {
    use crate::analyzer::semantic::{CallSiteId, SemanticGap, SemanticGapId, ValueId};
    use brokk_bifrost_core::allocation_size::{conservative_heap_bytes, hash_table_heap_bytes};

    fn upper_table(entries: usize, entry_size: usize) -> u64 {
        if entries == 0 {
            return 0;
        }
        let buckets = entries
            .saturating_mul(2)
            .max(8)
            .checked_next_power_of_two()
            .unwrap_or(usize::MAX);
        hash_table_heap_bytes(buckets, entry_size) as u64
    }

    fn grouped_gap_vectors(groups: usize, values: usize) -> u64 {
        if groups == 0 {
            return 0;
        }
        let pointer = std::mem::size_of::<&SemanticGap>();
        let requested = groups
            .saturating_mul(4)
            .saturating_add(values.saturating_mul(2))
            .saturating_mul(pointer);
        conservative_heap_bytes(requested)
            .saturating_add(groups.saturating_mul(conservative_heap_bytes(1))) as u64
    }

    let calls = parts.call_sites.len();
    let gaps = parts.gaps.len();
    let gap_index = upper_table(
        gaps,
        std::mem::size_of::<(
            (
                crate::analyzer::semantic::ProgramPointId,
                crate::analyzer::semantic::SemanticGapSubject,
                crate::analyzer::semantic::SemanticCapability,
            ),
            Option<&SemanticGap>,
        )>(),
    )
    .saturating_add(upper_table(
        gaps,
        std::mem::size_of::<(ValueId, Vec<&SemanticGap>)>(),
    ))
    .saturating_add(upper_table(
        gaps,
        std::mem::size_of::<(CallSiteId, Vec<&SemanticGap>)>(),
    ))
    .saturating_add(grouped_gap_vectors(gaps, gaps))
    .saturating_add(grouped_gap_vectors(gaps, gaps));

    let call_span_index = upper_table(
        calls,
        std::mem::size_of::<((usize, usize), Option<CallSiteId>)>(),
    );
    let scoped_accounting = upper_table(gaps, std::mem::size_of::<SemanticGapId>())
        .saturating_mul(2)
        .saturating_add(upper_table(calls, std::mem::size_of::<ValueId>()))
        .saturating_add(conservative_heap_bytes(
            calls
                .saturating_add(gaps)
                .max(4)
                .saturating_mul(2)
                .saturating_mul(std::mem::size_of::<
                    crate::analyzer::semantic::CallTargetObligation,
                >()),
        ) as u64);
    // The class contradiction check builds a set even on a call-free leaf.
    let classes = upper_table(
        parts.footprint_coverage.classes.len(),
        std::mem::size_of::<crate::analyzer::semantic::FootprintClass>(),
    );
    call_span_index
        .saturating_add(classes)
        .saturating_add(gap_index)
        .saturating_add(scoped_accounting)
}

fn live_call_span_index(
    parts: &crate::analyzer::semantic::ProcedureSemanticsParts,
    bounds: (usize, usize),
) -> HashMap<(usize, usize), Option<crate::analyzer::semantic::CallSiteId>> {
    use crate::analyzer::semantic::SourceMappingKind;
    let mut spans = HashMap::with_capacity(parts.call_sites.len());
    for call in &parts.call_sites {
        let Some(mapping) = parts.source_mappings.get(call.source.index()) else {
            continue;
        };
        let span = mapping.locator.anchor().span();
        let key = (span.start_byte() as usize, span.end_byte() as usize);
        if mapping.id != call.source
            || mapping.kind != SourceMappingKind::Exact
            || mapping.locator.mount() != parts.locator.mount()
            || mapping.locator.path() != parts.locator.path()
            || mapping.locator.language() != parts.locator.language()
            || key.0 < bounds.0
            || key.1 > bounds.1
            || key.0 >= key.1
        {
            continue;
        }
        spans
            .entry(key)
            .and_modify(|call_id| *call_id = None)
            .or_insert(Some(call.id));
    }
    spans
}

fn live_residuals_valid(
    parts: &crate::analyzer::semantic::ProcedureSemanticsParts,
    bounds: (usize, usize),
    language: brokk_bifrost_core::analyzer::model::Language,
    call_spans: &HashMap<(usize, usize), Option<crate::analyzer::semantic::CallSiteId>>,
    gap_index: &crate::analyzer::semantic::CallTargetGapIndex<'_>,
    residuals: &[crate::analyzer::semantic::ResidualConversionSite],
    deferred: bool,
) -> bool {
    use crate::analyzer::semantic::{
        CallInvocationMode, ResidualConversionKind, SemanticGapDischarge, SemanticGapImpact,
        SemanticGapImpacts, SemanticGapKind,
    };
    use brokk_bifrost_core::analyzer::model::Language;
    if !deferred {
        return residuals.is_empty();
    }
    if !matches!(language, Language::JavaScript | Language::TypeScript) || residuals.is_empty() {
        return false;
    }
    let mut previous: Option<crate::analyzer::semantic::ResidualConversionSite> = None;
    for site in residuals {
        if site.kind != ResidualConversionKind::Call
            || site.start >= site.end
            || site.start < bounds.0
            || site.end > bounds.1
            || previous.is_some_and(|prior| {
                prior >= *site || (prior.start == site.start && prior.end == site.end)
            })
        {
            return false;
        }
        previous = Some(*site);
        let Some(Some(call_id)) = call_spans.get(&(site.start, site.end)) else {
            return false;
        };
        let Some(call) = parts.call_sites.get(call_id.index()) else {
            return false;
        };
        if call.id != *call_id
            || call.invocation_mode != CallInvocationMode::Ordinary
            || gap_index.pair(call).is_none()
        {
            return false;
        }
        let dynamic = gap_index.dynamic_gaps(call.id);
        if !dynamic.is_empty()
            && (dynamic.len() != 1
                || dynamic[0].point != call.point
                || dynamic[0].kind != SemanticGapKind::Unknown
                || dynamic[0].budget.is_some()
                || dynamic[0].impacts
                    != SemanticGapImpacts::single(SemanticGapImpact::DispatchCoverage)
                || dynamic[0].control_flow_discharge() != SemanticGapDischarge::None)
        {
            return false;
        }
    }
    true
}

fn valid_full_obligations(
    parts: &crate::analyzer::semantic::ProcedureSemanticsParts,
    coverage: &crate::analyzer::semantic::ProcedureFootprintCoverage,
    deferred: bool,
    call_spans: &HashMap<(usize, usize), Option<crate::analyzer::semantic::CallSiteId>>,
    gap_index: &crate::analyzer::semantic::CallTargetGapIndex<'_>,
    scoped: &mut crate::analyzer::semantic::lowering::ScopedCallControlAccounting,
) -> bool {
    use crate::analyzer::semantic::SemanticGapKind;
    if scoped.missing_unknown_pair || !scoped.unaccounted_gap_ids.is_empty() {
        return false;
    }
    let standalone_calls = deferred
        && !coverage.residual_conversions.is_empty()
        && coverage
            .residual_conversions
            .iter()
            .all(|site| site.kind == crate::analyzer::semantic::ResidualConversionKind::Call);

    // The shared scoped accounting supplies both the call/gap relation and
    // the complete gap census. Full coverage may keep its dynamic-dispatch
    // rows only for exact same-site deferred JS/TS calls.
    for obligation in &scoped.obligations {
        let Some(call) = parts.call_sites.get(obligation.call.index()) else {
            return false;
        };
        if call.id != obligation.call {
            return false;
        }
        if gap_index.pair(call).is_some_and(|(call_gap, _)| {
            call_gap.id == obligation.gap && call_gap.impacts == obligation.impacts
        }) {
            continue;
        }
        let dynamic = gap_index.dynamic_gaps(call.id);
        if !standalone_calls || dynamic.len() != 1 {
            return false;
        }
        let dispatch = dynamic[0];
        let Some(mapping) = parts.source_mappings.get(call.source.index()) else {
            return false;
        };
        let span = mapping.locator.anchor().span();
        let call_span = (span.start_byte() as usize, span.end_byte() as usize);
        let residual = crate::analyzer::semantic::ResidualConversionSite {
            start: call_span.0,
            end: call_span.1,
            kind: crate::analyzer::semantic::ResidualConversionKind::Call,
        };
        if obligation.gap != dispatch.id
            || obligation.impacts != dispatch.impacts
            || mapping.id != call.source
            || mapping.kind != crate::analyzer::semantic::SourceMappingKind::Exact
            || call_spans.get(&call_span) != Some(&Some(call.id))
            || coverage
                .residual_conversions
                .binary_search(&residual)
                .is_err()
            || dispatch.point != call.point
            || dispatch.kind != SemanticGapKind::Unknown
            || dispatch.budget.is_some()
            || dispatch.impacts
                != crate::analyzer::semantic::SemanticGapImpacts::single(
                    crate::analyzer::semantic::SemanticGapImpact::DispatchCoverage,
                )
            || dispatch.control_flow_discharge()
                != crate::analyzer::semantic::SemanticGapDischarge::None
        {
            return false;
        }
    }
    scoped
        .obligations
        .sort_unstable_by_key(|obligation| (obligation.call, obligation.gap));
    coverage.call_target_obligations == scoped.obligations
}

fn validate_live_footprint(
    parts: &crate::analyzer::semantic::ProcedureSemanticsParts,
    bounds: (usize, usize),
    language: brokk_bifrost_core::analyzer::model::Language,
    call_spans: &HashMap<(usize, usize), Option<crate::analyzer::semantic::CallSiteId>>,
    gap_index: &crate::analyzer::semantic::CallTargetGapIndex<'_>,
    scoped: &mut crate::analyzer::semantic::lowering::ScopedCallControlAccounting,
) -> Result<bool, FootprintAdmissionRefusal> {
    use crate::analyzer::semantic::{
        FootprintAdmissionRefusal as Refusal, FootprintClass, FootprintDisposition,
        FootprintRefusal,
    };
    let coverage = &parts.footprint_coverage;
    if coverage.contract_version != crate::analyzer::semantic::FOOTPRINT_COVERAGE_CONTRACT_VERSION {
        return Err(Refusal::OldContract);
    }
    let deferred = coverage.boundary == Err(FootprintRefusal::DeferredCallResultConversion);
    if coverage.boundary.is_err() && !deferred {
        return Err(Refusal::RefusedCoverage);
    }
    let conversion_index = (FootprintClass::ConversionInitialization.code() - 1) as usize;
    let mut conversion_deferred = false;
    for (index, disposition) in coverage.classes.iter().enumerate() {
        match disposition {
            FootprintDisposition::Represented | FootprintDisposition::Excluded(_) => {}
            FootprintDisposition::Refused(FootprintRefusal::DeferredCallResultConversion)
                if deferred && index == conversion_index =>
            {
                conversion_deferred = true
            }
            FootprintDisposition::Refused(_) => return Err(Refusal::RefusedCoverage),
        }
    }
    if conversion_deferred != deferred
        || !crate::analyzer::semantic::present_footprint_classes(parts)
            .into_iter()
            .all(|class| {
                coverage.classes[(class.code() - 1) as usize] == FootprintDisposition::Represented
            })
        || !live_residuals_valid(
            parts,
            bounds,
            language,
            call_spans,
            gap_index,
            &coverage.residual_conversions,
            deferred,
        )
        || !valid_full_obligations(parts, coverage, deferred, call_spans, gap_index, scoped)
    {
        return Err(Refusal::RefusedCoverage);
    }
    if coverage.classes[(FootprintClass::CallTarget.code() - 1) as usize]
        != FootprintDisposition::Represented
        && !coverage.call_target_obligations.is_empty()
    {
        return Err(Refusal::RefusedCoverage);
    }
    Ok(deferred)
}

fn validate_live_call_control(
    parts: &crate::analyzer::semantic::ProcedureSemanticsParts,
    bounds: (usize, usize),
    language: brokk_bifrost_core::analyzer::model::Language,
    call_spans: &HashMap<(usize, usize), Option<crate::analyzer::semantic::CallSiteId>>,
    gap_index: &crate::analyzer::semantic::CallTargetGapIndex<'_>,
    scoped: &crate::analyzer::semantic::lowering::ScopedCallControlAccounting,
) -> Result<bool, FootprintAdmissionRefusal> {
    use crate::analyzer::semantic::{FootprintAdmissionRefusal as Refusal, FootprintRefusal};
    let coverage = &parts.call_control_coverage;
    if coverage.source_boundary.is_err() {
        return Err(Refusal::RefusedCoverage);
    }
    let deferred = coverage.admission == Err(FootprintRefusal::DeferredCallResultConversion);
    if coverage.admission.is_err() && !deferred {
        return Err(Refusal::RefusedCoverage);
    }
    if coverage.branches.iter().any(|branch| {
        branch.start >= branch.end
            || branch.start < bounds.0
            || branch.end > bounds.1
            || matches!(
                branch.disposition,
                crate::analyzer::semantic::CallControlDisposition::Refused(_)
            )
    }) || !live_residuals_valid(
        parts,
        bounds,
        language,
        call_spans,
        gap_index,
        &coverage.residual_conversions,
        deferred,
    ) {
        return Err(Refusal::RefusedCoverage);
    }
    if scoped.missing_unknown_pair
        || !scoped.unaccounted_gap_ids.is_empty()
        || coverage.call_target_obligations != scoped.obligations
    {
        return Err(Refusal::RefusedCoverage);
    }
    Ok(deferred)
}

fn footprint_admission_rows(admission: &FootprintAdmission) -> usize {
    match admission {
        FootprintAdmission::Admitted {
            call_target_obligations,
        } => call_target_obligations.len(),
        FootprintAdmission::DeferredCallResultConversion {
            call_target_obligations,
            residual_conversions,
        } => call_target_obligations
            .len()
            .saturating_add(residual_conversions.len()),
        FootprintAdmission::Refused(_) => 0,
    }
}

fn footprint_admission_heap_bytes(admission: &FootprintAdmission) -> usize {
    use brokk_bifrost_core::allocation_size::conservative_heap_bytes;
    let vector_bytes = |capacity: usize, element_size: usize| {
        if capacity == 0 {
            0
        } else {
            conservative_heap_bytes(capacity.saturating_mul(element_size))
        }
    };
    match admission {
        FootprintAdmission::Admitted {
            call_target_obligations,
        } => vector_bytes(
            call_target_obligations.capacity(),
            std::mem::size_of::<crate::analyzer::semantic::CallTargetObligation>(),
        ),
        FootprintAdmission::DeferredCallResultConversion {
            call_target_obligations,
            residual_conversions,
        } => vector_bytes(
            call_target_obligations.capacity(),
            std::mem::size_of::<crate::analyzer::semantic::CallTargetObligation>(),
        )
        .saturating_add(vector_bytes(
            residual_conversions.capacity(),
            std::mem::size_of::<crate::analyzer::semantic::ResidualConversionSite>(),
        )),
        FootprintAdmission::Refused(_) => 0,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FootprintAdmissionRefusal {
    CoverageUnavailable,
    OldContract,
    UnknownCode,
    DuplicateClass,
    MissingClass,
    RefusedCoverage,
    /// The claim reads a Go predeclared identifier with its universe meaning,
    /// and no package declaration lookup proved that name unshadowed.
    PredeclaredNameUnproven,
}

/// The persisted identity selected for one analyzed file.
///
/// A caller that must not read ambient files uses this to decide what to
/// ensure. `Unresolved` is never silently dropped: a selected blob whose key
/// cannot be resolved keeps the language unprepared so an answer never rests
/// on a negative proof that skipped it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum SelectedBlobKey {
    /// The persisted blob identity selected by the analyzer's current
    /// generation, with the byte length captured with that identity when the
    /// generation recorded one. The length comes from the frozen snapshot, so
    /// callers can budget lowerings without touching the filesystem.
    Persisted {
        key: BlobKey,
        source_bytes: Option<u64>,
    },
    /// An in-memory overlay path; stored IR reads refuse overlays, so it has
    /// no persisted head to ensure.
    Overlay,
    /// The analyzed path's selected blob key could not be resolved.
    Unresolved,
}

/// A standalone per-language adapter boundary for immutable semantic artifacts.
pub trait ProgramSemanticsProvider: Send + Sync {
    /// Identity of the active lowerer before any file is materialized.
    fn lowering_identity(
        &self,
    ) -> Option<crate::analyzer::semantic::service::SemanticAdapterIdentity> {
        None
    }
    /// The persisted blob identity this analyzer's current generation selects
    /// for `file`. An overlay never has a stored identity, and a path whose
    /// key cannot be resolved must make the caller fail closed.
    #[doc(hidden)]
    fn selected_blob_key(&self, _file: &ProjectFile) -> SelectedBlobKey {
        SelectedBlobKey::Unresolved
    }
    /// The adapter's stateless parse-time IR lowerer, when it has one.
    #[doc(hidden)]
    fn parse_time_semantic_lowerer(
        &self,
    ) -> Option<crate::analyzer::semantic::service::ParseTimeSemanticLowerer> {
        None
    }
    /// The files this provider indexed for its language, from the in-memory
    /// generation snapshot.
    ///
    /// Build-phase work (semantic IR ensure) uses this instead of
    /// `CodeUnitIndex::analyzed_files_for_language`: the latter records a
    /// membership read into the caller's ledger, fences the store listing, and
    /// validates paths against the working tree, none of which a request that
    /// is about to ensure persisted IR should pay.
    #[doc(hidden)]
    fn indexed_files_for_semantic_ir(&self) -> Vec<ProjectFile> {
        Vec::new()
    }
    /// Mark this provider's own store as having semantic IR ensured.
    ///
    /// A workspace assembled without a build context has no workspace store
    /// to ensure against, but its delegates may still hold their own store and
    /// raise the debug/test-support
    /// "read without ensure" assertion. Such a view cannot publish IR, so this
    /// records the check as satisfied rather than fabricating rows.
    #[doc(hidden)]
    fn mark_semantic_ir_ensured(&self) {}

    /// An O(1) identity of the view semantic IR readiness depends on: the
    /// live-path snapshot allocation plus a digest of the selected workspace
    /// snapshots, semantic language, and project root.
    ///
    /// A cached readiness proof keyed by this identity, the store's
    /// publication stamp, and the producer epoch stays valid until the
    /// analyzer's live snapshot is replaced or any publication changes.
    /// `Weak` keeps the caller from retaining the snapshot; the allocation
    /// cannot be reused for another snapshot while the weak exists.
    #[doc(hidden)]
    fn semantic_ir_warm_view_identity(
        &self,
    ) -> Option<(
        std::sync::Weak<dyn std::any::Any + Send + Sync>,
        StableDigest,
    )> {
        None
    }
    /// Prepare the file's syntax for this provider's own lowering. This is the
    /// same preparation path the analyzer's parse pipeline uses: it reuses the
    /// prepared-syntax store when warm and enforces the analyzer's project read
    /// slot. `None` means unavailable, refused, over budget or cancelled.
    #[doc(hidden)]
    fn semantic_syntax(
        &self,
        _file: &ProjectFile,
        _max_source_bytes: usize,
        _cancellation: &CancellationToken,
    ) -> Option<(
        Oid,
        Arc<brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree>,
    )> {
        None
    }
    /// Exercise the language lowerer before publication in cross-language tests.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    fn lower_with_budget_for_test(
        &self,
        _file: &ProjectFile,
        _budget: &SemanticBudget,
        _cancellation: &CancellationToken,
    ) -> Result<
        SemanticOutcome<Vec<crate::analyzer::semantic::ProcedureSemanticsParts>>,
        SemanticProviderError,
    > {
        unimplemented!("this provider has no direct language lowerer")
    }
    /// Stable procedure addresses, when the adapter supports inventory without IR.
    fn procedure_inventory(
        &self,
        _file: &ProjectFile,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<Option<SemanticProcedureInventory>, SemanticProviderError> {
        Ok(None)
    }

    /// Capabilities published by the semantic adapter selected for a file.
    /// This metadata is available before lowering so query planning can report
    /// unsupported relations even when the selected relation has no rows.
    fn capabilities(&self) -> SemanticCapabilities {
        SemanticCapabilities::default()
    }

    /// Capture the file's current atomic source snapshot and derive its complete
    /// semantic artifact identity without parsing or lowering procedures.
    ///
    /// A refusal carries the bounded reader's proven minimum source size.
    /// An unavailable provider is distinct from a size refusal.
    fn current_artifact_source(
        &self,
        file: &ProjectFile,
        max_source_bytes: usize,
    ) -> Result<SemanticArtifactSourceOutcome<SemanticArtifactSourceSnapshot>, SemanticProviderError>;

    /// Exact physical storage namespace selected by this provider's adapter
    /// for `file`. This must come from the same adapter that owns the semantic
    /// source snapshot; coarse `Language` cannot distinguish dialect rows.
    fn storage_language_key_for_file(&self, _file: &ProjectFile) -> Option<StorageLanguageKey> {
        None
    }

    /// Derive the complete identity of the file's current atomic source
    /// snapshot without parsing, lowering procedures, or charging semantic
    /// work.
    ///
    /// This is the generation check for handles that cross provider calls. It
    /// uses the same adapter, IR, configuration, and dependency identity as
    /// [`Self::materialize`].
    /// `None` means the current snapshot exceeds `max_source_bytes`; source
    /// access and identity failures remain operational errors.
    fn current_artifact_key(
        &self,
        file: &ProjectFile,
        max_source_bytes: usize,
    ) -> Result<Option<SemanticArtifactKey>, SemanticProviderError> {
        self.current_artifact_source(file, max_source_bytes)
            .and_then(|snapshot| {
                snapshot
                    .map(|snapshot| snapshot.key().clone())
                    .held_or_refused()
            })
    }

    /// Prepare one exact file snapshot, derive its identity, and lower it as
    /// one linearized operation. Implementations cache only complete artifacts.
    fn materialize(
        &self,
        file: &ProjectFile,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<Arc<SemanticArtifact>>, SemanticProviderError>;

    /// The stored partial flows of one procedure of the artifact `key`, from
    /// the file's complete publication. `None` when the language stores none
    /// or the publication does not carry this artifact.
    fn stored_partial_flows(
        &self,
        _file: &ProjectFile,
        _key: &SemanticArtifactKey,
        _procedure: ProcedureId,
    ) -> Result<Option<ProcedurePartialFlows>, SemanticProviderError> {
        Ok(None)
    }

    /// Observe the selected stored publication under one bounded authority check.
    fn stored_semantic_ir_publication_read(
        &self,
        _file: &ProjectFile,
        _subject: [u8; 32],
        _source_byte_cap: Option<usize>,
        _cancellation: &CancellationToken,
    ) -> Result<StoredSemanticIrRead, SemanticProviderError> {
        Ok(StoredSemanticIrRead::Refused)
    }

    /// Admission for an exact stored procedure footprint. Missing authority refuses.
    fn stored_footprint_coverage(
        &self,
        _procedure: &ProcedureHandle,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<crate::analyzer::semantic::FootprintAdmission, SemanticProviderError> {
        Ok(crate::analyzer::semantic::FootprintAdmission::Refused(
            crate::analyzer::semantic::FootprintAdmissionRefusal::CoverageUnavailable,
        ))
    }

    /// Admission for the selected procedure's scoped call/control coverage. Missing authority refuses.
    fn stored_call_control_coverage(
        &self,
        _procedure: &ProcedureHandle,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<crate::analyzer::semantic::FootprintAdmission, SemanticProviderError> {
        Ok(crate::analyzer::semantic::FootprintAdmission::Refused(
            crate::analyzer::semantic::FootprintAdmissionRefusal::CoverageUnavailable,
        ))
    }

    fn selected_procedure_handle(
        &self,
        _file: &ProjectFile,
        _base: &ProcedureHandle,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<super::service::SelectedProcedureHandle>, SemanticProviderError>
    {
        Err(SemanticProviderError::internal(
            "selected handle unavailable".to_owned(),
        ))
    }

    /// Acquire executable semantics and their matching flows as one selection.
    fn selected_procedure_and_flows(
        &self,
        _file: &ProjectFile,
        _base: &ProcedureHandle,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<super::service::CandidateProcedureOutcome<()>, SemanticProviderError> {
        Err(SemanticProviderError::internal(
            "selected procedure acquisition is unavailable".to_owned(),
        ))
    }

    /// The partial flows of an already selected candidate-macro alternate, whose
    /// guarded arena is the artifact of `procedure`. Publications do not store
    /// them: the owner solves them on first use and reuses the result (#10379).
    /// `None` when the artifact carries no prepared arena.
    fn selected_candidate_alternate_flows(
        &self,
        _file: &ProjectFile,
        _procedure: &ProcedureHandle,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<Option<ProcedurePartialFlows>>, SemanticProviderError> {
        Err(SemanticProviderError::internal(
            "selected candidate alternate flows are unavailable".to_owned(),
        ))
    }

    /// Prepare validated guarded alternatives without selecting executable semantics.
    fn stored_candidate_macro_artifact(
        &self,
        _file: &ProjectFile,
        _base: &SemanticArtifact,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<Option<StoredCandidateMacroArtifact>>, SemanticProviderError> {
        Ok(crate::analyzer::semantic::SemanticOutcome::Complete {
            value: None,
            work: crate::analyzer::semantic::SemanticWork::default(),
        })
    }

    /// Decode one procedure from the artifact's complete stored IR rows.
    /// A provider without matching rows returns `None`.
    fn stored_semantic_ir_procedure(
        &self,
        _file: &ProjectFile,
        _key: &SemanticArtifactKey,
        _procedure: ProcedureId,
    ) -> Result<Option<crate::analyzer::semantic::ProcedureSemanticsParts>, SemanticProviderError>
    {
        Ok(None)
    }

    /// Whether the file's complete semantic IR rows carry the artifact `key`
    /// under the active producer epoch. `false` for a language that stores no
    /// rows, and for a file without a complete publication.
    fn has_complete_semantic_ir_rows(
        &self,
        _file: &ProjectFile,
        _key: &SemanticArtifactKey,
    ) -> Result<bool, SemanticProviderError> {
        Ok(false)
    }
}

/// Query-owned guarded artifact. This is preparation only: ordinary artifact
/// handles still select the base. An alternate's partial flows are not stored;
/// the query that selects it solves them (#10379).
pub struct StoredCandidateMacroArtifact {
    pub artifact: Arc<SemanticArtifact>,
}

/// A [`ProgramSemanticsProvider`] for languages whose lowering is not
/// implemented yet.
///
/// Every capability is reported as explicitly [`SemanticOutcome::Unsupported`]
/// rather than left absent, so callers can distinguish "this language cannot do
/// it" from "nothing was materialized". Zero-sized, so a language delegate can
/// hand out `&UNSUPPORTED_PROGRAM_SEMANTICS` without owning a value.
pub struct UnsupportedProgramSemantics;

/// The shared [`UnsupportedProgramSemantics`] instance.
pub static UNSUPPORTED_PROGRAM_SEMANTICS: UnsupportedProgramSemantics = UnsupportedProgramSemantics;

impl ProgramSemanticsProvider for UnsupportedProgramSemantics {
    fn current_artifact_source(
        &self,
        _file: &ProjectFile,
        _max_source_bytes: usize,
    ) -> Result<SemanticArtifactSourceOutcome<SemanticArtifactSourceSnapshot>, SemanticProviderError>
    {
        Ok(SemanticArtifactSourceOutcome::Unavailable)
    }

    fn materialize(
        &self,
        _file: &ProjectFile,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<Arc<SemanticArtifact>>, SemanticProviderError> {
        Ok(SemanticOutcome::Unsupported {
            capability: SemanticCapability::Procedures,
            partial: None,
            work: SemanticWork::default(),
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21670: zero-byte decode lost its transient budget on adoption"
    )]
    fn construction_peak_empty_decode_keeps_physical_budget() {
        use brokk_bifrost_core::execution_memory_budget::{
            ExecutionMemoryBudget, MemoryReservation,
        };
        let memory = ExecutionMemoryBudget::new(100, None);
        let budget = super::SemanticBudget::default().with_execution_memory(memory.clone());
        let peak = memory.begin_scope_peak();
        budget
            .adopt_decode_reservation(MemoryReservation::new_shared_artifact_transient(
                memory.clone(),
            ))
            .unwrap();
        assert!(budget.ensure_decode_reservation(101).is_err());
        assert_eq!(memory.local_live_bytes(), 0);
        budget.ensure_decode_reservation(100).unwrap();
        assert_eq!(memory.local_live_bytes(), 100);
        assert_eq!(memory.local_peak_bytes(), 100);
        assert_eq!(peak.additional_bytes(), 0);
        budget.release_decode_reservation();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21670: memo admission and speculative commits lost artifact peaks"
    )]
    fn memo_hit_logical_peak_is_transactional() {
        use std::sync::Arc;
        let mut cold = super::SemanticBudget::default();
        let before = cold.replay_snapshot();
        cold.record_artifact_peak([1; 32], 75);
        cold.mark_unproven_logical_artifact_peak();
        let admission = cold.memo_admission_since(&before, &Arc::new(()));
        let memory =
            brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited();
        let mut warm = super::SemanticBudget::default().with_execution_memory(memory.clone());
        let outer = warm.replay_snapshot();
        let peak = memory.begin_scope_peak();
        let mut rejected = warm.speculative();
        let _touches = rejected.isolate_memo_touches();
        rejected.admit_memo_hit(&admission).unwrap();
        drop(rejected);
        assert_eq!(peak.additional_bytes(), 0);
        assert!(!peak.replay_unproven());
        assert_eq!(
            warm.capture_memo_fill(&outer)
                .admission
                .construction_receipt
                .entries
                .iter()
                .map(|entry| entry.construction_peak)
                .max()
                .unwrap_or(0),
            0
        );
        assert!(
            !warm
                .capture_memo_fill(&outer)
                .admission
                .construction_receipt
                .unproven
        );
        let mut accepted = warm.speculative();
        let touches = accepted.isolate_memo_touches();
        accepted.admit_memo_hit(&admission).unwrap();
        accepted.commit_memo_touches(touches);
        warm.commit_probe(accepted);
        assert_eq!(peak.additional_bytes(), 75);
        assert!(peak.replay_unproven());
        assert_eq!(
            warm.capture_memo_fill(&outer)
                .admission
                .construction_receipt
                .entries
                .iter()
                .map(|entry| entry.construction_peak)
                .max()
                .unwrap_or(0),
            75
        );
        assert!(
            warm.capture_memo_fill(&outer)
                .admission
                .construction_receipt
                .unproven
        );
        let second_memory =
            brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited();
        let mut direct =
            super::SemanticBudget::default().with_execution_memory(second_memory.clone());
        let direct_peak = second_memory.begin_scope_peak();
        direct.admit_memo_hit(&admission).unwrap();
        assert_eq!(direct_peak.additional_bytes(), 75);
        assert!(direct_peak.replay_unproven());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21670: empty speculative commits must not copy accumulated receipts"
    )]
    fn empty_probe_commits_keep_receipt_shared() {
        let memory =
            brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited();
        let peak = memory.begin_scope_peak();
        let mut budget = super::SemanticBudget::default().with_execution_memory(memory);
        budget.record_artifact_peak([7; 32], 75);
        let receipt = std::sync::Arc::clone(&budget.construction_receipt.layers[0]);
        for _ in 0..100 {
            let probe = budget.speculative();
            budget.commit_probe(probe);
            assert!(std::sync::Arc::ptr_eq(
                &receipt,
                &budget.construction_receipt.layers[0]
            ));
            assert_eq!(budget.construction_receipt.layers.len(), 1);
        }
        assert_eq!(peak.additional_bytes(), 75);
        assert_eq!(peak.finalize_construction_receipt().entries.len(), 1);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21670: nested speculative probes must not copy accumulated deferred receipts"
    )]
    fn nested_speculative_receipts_share_and_commit_deltas() {
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        let memory = ExecutionMemoryBudget::unlimited();
        let scope = memory.begin_scope_peak();
        let mut budget = super::SemanticBudget::default().with_execution_memory(memory);
        let mut outer_probe = budget.speculative();
        super::RECEIPT_COPIED_ENTRIES.with(|count| count.set(0));
        for i in 0_u32..512 {
            let mut key = [0; 32];
            key[..4].copy_from_slice(&i.to_le_bytes());
            let mut inner = outer_probe.speculative();
            if i > 0 {
                assert_eq!(
                    Arc::strong_count(&outer_probe.deferred_receipt.layers[0]),
                    1
                );
            }
            inner.record_artifact_peak(key, 10 + u64::from(i));
            outer_probe.commit_probe(inner);
            assert_eq!(outer_probe.deferred_receipt.layers.len(), 1);
            assert_eq!(super::RECEIPT_COPIED_ENTRIES.with(|count| count.get()), 0);
        }
        let mut rejected = outer_probe.speculative();
        rejected.record_artifact_peak([255; 32], 9000);
        drop(rejected);
        assert_eq!(outer_probe.deferred_receipt.finish().entries.len(), 512);
        assert_eq!(scope.additional_bytes(), 0);
        for i in 0_u32..128 {
            let mut staged = outer_probe.clone();
            let mut key = [1; 32];
            key[..4].copy_from_slice(&i.to_le_bytes());
            staged.record_artifact_peak(key, 600 + u64::from(i));
            outer_probe = staged;
            let mut inner = outer_probe.speculative();
            let mut nested_key = [2; 32];
            nested_key[..4].copy_from_slice(&i.to_le_bytes());
            inner.record_artifact_peak(nested_key, 800 + u64::from(i));
            outer_probe.commit_probe(inner);
        }
        let copied = super::RECEIPT_COPIED_ENTRIES.with(|count| count.get());
        assert!(copied <= 12000, "copied {copied} entries");
        assert_eq!(outer_probe.deferred_receipt.finish().entries.len(), 768);
        assert_eq!(scope.additional_bytes(), 0);
        budget.commit_probe(outer_probe);
        assert_eq!(budget.construction_receipt().entries.len(), 768);
        assert_eq!(scope.additional_bytes(), 927);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21670: staged artifact hits must not quadratically copy receipt maps"
    )]
    fn staged_receipts_share_layers_and_keep_first_entries() {
        use brokk_bifrost_core::execution_memory_budget::{
            ArtifactConstructionReceiptBuilder, ArtifactReceiptEntry,
        };
        super::RECEIPT_COPIED_ENTRIES.with(|count| count.set(0));
        let mut budget = super::SemanticBudget::default();
        for i in 0_u32..512 {
            let mut key = [0; 32];
            key[..4].copy_from_slice(&i.to_le_bytes());
            let mut staged = budget.clone();
            staged.record_artifact_peak(key, u64::from(i) + 1);
            budget = staged;
            assert!(budget.construction_receipt.layers.len() <= 10);
        }
        assert_eq!(budget.construction_receipt().entries.len(), 512);
        let copied = super::RECEIPT_COPIED_ENTRIES.with(|count| count.get());
        assert!(copied <= 6000, "copied {copied} entries");
        let original_layers = budget.construction_receipt.layers.clone();
        for i in 0_u32..512 {
            let mut key = [0; 32];
            key[..4].copy_from_slice(&i.to_le_bytes());
            let mut staged = budget.clone();
            staged.record_artifact_peak(key, 9999);
            assert!(
                staged
                    .construction_receipt
                    .layers
                    .iter()
                    .zip(&original_layers)
                    .all(|(a, b)| Arc::ptr_eq(a, b))
            );
            budget = staged;
        }
        assert_eq!(
            super::RECEIPT_COPIED_ENTRIES.with(|count| count.get()),
            copied
        );
        let mut rejected = budget.clone();
        rejected.record_artifact_peak([255; 32], 100);
        drop(rejected);
        assert_eq!(budget.construction_receipt().entries.len(), 512);
        let mut staged = budget.clone();
        staged.record_artifact_peak([254; 32], 15);
        budget = staged;
        assert!(budget.construction_receipt.layers.len() > 1);
        let mut older = ArtifactConstructionReceiptBuilder::default();
        older.record(ArtifactReceiptEntry {
            key_fingerprint: [253; 32],
            construction_peak: 4,
            live_offset_bytes: 0,
        });
        older.record(ArtifactReceiptEntry {
            key_fingerprint: [0; 32],
            construction_peak: 9999,
            live_offset_bytes: -40,
        });
        budget.record_construction_receipt(&older.finish());
        let result = budget.construction_receipt();
        let first = result
            .entries
            .iter()
            .find(|entry| entry.key_fingerprint == [0; 32])
            .unwrap();
        assert_eq!((first.construction_peak, first.live_offset_bytes), (1, 0));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21670: measured negative offsets must precede fallback touches"
    )]
    fn receipt_snapshot_preserves_negative_self_offset() {
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        let cold = ExecutionMemoryBudget::unlimited();
        let leaf = cold.begin_scope_peak();
        drop(cold.try_reserve(100).unwrap());
        let receipt = leaf.finalize_construction_receipt();
        let memory = ExecutionMemoryBudget::unlimited();
        let baseline = memory.try_reserve(40).unwrap();
        let mut budget = super::SemanticBudget::default().with_execution_memory(memory);
        let snapshot = budget.replay_snapshot();
        drop(baseline);
        budget.record_construction_receipt(&receipt);
        let observed = budget.construction_receipt_since(&snapshot);
        assert_eq!(observed.self_entries.len(), 1);
        assert_eq!(observed.self_entries[0].live_offset_bytes, -40);
        let warm = ExecutionMemoryBudget::unlimited();
        let peak = warm.begin_scope_peak();
        warm.record_scoped_construction_receipt(&observed);
        assert_eq!(peak.additional_bytes(), 60);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21670: partially overlapping memo artifact receipts must count only the missing dependency"
    )]
    fn memo_receipt_partial_overlap_keeps_per_artifact_identity() {
        let mut cold = super::SemanticBudget::default();
        let snapshot = cold.replay_snapshot();
        let mut builder = brokk_bifrost_core::execution_memory_budget::ArtifactConstructionReceiptBuilder::default();
        builder.record(
            brokk_bifrost_core::execution_memory_budget::ArtifactReceiptEntry {
                key_fingerprint: [1; 32],
                construction_peak: 100,
                live_offset_bytes: 0,
            },
        );
        builder.record(
            brokk_bifrost_core::execution_memory_budget::ArtifactReceiptEntry {
                key_fingerprint: [2; 32],
                construction_peak: 90,
                live_offset_bytes: 0,
            },
        );
        builder.record_self(
            brokk_bifrost_core::execution_memory_budget::SelfPeakReceiptEntry {
                origin_id: 999,
                construction_peak: 30,
                live_offset_bytes: 0,
            },
        );
        cold.record_construction_receipt(&builder.finish());
        let admission = cold.memo_admission_since(&snapshot, &std::sync::Arc::new(()));
        let memory =
            brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited();
        let scope = memory.begin_scope_peak();
        memory.record_scoped_artifact_peak([1; 32], 100);
        let _live = memory.try_reserve(20).unwrap();
        let mut warm = super::SemanticBudget::default().with_execution_memory(memory);
        warm.admit_memo_hit(&admission).unwrap();
        assert_eq!(scope.additional_bytes(), 110);
        warm.admit_memo_hit(&admission).unwrap();
        assert_eq!(scope.additional_bytes(), 110);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21670: child charges omitted artifact peaks from parent memo receipts"
    )]
    fn child_charge_propagates_logical_artifact_peak() {
        use std::sync::Arc;
        let mut parent = super::SemanticBudget::default();
        let before = parent.replay_snapshot();
        let mut child = super::SemanticBudget::new_child(parent.limits(), &parent.scope_snapshot());
        child.record_artifact_peak([2; 32], 91);
        child.mark_unproven_logical_artifact_peak();
        parent
            .apply_child_charge(super::SemanticWork::default(), child.into_child_charge())
            .unwrap();
        let admission = parent.memo_admission_since(&before, &Arc::new(()));
        assert_eq!(
            admission
                .construction_receipt
                .entries
                .iter()
                .map(|entry| entry.construction_peak)
                .max()
                .unwrap_or(0),
            91
        );
        assert!(admission.construction_receipt.unproven);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21670: query-only construction disappeared after shared decode"
    )]
    fn construction_peak_preserves_request_owned_after_decode() {
        use brokk_bifrost_core::execution_memory_budget::{
            ExecutionMemoryBudget, MemoryReservation,
        };
        let memory = ExecutionMemoryBudget::new(1000, None);
        let budget = super::SemanticBudget::default().with_execution_memory(memory.clone());
        let peak = memory.begin_scope_peak();
        let mut own = budget.construction_reservation();
        own.reserve(50).unwrap();
        assert_eq!(peak.additional_bytes(), 50);
        drop(own);
        let mut decode = MemoryReservation::new_shared_artifact_transient(memory.clone());
        decode.reserve(100).unwrap();
        budget.adopt_decode_reservation(decode).unwrap();
        budget.ensure_decode_reservation(120).unwrap();
        assert_eq!(peak.additional_bytes(), 50);
        assert_eq!(memory.local_peak_bytes(), 120);
        budget.release_decode_reservation();
        let mut after = budget.construction_reservation();
        after.reserve(75).unwrap();
        assert_eq!(peak.additional_bytes(), 75);
        drop(after);
        let shared =
            super::SemanticBudget::producer().with_shared_artifact_execution_memory(memory.clone());
        let mut shared_guard = shared.construction_reservation();
        shared_guard.reserve(130).unwrap();
        assert_eq!(peak.additional_bytes(), 75);
        assert_eq!(memory.local_peak_bytes(), 130);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#21670: memo hits lost the artifact construction peak")]
    fn memo_logical_artifact_peak_commits_only_accepted_hits() {
        let mut cold = super::SemanticBudget::default();
        let snapshot = cold.replay_snapshot();
        cold.record_artifact_peak([1; 32], 75);
        let fill = cold.capture_memo_fill(&snapshot);
        let execution =
            brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited();
        let mut warm = super::SemanticBudget::default().with_execution_memory(execution.clone());
        let outer = warm.replay_snapshot();
        let peak = execution.begin_scope_peak();
        drop(warm.stage_memo_fill_with(&fill, None).unwrap());
        assert_eq!(peak.additional_bytes(), 0);
        warm.stage_memo_fill_with(&fill, None).unwrap().commit();
        assert_eq!(peak.additional_bytes(), 75);
        assert_eq!(
            warm.capture_memo_fill(&outer)
                .admission
                .construction_receipt
                .entries
                .iter()
                .map(|entry| entry.construction_peak)
                .max()
                .unwrap_or(0),
            75
        );
    }

    use crate::analyzer::semantic::provider::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn construction_peak_counts_overlapping_guards_and_releases_them() {
        for attached in [false, true] {
            let memory = ExecutionMemoryBudget::new(90, None);
            let mut budget = SemanticBudget::uniform(10).unwrap();
            if attached {
                budget = budget.with_execution_memory(Arc::clone(&memory));
            }
            let mut preparation = budget.construction_reservation();
            preparation.reserve(50).unwrap();
            {
                let mut builder = budget.construction_reservation();
                builder.reserve(40).unwrap();
                assert_eq!(budget.lowering_memory().unwrap().lock().unwrap().peak(), 90);
                if attached {
                    assert!(builder.reserve(1).is_err());
                    assert_eq!(builder.bytes(), 40);
                }
            }
            preparation.reserve(10).unwrap();
            assert_eq!(budget.lowering_memory().unwrap().lock().unwrap().peak(), 90);
            drop(preparation);
            assert_eq!(budget.lowering_memory().unwrap().lock().unwrap().live, 0);
        }
    }

    #[test]
    fn settlement_growth_preserves_the_parent_on_refusal() {
        let memory = ExecutionMemoryBudget::new(100, None);
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let outer = budget.construction_scope();
        let mut earlier = budget.construction_reservation();
        earlier.reserve(30).unwrap();
        earlier.hand_over(&budget);
        {
            let _batch = budget.construction_scope();
            budget.settle_procedure_parts(30, 60).unwrap();
            let failure = budget.settle_procedure_parts(30, 71).unwrap_err();
            assert_eq!(failure.attempted_bytes, 11);
            assert_eq!(memory.local_live_bytes(), 90);
        }
        assert_eq!(memory.local_live_bytes(), 30);
        drop(outer);
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    fn preparation_peak_scope_ignores_prior_high_water_and_releases_bookkeeping() {
        let memory = ExecutionMemoryBudget::unlimited();
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        {
            let mut earlier = budget.construction_reservation();
            earlier.reserve(100_000).unwrap();
        }
        let scope = budget.construction_peak_scope().unwrap();
        let mut preparation = budget.construction_reservation();
        preparation.reserve(123).unwrap();
        let snapshot = scope.finish();
        assert_eq!(snapshot.surviving_charge, 123);
        assert!(snapshot.relative_peak >= 123 && snapshot.relative_peak < 100_000);
        assert_eq!(memory.local_live_bytes(), 123);
        drop(preparation);
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    fn preparation_peak_scopes_nest_and_refuse_without_leaking() {
        let denied = ExecutionMemoryBudget::new(0, None);
        let denied_budget = SemanticBudget::producer().with_execution_memory(denied.clone());
        assert!(denied_budget.construction_peak_scope().is_err());
        assert_eq!(denied.local_live_bytes(), 0);

        let memory = ExecutionMemoryBudget::unlimited();
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let outer = budget.construction_peak_scope().unwrap();
        let mut held = budget.construction_reservation();
        held.reserve(31).unwrap();
        {
            let inner = budget.construction_peak_scope().unwrap();
            let mut temporary = budget.construction_reservation();
            temporary.reserve(47).unwrap();
            drop(temporary);
            let snapshot = inner.finish();
            assert_eq!(snapshot.surviving_charge, 0);
            assert!(snapshot.relative_peak >= 47);
        }
        let snapshot = outer.finish();
        assert_eq!(snapshot.surviving_charge, 31);
        assert!(snapshot.relative_peak >= 78);
        drop(held);
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    fn nested_construction_scopes_release_only_their_own_parts_on_unwind() {
        let memory = ExecutionMemoryBudget::new(100, None);
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let add_parts = |bytes| {
            let mut parts = budget.construction_reservation();
            parts.reserve(bytes).unwrap();
            budget
                .lowering_memory()
                .unwrap()
                .lock()
                .unwrap()
                .hand_over_parts(parts.reservation);
        };
        let outer = budget.construction_scope();
        add_parts(10);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _inner = budget.construction_scope();
            add_parts(20);
            assert_eq!(memory.local_live_bytes(), 30);
            panic!("inject a construction failure");
        }));
        assert!(result.is_err());
        assert_eq!(memory.local_live_bytes(), 10);
        drop(outer);
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    fn attaching_execution_memory_does_not_mutate_an_unattached_clone() {
        let original = SemanticBudget::uniform(10).unwrap();
        let attached = original
            .clone()
            .with_execution_memory(ExecutionMemoryBudget::new(1, None));
        assert!(original.execution_memory().is_none());
        assert!(attached.execution_memory().is_some());
        assert!(!Arc::ptr_eq(
            original.lowering_memory().unwrap(),
            attached.lowering_memory().unwrap()
        ));
    }

    #[test]
    fn independent_judged_captures_do_not_share_resident_refusal_history() {
        use brokk_bifrost_core::analyzer::carried_context::EvaluationExecution;
        use brokk_bifrost_core::retention_budget::{AllocationCharge, RetentionBudget};
        let evaluation = Arc::new(EvaluationExecution::default());
        let _evaluation = evaluation.install();
        let mut budget = SemanticBudget::uniform(1).unwrap();
        let over = SemanticWork {
            events: 2,
            ..SemanticWork::default()
        };
        let (first, _) = judge_semantic_refusals(|| {
            let (child, _) = judge_semantic_refusals(|| {
                let refused = AllocationCharge::acquire(&RetentionBudget::new(0), 1);
                assert!(!refused.is_charged());
                assert!(budget.admit(over).is_err());
            });
            assert_eq!(
                child.reuse,
                ReuseVerdict::ExecutionDependent(ExecutionCause::Other)
            );
        });
        assert_eq!(
            first.reuse,
            ReuseVerdict::ExecutionDependent(ExecutionCause::Other)
        );
        let (second, refusal) = judge_semantic_refusals(|| {
            assert!(budget.admit(over).is_err());
        });
        assert!(refusal.is_some());
        assert_eq!(
            second.reuse,
            ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
        );
        assert_eq!(evaluation.resident_refusals(), 1);
    }

    #[test]
    #[hardwon("#11445: aggregate replay retained transient provider failure")]
    fn typed_provider_failures_reach_the_evaluation_collector_before_formatting() {
        use brokk_bifrost_core::analyzer::carried_context::EvaluationExecution;
        let execution = Arc::new(EvaluationExecution::default());
        let _scope = execution.install();
        let error = SemanticProviderError::source_access("selected source unavailable");
        assert!(!execution.verdict().is_content());
        assert!(error.to_string().contains("selected source unavailable"));
    }

    #[test]
    #[hardwon(
        "#16289: a rounded evidence weight entered the resident census and changed request admission"
    )]
    fn candidate_evidence_census_takes_the_payload_and_retention_the_rounded_size() {
        use crate::analyzer::semantic::service::artifact_exclusive_retained_bytes;
        use crate::analyzer::semantic::*;
        let key = SemanticArtifactKey::new(
            WorkspaceMountId::hash_bytes(b"evidence"),
            WorkspaceRelativePath::try_from_path(std::path::Path::new("evidence.rs")).unwrap(),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"evidence"),
            },
            AdapterSemanticsVersion::new("evidence", StableDigest::sha256(b"evidence")).unwrap(),
            SemanticIrVersion::current(),
            ConfigurationFingerprint::hash_bytes(b"evidence"),
            DependencyFingerprint::hash_bytes(b"evidence"),
        );
        let mut artifact = SemanticArtifact::try_new(key, Default::default(), vec![]).unwrap();
        let census = artifact.work();
        let before = artifact_exclusive_retained_bytes(&artifact);
        // A payload of 1000 bytes whose retention charge is larger.
        artifact.attach_candidate_evidence(Arc::new(()), 1000, 2048);
        assert_eq!(
            artifact.work().owned_text_bytes,
            census.owned_text_bytes + 1000,
            "the census counts the exact payload, which decides admission"
        );
        assert_eq!(artifact.candidate_evidence_retained_bytes(), 2048);
        let evidence_allocation = brokk_bifrost_core::allocation_size::conservative_heap_bytes(
            2048 + 2 * size_of::<usize>(),
        ) as u64;
        assert!(
            artifact_exclusive_retained_bytes(&artifact) >= before + evidence_allocation,
            "the retention weight covers the rounded evidence allocation"
        );
    }

    #[test]
    #[hardwon("#21670: already-admitted artifact hits must populate later snapshot peaks")]
    fn charged_artifact_hits_record_each_new_scope() {
        use crate::analyzer::semantic::*;
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        let key = SemanticArtifactKey::new(
            WorkspaceMountId::hash_bytes(b"peak-hit"),
            WorkspaceRelativePath::try_from_path(std::path::Path::new("peak.rs")).unwrap(),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"peak-hit"),
            },
            AdapterSemanticsVersion::new("peak-hit", StableDigest::sha256(b"peak-hit")).unwrap(),
            SemanticIrVersion::current(),
            ConfigurationFingerprint::hash_bytes(b"peak-hit"),
            DependencyFingerprint::hash_bytes(b"peak-hit"),
        );
        let mut artifact = SemanticArtifact::try_new(key, Default::default(), vec![]).unwrap();
        artifact.set_construction_peak(100);
        let artifact = Arc::new(artifact);
        let memory = ExecutionMemoryBudget::unlimited();
        let mut budget = SemanticBudget::default().with_execution_memory(memory.clone());
        budget.charge_complete_artifact(&artifact).unwrap();
        assert!(budget.has_charged_allocation(&artifact));
        for held_hit in [false, true] {
            let snapshot = budget.replay_snapshot();
            let peak = memory.begin_scope_peak();
            if held_hit {
                budget.admit_held_artifact(&artifact).unwrap();
            } else {
                budget.charge_complete_artifact(&artifact).unwrap();
            }
            assert_eq!(peak.additional_bytes(), 100);
            let held = memory.try_reserve(40).unwrap();
            if held_hit {
                budget.admit_held_artifact(&artifact).unwrap();
            } else {
                budget.charge_complete_artifact(&artifact).unwrap();
            }
            assert_eq!(peak.additional_bytes(), 100);
            let receipt = budget.construction_receipt_since(&snapshot);
            assert!(receipt.entries.iter().any(|entry| entry.key_fingerprint
                == *artifact.construction_peak_key().as_bytes()
                && entry.construction_peak == 100));
            drop(held);
        }
    }

    #[test]
    #[hardwon("#10972: review: a warm candidate arena skipped current-budget admission")]
    fn candidate_arena_hits_admit_the_complete_census_at_both_edges() {
        use crate::analyzer::semantic::*;
        let key = SemanticArtifactKey::new(
            WorkspaceMountId::hash_bytes(b"arena"),
            WorkspaceRelativePath::try_from_path(std::path::Path::new("arena.rs")).unwrap(),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"arena"),
            },
            AdapterSemanticsVersion::new("arena", StableDigest::sha256(b"arena")).unwrap(),
            SemanticIrVersion::current(),
            ConfigurationFingerprint::hash_bytes(b"arena"),
            DependencyFingerprint::hash_bytes(b"arena"),
        );
        let build = || {
            let mut artifact =
                SemanticArtifact::try_new(key.clone(), Default::default(), vec![]).unwrap();
            artifact.include_candidate_census(SemanticWork {
                evidence: 7,
                nested_entries: 11,
                ..Default::default()
            });
            artifact.attach_candidate_evidence(Arc::new(()), 1024, 1024);
            Arc::new(artifact)
        };
        let base = build();
        let held = base
            .try_candidate_arena(|| Ok::<_, ()>(Some(build())))
            .unwrap()
            .unwrap();
        let mut first = SemanticBudget::default();
        first.charge_complete_artifact(&held).unwrap();
        let census = held.work();
        let mut warm_budgets = Vec::new();
        for cap in [census.owned_text_bytes - 1, census.owned_text_bytes] {
            let limits = SemanticWork {
                owned_text_bytes: cap,
                ..SemanticBudget::default().limits()
            };
            let cold = build();
            let warm = base
                .try_candidate_arena(|| panic!("live arena must hit"))
                .unwrap_or_else(|_: ()| unreachable!())
                .unwrap();
            let mut cold_budget = SemanticBudget::new(limits).unwrap();
            let mut warm_budget = SemanticBudget::new(limits).unwrap();
            let cold_result = cold_budget.charge_complete_artifact(&cold);
            let warm_result = warm_budget.charge_complete_artifact(&warm);
            assert_eq!(warm_result, cold_result);
            assert_eq!(warm_budget.resident(), cold_budget.resident());
            assert_eq!(
                warm_budget.resident_artifacts.len(),
                cold_budget.resident_artifacts.len()
            );
            assert_eq!(warm_result.is_ok(), cap == census.owned_text_bytes);
            drop(cold);
            assert_eq!(cold_budget.resident(), SemanticWork::default());
            drop(warm);
            // The first consumer still holds the warm allocation.
            warm_budgets.push(warm_budget);
        }
        drop(held);
        first.reconcile_residency();
        assert_eq!(first.resident(), SemanticWork::default());
        assert!(first.resident_artifacts.is_empty());
        for mut budget in warm_budgets {
            budget.reconcile_residency();
            assert_eq!(budget.resident(), SemanticWork::default());
            assert!(budget.resident_artifacts.is_empty());
        }
    }

    #[cfg(feature = "test-support")]
    #[test]
    #[hardwon("#9737: census attributed retained candidate bytes to the base artifact")]
    fn retention_census_counts_retained_candidate_artifact_once_with_its_own_charge() {
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use brokk_bifrost_core::retention_census::{AllocationAccounting, RetentionCensus};

        use crate::analyzer::semantic::*;

        let key = SemanticArtifactKey::new(
            WorkspaceMountId::hash_bytes(b"retained-candidate-census"),
            WorkspaceRelativePath::try_from_path(std::path::Path::new("candidate.rs")).unwrap(),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"retained-candidate-census"),
            },
            AdapterSemanticsVersion::new(
                "retained-candidate-census",
                StableDigest::sha256(b"retained-candidate-census"),
            )
            .unwrap(),
            SemanticIrVersion::current(),
            ConfigurationFingerprint::hash_bytes(b"retained-candidate-census"),
            DependencyFingerprint::hash_bytes(b"retained-candidate-census"),
        );
        let base = std::sync::Arc::new(
            SemanticArtifact::try_new(key.clone(), Default::default(), vec![]).unwrap(),
        );
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let candidate = base
            .try_candidate_arena(|| {
                let mut candidate =
                    SemanticArtifact::try_new(key, Default::default(), vec![]).unwrap();
                candidate.attach_candidate_evidence(std::sync::Arc::new(()), 1024, 1024);
                candidate.charge_guarded_arena(&budget);
                Ok::<_, ()>(Some(std::sync::Arc::new(candidate)))
            })
            .unwrap()
            .unwrap();
        assert!(!base.charge.is_charged());
        assert!(candidate.charge.is_charged());
        let retained_candidate = base
            .retained_candidate_arena_for_test()
            .expect("charged candidate is retained by its base");
        assert!(std::sync::Arc::ptr_eq(&candidate, &retained_candidate));

        let mut census = RetentionCensus::new();
        base.retention_census_for_test(&mut census, "semantic.candidate.base");
        candidate.retention_census_for_test(&mut census, "semantic.candidate.direct");
        let report = census.finish();

        // Each artifact is weighed beyond its own base container, which is a
        // separate allocation counted once by identity (two artifacts here, so
        // two containers).
        let base_bytes =
            crate::analyzer::semantic::service::artifact_exclusive_retained_bytes(&base);
        let candidate_bytes =
            crate::analyzer::semantic::service::artifact_exclusive_retained_bytes(&candidate);
        let containers = base.base_retained_bytes() + candidate.base_retained_bytes();
        assert_ne!(base_bytes, candidate_bytes);
        let artifact_groups = report
            .allocation_groups
            .iter()
            .filter(|group| group.kind == Some("semantic-artifact"))
            .collect::<Vec<_>>();
        assert_eq!(artifact_groups.len(), 2);

        let base_group = artifact_groups
            .iter()
            .find(|group| group.estimated_bytes == Some(base_bytes))
            .expect("base has its own estimate");
        assert_eq!(
            base_group.accounting,
            Some(AllocationAccounting::OutsideBudget)
        );
        assert_eq!(base_group.families, ["semantic.candidate.base"]);

        let candidate_group = artifact_groups
            .iter()
            .find(|group| group.estimated_bytes == Some(candidate_bytes))
            .expect("candidate has its own estimate");
        assert_eq!(
            candidate_group.accounting,
            Some(AllocationAccounting::AlreadyBudgeted)
        );
        assert!(
            candidate_group
                .families
                .contains(&"semantic.candidate.base")
        );
        assert!(
            candidate_group
                .families
                .contains(&"semantic.candidate.direct")
        );
        assert_eq!(
            report
                .allocation_groups
                .iter()
                .filter(|group| group.kind == Some("semantic-artifact-base"))
                .count(),
            2
        );
        assert_eq!(
            report.union.known_bytes,
            base_bytes + candidate_bytes + containers
        );
    }

    #[test]
    fn provider_without_store_refuses_publication_read() {
        let file = ProjectFile::new(std::env::temp_dir(), "sample.rs");
        let result = UnsupportedProgramSemantics.stored_semantic_ir_publication_read(
            &file,
            [0; 32],
            None,
            &CancellationToken::default(),
        );
        assert!(matches!(result, Ok(StoredSemanticIrRead::Refused)));
    }

    #[test]
    #[hardwon("#10403: a refusal that truncated one unit cut every later unit on the ledger short")]
    fn refusal_mark_scopes_a_stop_to_the_unit_that_caused_it() {
        let cancellation = CancellationToken::default();
        let over = SemanticWork {
            program_points: 2,
            ..SemanticWork::default()
        };
        let mut budget = SemanticBudget::uniform(1).unwrap();
        // Unit one is refused.
        assert!(budget.admit(over).is_err());
        // Without a mark every later request on the ledger still sees the stop.
        assert!(SemanticRequest::new(&mut budget, &cancellation).stop_observed());
        // A request that starts after the refusal does not count it as its own.
        let mark = budget.refusal_mark();
        assert!(
            !SemanticRequest::new(&mut budget, &cancellation)
                .observing_refusals_since(mark.clone())
                .stop_observed()
        );
        // A refusal during the request is its own.
        assert!(budget.admit(over).is_err());
        assert!(
            SemanticRequest::new(&mut budget, &cancellation)
                .observing_refusals_since(mark.clone())
                .stop_observed()
        );
        assert_eq!(budget.refusals_since(&mark), 1);
        // A staged request keeps the mark; one over a child budget, which
        // counts from zero, sees all of its own refusals.
        let request =
            SemanticRequest::new(&mut budget, &cancellation).observing_refusals_since(mark.clone());
        let mut staged_copy = request.budget.clone();
        assert!(request.staged(&mut staged_copy).stop_observed());
        let mut child = SemanticBudget::uniform(1).unwrap();
        assert!(child.admit(over).is_err());
        let request =
            SemanticRequest::new(&mut budget, &cancellation).observing_refusals_since(mark.clone());
        assert!(request.staged(&mut child).stop_observed());
        assert_eq!(child.refusals_since(&mark), 1);
    }

    #[test]
    #[hardwon(
        "#10530: a replayed Output unit passed on its retained census while a fresh run is refused at the transient peak"
    )]
    fn replay_checks_the_transient_peak_not_only_the_retained_census() {
        let evidence = |rows: usize| SemanticWork {
            evidence: rows,
            ..SemanticWork::default()
        };
        let mut generous = SemanticBudget::uniform(100).unwrap();
        let before = generous.replay_snapshot();
        // A computation that needs 80 rows while it runs and keeps 10.
        generous.admit(evidence(80)).unwrap();
        generous.release_admission(evidence(70));
        let replay = generous.replay_since(&before);
        assert_eq!(replay.retained.evidence, 10);
        assert_eq!(replay.resident_peak.evidence, 80);

        // A tighter ledger fits the 10 retained rows but a fresh run would be
        // refused at 80, so the replay must be too, and must say so the same way.
        let mut tight = SemanticBudget::uniform(50).unwrap();
        assert!(tight.check_admission(replay.retained).is_ok());
        assert!(!tight.replay_product_fits(replay));
        assert!(tight.replay_product(replay).is_err());
        assert_eq!(
            tight.resident().evidence,
            0,
            "a refused replay admits nothing"
        );
        let mut fresh = SemanticBudget::uniform(50).unwrap();
        assert!(fresh.admit(evidence(80)).is_err());
        assert_eq!(
            tight
                .first_refusal()
                .map(|refusal| refusal.exceeded.dimension()),
            fresh
                .first_refusal()
                .map(|refusal| refusal.exceeded.dimension()),
            "the replay and the fresh run are refused on the same lane"
        );

        // A ledger with room for the peak replays it and keeps only the retained rows.
        let mut roomy = SemanticBudget::uniform(90).unwrap();
        assert!(roomy.replay_product_fits(replay));
        roomy.replay_product(replay).unwrap();
        assert_eq!(roomy.resident().evidence, 10);
        // A descriptor built without a measurement checks only what it retains.
        let unmeasured = SemanticBudgetReplay {
            retained: evidence(10),
            ..SemanticBudgetReplay::default()
        };
        assert!(
            SemanticBudget::uniform(10)
                .unwrap()
                .replay_product_fits(unmeasured)
        );
    }

    fn evidence_rows(rows: usize) -> SemanticWork {
        SemanticWork {
            evidence: rows,
            ..SemanticWork::default()
        }
    }

    #[test]
    #[hardwon(
        "#10530: a product computed through a root child was replayed without the peak its child needed"
    )]
    fn replay_checks_the_peak_of_an_absorbed_root_child() {
        // The parent already holds 10 rows when the measured computation starts.
        let mut parent = SemanticBudget::uniform(100).unwrap();
        parent.admit(evidence_rows(10)).unwrap();
        let before = parent.replay_snapshot();
        // The root runs beside those 10 rows: it needs 60 more while it runs
        // and keeps 10 behind a cache owner.
        let mut root = SemanticBudget::new_root_child(&parent);
        root.admit(evidence_rows(60)).unwrap();
        root.release_admission(evidence_rows(60));
        let kept = root.replay_snapshot();
        root.admit(evidence_rows(10)).unwrap();
        let owner = Arc::new(());
        root.bind_replay_holder(&owner, &kept);
        parent.absorb_root_work(root);
        let replay = parent.replay_since(&before);
        assert_eq!(replay.retained.evidence, 10);
        assert_eq!(replay.resident_peak.evidence, 60);

        // A fresh run on a ledger of 50 is refused when the root asks for its
        // 60 beside the parent's 10. The replay must be refused on the same lane.
        let mut fresh = SemanticBudget::uniform(50).unwrap();
        fresh.admit(evidence_rows(10)).unwrap();
        let mut fresh_root = SemanticBudget::new_root_child(&fresh);
        assert!(fresh_root.admit(evidence_rows(60)).is_err());
        let mut tight = SemanticBudget::uniform(50).unwrap();
        assert!(tight.check_admission(replay.retained).is_ok());
        assert!(!tight.replay_product_fits(replay));
        assert_eq!(
            tight
                .replay_product(replay)
                .map_err(|exceeded| exceeded.dimension()),
            Err(fresh_root.first_refusal().unwrap().exceeded.dimension())
        );
    }

    #[test]
    #[hardwon(
        "#10530: a product computed through an applied child charge was replayed without the peak its child needed"
    )]
    fn replay_checks_the_peak_of_an_applied_child_charge() {
        let mut parent = SemanticBudget::uniform(100).unwrap();
        parent.admit(evidence_rows(10)).unwrap();
        let before = parent.replay_snapshot();
        // An independent child carved from the remaining allowance needs 60 and
        // keeps 5.
        let mut child =
            SemanticBudget::new_carved_child(parent.remaining(), &parent.scope_snapshot());
        child.admit(evidence_rows(60)).unwrap();
        child.release_admission(evidence_rows(55));
        parent
            .apply_child_charge(SemanticWork::default(), child.into_child_charge())
            .unwrap();
        let replay = parent.replay_since(&before);
        assert_eq!(replay.retained.evidence, 5);
        assert_eq!(replay.resident_peak.evidence, 60);
        let mut tight = SemanticBudget::uniform(50).unwrap();
        assert!(tight.check_admission(replay.retained).is_ok());
        assert!(!tight.replay_product_fits(replay));
        assert!(tight.replay_product(replay).is_err());
    }

    #[test]
    #[hardwon("#15461: a rejected staged memo replay must not touch an enclosing admission")]
    fn staged_memo_fill_publishes_dependency_touches_only_on_commit() {
        let owner = Arc::new(());
        let mut budget = SemanticBudget::uniform(100).unwrap();
        budget.admit(evidence_rows(10)).unwrap();
        budget.track_replay_holder(&owner, evidence_rows(10));
        let fill_start = budget.replay_snapshot();
        assert!(budget.has_replay_holder(&owner));
        let fill = budget.capture_memo_fill(&fill_start);
        drop(fill_start);
        let enclosing = budget.replay_snapshot();
        let result_owner = Arc::new(());
        let before = budget.memo_admission_since(&enclosing, &result_owner);
        let before_replay = budget.replay_since(&enclosing);

        drop(budget.stage_memo_fill_with(&fill, None).unwrap());
        let rejected = budget.memo_admission_since(&enclosing, &result_owner);
        assert_eq!(
            rejected.owners.keys().collect::<HashSet<_>>(),
            before.owners.keys().collect::<HashSet<_>>()
        );
        assert_eq!(
            rejected.artifacts.keys().collect::<HashSet<_>>(),
            before.artifacts.keys().collect::<HashSet<_>>()
        );
        assert_eq!(rejected.acquired_owners, before.acquired_owners);
        assert_eq!(rejected.acquired_artifacts, before.acquired_artifacts);
        assert_eq!(rejected.transient_peak, before.transient_peak);
        assert_eq!(budget.replay_since(&enclosing), before_replay);

        budget.stage_memo_fill_with(&fill, None).unwrap().commit();
        let accepted = budget.memo_admission_since(&enclosing, &result_owner);
        assert!(
            accepted
                .owners
                .contains_key(&(Arc::as_ptr(&owner) as usize))
        );
    }

    #[test]
    fn memo_fill_raw_identity_follows_child_charge() {
        let mut parent = SemanticBudget::uniform(100).unwrap();
        let mut child = SemanticBudget::new_child(parent.limits(), &parent.scope_snapshot());
        let before = child.replay_snapshot();
        child.admit(evidence_rows(30)).unwrap();
        let fill = child.capture_memo_fill(&before);
        child.mark_memo_fill(&fill);
        parent
            .apply_child_charge(SemanticWork::default(), child.into_child_charge())
            .unwrap();
        assert_eq!(parent.resident(), evidence_rows(30));
        parent.replay_memo_fill_with(&fill, None).unwrap();
        assert_eq!(parent.resident(), evidence_rows(30));
        parent.release_transient_residency();
        parent.replay_memo_fill_with(&fill, None).unwrap();
        assert_eq!(parent.resident(), evidence_rows(30));
        parent.release_transient_residency();
        let scratch = parent.scratch_mark();
        parent.replay_memo_fill_with(&fill, None).unwrap();
        parent.release_scratch_since(&scratch);
        assert_eq!(parent.resident(), SemanticWork::default());
        parent.replay_memo_fill_with(&fill, None).unwrap();
        assert_eq!(parent.resident(), evidence_rows(30));
    }

    #[test]
    #[hardwon(
        "#15461: memo hits dropped a fill's unowned retained rows, so a budget-boundary unit completed warm but stopped cold"
    )]
    fn memo_fill_replays_unowned_retained_rows() {
        for owned in [false, true] {
            let owner = Arc::new(());
            let mut cold = SemanticBudget::uniform(100).unwrap();
            let before = cold.replay_snapshot();
            cold.admit(evidence_rows(60)).unwrap();
            if owned {
                cold.track_replay_holder(&owner, evidence_rows(60));
            }
            let fill = cold.capture_memo_fill(&before);
            let mut warm = SemanticBudget::uniform(150).unwrap();
            warm.replay_memo_fill_with(&fill, None).unwrap();
            assert_eq!(warm.resident(), cold.resident());
            if owned {
                warm.replay_memo_fill_with(&fill, None).unwrap();
                assert_eq!(warm.resident(), cold.resident());
            }
            let mut constrained = SemanticBudget::uniform(100).unwrap();
            constrained.admit(evidence_rows(41)).unwrap();
            assert!(constrained.replay_memo_fill_with(&fill, None).is_err());
            assert_eq!(constrained.resident(), evidence_rows(41));
            assert_eq!(constrained.refusal_count(), 0);
            assert_eq!(
                constrained.refusal_origins(),
                SemanticRefusalOrigins::default()
            );
            assert!(constrained.admit(evidence_rows(60)).is_err());
        }

        // Only the retained check rejects this hit: the dependency and peak
        // probe has nothing to restore. A rejected probe is a miss and must
        // leave no refusal origin on the live budget.
        let mut cold = SemanticBudget::uniform(100).unwrap();
        let before = cold.replay_snapshot();
        let mut fill = cold.capture_memo_fill(&before);
        fill.work.retained = evidence_rows(60);
        let mut constrained = SemanticBudget::uniform(100).unwrap();
        constrained.admit(evidence_rows(41)).unwrap();
        assert!(constrained.replay_memo_fill_with(&fill, None).is_err());
        assert_eq!(constrained.resident(), evidence_rows(41));
        assert_eq!(constrained.refusal_count(), 0);
        assert_eq!(
            constrained.refusal_origins(),
            SemanticRefusalOrigins::default()
        );
    }

    #[test]
    #[hardwon(
        "#15461: inherited projection owners died between output units and prevented memo hits"
    )]
    fn memo_hit_reanchors_inherited_owner_to_already_resident_allocation() {
        use crate::analyzer::semantic::service::{
            SemanticAdapterIdentity, semantic_artifact_key_from_content,
        };
        use crate::analyzer::semantic::{ContentIdentity, DependencyFingerprint, ProcedureId};

        struct Reacquirer {
            owner: Option<Arc<Vec<u8>>>,
            procedure: crate::analyzer::semantic::DurableProcedureKey,
            census: SemanticWork,
        }
        impl MemoDependencyReacquirer for Reacquirer {
            fn hold_source(
                &self,
                _: &MemoSourceDependency,
                _: usize,
            ) -> Result<MemoDependencyGuard, MemoDependencyRefusal> {
                self.owner
                    .as_ref()
                    .map(|owner| MemoDependencyGuard::new(owner.clone(), self.census, None))
                    .ok_or(MemoDependencyRefusal::MissingDependency)
            }
            fn resident_payload_projection(
                &self,
                procedure: &crate::analyzer::semantic::DurableProcedureKey,
                _artifact: &Weak<SemanticArtifact>,
            ) -> Result<MemoDependencyGuard, MemoDependencyRefusal> {
                if procedure != &self.procedure {
                    return Err(MemoDependencyRefusal::MissingDependency);
                }
                self.hold_source(
                    &MemoSourceDependency {
                        procedure: procedure.clone(),
                        acquisition: MemoSourceAcquisition::Hold,
                    },
                    0,
                )
            }
        }
        let file = ProjectFile::new(std::env::temp_dir(), "reanchor.rs");
        let artifact = semantic_artifact_key_from_content(
            &file,
            brokk_bifrost_core::analyzer::model::LanguageDialect::Standard(
                brokk_bifrost_core::analyzer::model::Language::Rust,
            ),
            ContentIdentity::from_digest(StableDigest::sha256(b"source")),
            None,
            SemanticAdapterIdentity::for_adapter(
                "test",
                b"1",
                b"",
                DependencyFingerprint::from_digest(StableDigest::sha256(b"")),
            ),
        )
        .unwrap();
        let procedure = (
            artifact,
            ProcedureId::new(0),
            crate::analyzer::semantic::ProcedureInterpretation::Base,
        );
        let artifact = Arc::new(
            SemanticArtifact::try_new(procedure.0.clone(), Default::default(), vec![]).unwrap(),
        );
        let other_artifact = Arc::new(
            SemanticArtifact::try_new(procedure.0.clone(), Default::default(), vec![]).unwrap(),
        );
        let digest = StableDigest::sha256(b"full projection");
        let census = evidence_rows(20);
        for projection in [true, false] {
            let old = Arc::new(vec![0]);
            let mut cold = SemanticBudget::uniform(100).unwrap();
            let empty_snapshot = cold.replay_snapshot();
            cold.admit(census).unwrap();
            cold.track_replay_holder(&old, census);
            if projection {
                cold.record_payload_projection_reacquisition(
                    &old,
                    procedure.clone(),
                    digest,
                    vec![Arc::downgrade(&artifact)],
                    vec![],
                    vec![StableDigest::sha256(b"provenance")],
                );
            } else {
                cold.record_source_reacquisition(
                    &old,
                    MemoSourceDependency {
                        procedure: procedure.clone(),
                        acquisition: MemoSourceAcquisition::Hold,
                    },
                );
            }
            let snapshot = cold.replay_snapshot();
            assert!(cold.has_replay_holder(&old));
            let fill = cold.capture_memo_fill(&snapshot);
            let acquired_fill = cold.capture_memo_fill(&empty_snapshot);
            let mut overfull_fill = fill.clone();
            overfull_fill.work.retained = evidence_rows(81);
            drop(old);
            drop(cold);

            for case in if projection { 0..9 } else { 0..1 } {
                let current = Arc::new(vec![1]);
                let mut hit = SemanticBudget::uniform(100).unwrap();
                if case != 4 {
                    hit.admit(census).unwrap();
                    hit.track_replay_holder(&current, census);
                    if projection {
                        hit.record_payload_projection_reacquisition(
                            &current,
                            procedure.clone(),
                            if case == 2 {
                                StableDigest::sha256(b"different")
                            } else {
                                digest
                            },
                            vec![Arc::downgrade(if case == 6 {
                                &other_artifact
                            } else {
                                &artifact
                            })],
                            vec![],
                            vec![if case == 8 {
                                StableDigest::sha256(b"different provenance")
                            } else {
                                StableDigest::sha256(b"provenance")
                            }],
                        );
                    }
                }
                let before = hit.replay_snapshot();
                let before_resident = hit.resident();
                let reacquirer = Reacquirer {
                    owner: (case != 1).then(|| current.clone()),
                    procedure: procedure.clone(),
                    census: if case == 3 { evidence_rows(21) } else { census },
                };
                let selected_fill = match case {
                    5 => &acquired_fill,
                    7 => &overfull_fill,
                    _ => &fill,
                };
                let result = hit.replay_memo_fill_with(selected_fill, Some(&reacquirer));
                if case == 0 || case == 5 {
                    result.unwrap();
                    assert_eq!(hit.resident(), before_resident);
                    let touched = before.owner.lock().unwrap();
                    assert_eq!(touched.owners.len(), 1);
                    assert!(touched.owners.contains(&(Arc::as_ptr(&current) as usize)));
                } else {
                    if case == 7 {
                        assert!(matches!(
                            result,
                            Err(SemanticMemoAdmissionMiss::Residency(_))
                        ));
                    } else {
                        assert!(matches!(
                            result,
                            Err(SemanticMemoAdmissionMiss::MissingDependency)
                        ));
                    }
                    assert_eq!(hit.resident(), before_resident);
                    assert!(before.owner.lock().unwrap().owners.is_empty());
                }
                assert_eq!(hit.refusal_count(), 0);
                assert_eq!(hit.refusal_origins(), SemanticRefusalOrigins::default());
            }
        }
    }

    #[test]
    #[hardwon(
        "#15461: reacquiring an already-resident source during a memo hit charged it twice and leaked the second charge"
    )]
    fn acquired_source_reanchor_refunds_the_single_resident_charge() {
        use crate::analyzer::semantic::service::{
            SemanticAdapterIdentity, semantic_artifact_key_from_content,
        };
        use crate::analyzer::semantic::{ContentIdentity, DependencyFingerprint, ProcedureId};

        struct Sources(Weak<Vec<u8>>);
        impl MemoDependencyReacquirer for Sources {
            fn hold_source(
                &self,
                _: &MemoSourceDependency,
                _: usize,
            ) -> Result<MemoDependencyGuard, MemoDependencyRefusal> {
                let source = self
                    .0
                    .upgrade()
                    .ok_or(MemoDependencyRefusal::MissingDependency)?;
                Ok(MemoDependencyGuard::new(
                    source,
                    SemanticWork {
                        source_bytes: 20,
                        ..Default::default()
                    },
                    None,
                ))
            }
        }
        let file = ProjectFile::new(std::env::temp_dir(), "acquired-source.rs");
        let artifact = semantic_artifact_key_from_content(
            &file,
            brokk_bifrost_core::analyzer::model::LanguageDialect::Standard(
                brokk_bifrost_core::analyzer::model::Language::Rust,
            ),
            ContentIdentity::hash_bytes(b"source"),
            None,
            SemanticAdapterIdentity::for_adapter(
                "test",
                b"1",
                b"",
                DependencyFingerprint::hash_bytes(b""),
            ),
        )
        .unwrap();
        let dependency = MemoSourceDependency {
            procedure: (
                artifact,
                ProcedureId::new(0),
                crate::analyzer::semantic::ProcedureInterpretation::Base,
            ),
            acquisition: MemoSourceAcquisition::Hold,
        };
        let old_source = Arc::new(vec![0_u8; 20]);
        let mut cold = SemanticBudget::uniform(100).unwrap();
        let before = cold.replay_snapshot();
        cold.hold_source(&old_source, 20).unwrap();
        cold.record_source_reacquisition(&old_source, dependency);
        let fill = cold.capture_memo_fill(&before);
        assert!(
            fill.admission
                .acquired_owners
                .contains(&(Arc::as_ptr(&old_source) as usize))
        );
        drop(old_source);
        drop(cold);

        let source = Arc::new(vec![0_u8; 20]);
        let source_key = Arc::as_ptr(&source) as usize;
        let mut hit = SemanticBudget::uniform(40).unwrap();
        let baseline = evidence_rows(7);
        hit.admit(baseline).unwrap();
        hit.hold_source(&source, 20).unwrap();
        let before = hit.replay_snapshot();
        let already_resident = hit.resident();
        hit.replay_memo_fill_with(&fill, Some(&Sources(Arc::downgrade(&source))))
            .unwrap();
        assert_eq!(hit.resident(), already_resident);
        assert!(before.owner.lock().unwrap().owners.contains(&source_key));
        assert_eq!(hit.refusal_count(), 0);
        assert_eq!(hit.refusal_origins(), SemanticRefusalOrigins::default());
        drop(source);
        hit.reconcile_residency();
        assert_eq!(hit.resident(), baseline);
        assert_eq!(hit.ledger.used(), baseline);
        assert!(!hit.resident_owners.contains_key(&source_key));
    }

    #[test]
    #[hardwon(
        "#16158: repeated memo hits reacquired an expired Hold source and pinned a second allocation"
    )]
    fn repeated_source_reanchor_reuses_the_live_replacement() {
        use crate::analyzer::semantic::service::{
            SemanticAdapterIdentity, semantic_artifact_key_from_content,
        };
        use crate::analyzer::semantic::{ContentIdentity, DependencyFingerprint, ProcedureId};

        struct Sources {
            calls: std::cell::Cell<usize>,
            lifetime: Weak<()>,
        }
        impl MemoDependencyReacquirer for Sources {
            fn hold_source(
                &self,
                _: &MemoSourceDependency,
                _: usize,
            ) -> Result<MemoDependencyGuard, MemoDependencyRefusal> {
                self.calls.set(self.calls.get() + 1);
                Ok(MemoDependencyGuard::new(
                    Arc::new(vec![0_u8; 20]),
                    SemanticWork {
                        source_bytes: 20,
                        ..Default::default()
                    },
                    Some(self.lifetime.clone()),
                ))
            }
        }
        let file = ProjectFile::new(std::env::temp_dir(), "acquired-source.rs");
        let artifact = semantic_artifact_key_from_content(
            &file,
            brokk_bifrost_core::analyzer::model::LanguageDialect::Standard(
                brokk_bifrost_core::analyzer::model::Language::Rust,
            ),
            ContentIdentity::hash_bytes(b"source"),
            None,
            SemanticAdapterIdentity::for_adapter(
                "test",
                b"1",
                b"",
                DependencyFingerprint::hash_bytes(b""),
            ),
        )
        .unwrap();
        let dependency = MemoSourceDependency {
            procedure: (
                artifact,
                ProcedureId::new(0),
                crate::analyzer::semantic::ProcedureInterpretation::Base,
            ),
            acquisition: MemoSourceAcquisition::Hold,
        };
        // Exercise both inherited dependencies and dependencies acquired by
        // the fill, whose admission occurs after the transient-peak check.
        for acquired in [false, true] {
            let old_source = Arc::new(vec![0_u8; 20]);
            let old_key = Arc::as_ptr(&old_source) as usize;
            let mut cold = SemanticBudget::uniform(100).unwrap();
            let empty = cold.replay_snapshot();
            cold.hold_source(&old_source, 20).unwrap();
            cold.record_source_reacquisition(&old_source, dependency.clone());
            let before = if acquired {
                empty
            } else {
                cold.replay_snapshot()
            };
            assert!(cold.has_replay_holder(&old_source));
            let fill = cold.capture_memo_fill(&before);
            assert_eq!(fill.admission.acquired_owners.contains(&old_key), acquired);
            drop(old_source);
            drop(cold);

            let lifetime = Arc::new(());
            let sources = Sources {
                calls: std::cell::Cell::new(0),
                lifetime: Arc::downgrade(&lifetime),
            };
            let mut hit = SemanticBudget::uniform(50).unwrap();
            let baseline = evidence_rows(7);
            hit.admit(baseline).unwrap();
            hit.replay_memo_fill_with(&fill, Some(&sources)).unwrap();
            assert_eq!(sources.calls.get(), 1);
            assert_eq!(hit.resident().source_bytes, 20);
            let first_resident = hit.resident();
            let before_second = hit.replay_snapshot();
            hit.replay_memo_fill_with(&fill, Some(&sources)).unwrap();
            assert_eq!(sources.calls.get(), 1);
            assert_eq!(hit.resident(), first_resident);
            assert_eq!(hit.resident_owners.len(), 1);
            let live_key = *hit.resident_owners.keys().next().unwrap();
            assert_ne!(live_key, old_key);
            assert!(
                before_second
                    .owner
                    .lock()
                    .unwrap()
                    .owners
                    .contains(&live_key)
            );
            assert_eq!(hit.refusal_count(), 0);
            assert_eq!(hit.refusal_origins(), SemanticRefusalOrigins::default());

            drop(lifetime);
            hit.reconcile_residency();
            assert_eq!(hit.resident(), baseline);
            assert_eq!(hit.ledger.used(), baseline);
            assert!(hit.resident_owners.is_empty());
            assert!(hit.reanchored_owners.is_empty());
        }
    }

    #[test]
    #[hardwon(
        "#15461: a consumer pin taken between a memo hit's retained precheck and its replay panicked and recorded a shared refusal"
    )]
    fn memo_fill_replay_is_a_miss_when_a_consumer_pin_changes_the_balance() {
        use crate::analyzer::semantic::capabilities::SemanticCapabilities;
        use crate::analyzer::semantic::service::{
            CachedSemanticArtifact, SemanticAdapterIdentity, semantic_artifact_key_from_content,
        };
        use crate::analyzer::semantic::{ContentIdentity, DependencyFingerprint};
        let file = ProjectFile::new(std::env::temp_dir(), "pin_race.rs");
        let key = semantic_artifact_key_from_content(
            &file,
            brokk_bifrost_core::analyzer::model::LanguageDialect::Standard(
                brokk_bifrost_core::analyzer::model::Language::Rust,
            ),
            ContentIdentity::from_digest(StableDigest::sha256(b"source")),
            None,
            SemanticAdapterIdentity::for_adapter(
                "test",
                b"1",
                b"",
                DependencyFingerprint::from_digest(StableDigest::sha256(b"")),
            ),
        )
        .unwrap();
        let artifact = Arc::new(
            crate::analyzer::semantic::SemanticArtifact::try_new(
                key,
                SemanticCapabilities::default(),
                Vec::new(),
            )
            .unwrap(),
        );
        let census = artifact.work();
        let largest = SemanticBudgetDimension::ALL
            .iter()
            .map(|dimension| census.get(*dimension))
            .max()
            .unwrap();
        assert_ne!(largest, 0, "the artifact has a census");
        // Only the complete-artifact cache holds the artifact, so the live
        // budget's resident balance leaves its census out.
        let cached = CachedSemanticArtifact::new(&artifact);
        drop(artifact);
        let mut live = SemanticBudget::uniform(2 * largest).unwrap();
        live.admit_artifact_rows(census).unwrap();
        live.track_resident_artifact(cached.arc());
        let balance = live.used();

        // The fill retains rows that fit beside nothing, but not beside the
        // artifact once a consumer holds it.
        let mut cold = SemanticBudget::uniform(1).unwrap();
        let before = cold.replay_snapshot();
        let mut fill = cold.capture_memo_fill(&before);
        fill.work.retained = SemanticWork::uniform(largest + 1);
        // A consumer holds the artifact when its dependencies are admitted, so
        // it stays registered. It lets go before the retained check, which then
        // passes, and holds it again before the replay's own reconciliation
        // counts it.
        let pinned = std::rc::Rc::new(std::cell::RefCell::new(vec![cached.arc().clone()]));
        let cached_allocation = Arc::downgrade(cached.arc());
        let holder = std::rc::Rc::clone(&pinned);
        let mut calls = 0;
        MEMO_HIT_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                calls += 1;
                match calls {
                    1 => holder.borrow_mut().clear(),
                    2 => holder.borrow_mut().push(
                        cached_allocation
                            .upgrade()
                            .expect("cache holds the artifact"),
                    ),
                    _ => unreachable!("one admission and one replay"),
                }
            }));
        });
        let result = live.replay_memo_fill_with(&fill, None);
        MEMO_HIT_HOOK.with(|slot| slot.borrow_mut().take());
        assert_eq!(pinned.borrow().len(), 1, "the pin was retaken mid-replay");
        assert!(matches!(
            result,
            Err(SemanticMemoAdmissionMiss::Residency(_))
        ));
        assert_eq!(live.used(), balance);
        assert_eq!(live.refusal_count(), 0);
        assert_eq!(live.refusal_origins(), SemanticRefusalOrigins::default());
    }

    #[test]
    #[hardwon("#10893: dropped policy source sessions prevented every warm summary hit")]
    fn expired_source_reacquisition_preserves_cold_peak_edges() {
        use crate::analyzer::semantic::service::{
            SemanticAdapterIdentity, semantic_artifact_key_from_content,
        };
        use crate::analyzer::semantic::{ContentIdentity, DependencyFingerprint, ProcedureId};
        struct Sources {
            lifetime: Option<Weak<()>>,
        }
        impl MemoDependencyReacquirer for Sources {
            fn hold_source(
                &self,
                _: &MemoSourceDependency,
                _: usize,
            ) -> Result<MemoDependencyGuard, MemoDependencyRefusal> {
                Ok(MemoDependencyGuard::new(
                    Arc::new(vec![0_u8; 20]),
                    SemanticWork {
                        source_bytes: 20,
                        ..Default::default()
                    },
                    self.lifetime.clone(),
                ))
            }
        }
        let sources = Sources { lifetime: None };
        let file = ProjectFile::new(std::env::temp_dir(), "reacquire.rs");
        let key = semantic_artifact_key_from_content(
            &file,
            brokk_bifrost_core::analyzer::model::LanguageDialect::Standard(
                brokk_bifrost_core::analyzer::model::Language::Rust,
            ),
            ContentIdentity::from_digest(StableDigest::sha256(b"source")),
            None,
            SemanticAdapterIdentity::for_adapter(
                "test",
                b"1",
                b"",
                DependencyFingerprint::from_digest(StableDigest::sha256(b"")),
            ),
        )
        .unwrap();
        let source = SemanticWork {
            source_bytes: 20,
            ..Default::default()
        };
        let scratch = SemanticWork {
            source_bytes: 80,
            ..Default::default()
        };
        for inherited in [false, true] {
            let owner = Arc::new(vec![0_u8; 20]);
            let mut fill = SemanticBudget::uniform(150).unwrap();
            if inherited {
                fill.hold_source(&owner, 20).unwrap();
            }
            let before = fill.replay_snapshot();
            fill.hold_source(&owner, 20).unwrap();
            fill.record_source_reacquisition(
                &owner,
                MemoSourceDependency {
                    procedure: (
                        key.clone(),
                        ProcedureId::new(0),
                        crate::analyzer::semantic::ProcedureInterpretation::Base,
                    ),
                    acquisition: MemoSourceAcquisition::Hold,
                },
            );
            fill.admit(scratch).unwrap();
            fill.release_admission(scratch);
            let admission = fill.capture_memo_fill(&before);
            drop(owner);
            drop(fill);
            for limit in [99, 100] {
                let mut warm = SemanticBudget::uniform(limit).unwrap();
                let accepted = warm
                    .replay_memo_fill_with(&admission, Some(&sources))
                    .is_ok();
                let mut cold = SemanticBudget::uniform(limit).unwrap();
                let owner = Arc::new(vec![0_u8; 20]);
                cold.hold_source(&owner, 20).unwrap();
                assert_eq!(cold.admit(scratch).is_ok(), accepted);
                assert_eq!(accepted, limit == 100);
                assert_eq!(warm.refusal_count(), 0);
                assert_eq!(warm.refusal_origins(), SemanticRefusalOrigins::default());
                if accepted {
                    cold.release_admission(scratch);
                    assert_eq!(warm.resident(), source);
                    assert_eq!(warm.resident(), cold.resident());
                    assert_eq!(warm.resident_peak(), cold.resident_peak());
                    assert_eq!(warm.resident_owners.len(), cold.resident_owners.len());
                    let mut parent = SemanticBudget::uniform(limit).unwrap();
                    let mut child = SemanticBudget::new_root_child(&parent);
                    child
                        .replay_memo_fill_with(&admission, Some(&sources))
                        .unwrap();
                    parent.absorb_root_work(child);
                    assert_eq!(parent.resident(), source);
                    parent.release_resident();
                    assert!(parent.reacquired.is_empty());
                    let provider = Arc::new(());
                    let scoped = Sources {
                        lifetime: Some(Arc::downgrade(&provider)),
                    };
                    let mut region = SemanticBudget::uniform(limit).unwrap();
                    region
                        .replay_memo_fill_with(&admission, Some(&scoped))
                        .unwrap();
                    let staging = region.clone();
                    drop(provider);
                    assert_eq!(region.resident(), SemanticWork::default());
                    assert_eq!(staging.resident(), SemanticWork::default());
                } else {
                    assert_eq!(warm.resident(), SemanticWork::default());
                    assert!(warm.reacquired.is_empty());
                }
            }
        }
    }

    #[test]
    #[hardwon("#19639: filtered memo admissions retained large empty owner tables")]
    fn memo_admission_does_not_clone_excluded_owner_capacity() {
        let mut budget = SemanticBudget::default();
        let holders: Vec<_> = (0..128).map(|_| Arc::new(0u64)).collect();
        for holder in &holders {
            budget.track_replay_holder(holder, evidence_rows(1));
        }
        let before = budget.replay_snapshot();
        let result = Arc::new(());
        let mut old = (*budget.resident_owners).clone();
        old.remove(&(Arc::as_ptr(&result) as usize));
        old.retain(|key, (owner, _)| owner.strong_count() > 0 && !before.owners.contains_key(key));
        let admission = budget.memo_admission_since(&before, &result);
        assert!(old.is_empty());
        assert_eq!(admission.owners.len(), old.len());
        assert_eq!(admission.owners.capacity(), 0);
        assert_eq!(admission.artifacts.entries.capacity(), 0);
        assert_eq!(admission.artifacts.components.capacity(), 0);
        assert_eq!(admission.inherited_components.capacity(), 0);
        assert_eq!(admission.acquired_owners.capacity(), 0);
        assert_eq!(admission.acquired_artifacts.capacity(), 0);
    }

    #[test]
    #[hardwon("#10893: a warm memo hit completed where a cold fill stopped on transient residency")]
    fn memo_admission_preserves_cold_transient_and_dependency_stops() {
        let mut fill = SemanticBudget::uniform(150).unwrap();
        let before = fill.replay_snapshot();
        fill.admit(evidence_rows(80)).unwrap();
        fill.release_admission(evidence_rows(80));
        fill.admit(evidence_rows(1)).unwrap();
        let result = Arc::new(());
        let admission = fill.memo_admission_since(&before, &result);
        for limit in [79, 80] {
            let mut warm = SemanticBudget::uniform(limit).unwrap();
            let accepted = warm.admit_memo_hit(&admission).is_ok();
            assert_eq!(accepted, limit == 80);
            assert_eq!(warm.refusal_count(), 0, "a speculative miss is not a stop");
            assert_eq!(warm.refusal_origins(), SemanticRefusalOrigins::default());
            assert_eq!(warm.resident(), SemanticWork::default());
            let mut cold = SemanticBudget::uniform(limit).unwrap();
            assert_eq!(cold.admit(evidence_rows(80)).is_ok(), accepted);
        }

        // Acquisitions inside the interval are already in its peak.
        let dependency = Arc::new(());
        let mut fill = SemanticBudget::uniform(150).unwrap();
        let before = fill.replay_snapshot();
        fill.admit_held(evidence_rows(20)).unwrap();
        fill.track_replay_holder(&dependency, evidence_rows(20));
        fill.admit(evidence_rows(80)).unwrap();
        fill.release_admission(evidence_rows(80));
        let admission = fill.memo_admission_since(&before, &Arc::new(()));
        for limit in [99, 100] {
            let mut warm = SemanticBudget::uniform(limit).unwrap();
            let accepted = warm.admit_memo_hit(&admission).is_ok();
            let mut cold = SemanticBudget::uniform(limit).unwrap();
            cold.admit_held(evidence_rows(20)).unwrap();
            cold.track_replay_holder(&dependency, evidence_rows(20));
            assert_eq!(cold.admit(evidence_rows(80)).is_ok(), accepted);
            assert_eq!(accepted, limit == 100);
            assert_eq!(warm.refusal_count(), 0);
            if accepted {
                cold.release_admission(evidence_rows(80));
                assert_eq!(warm.resident(), cold.resident());
            } else {
                assert_eq!(warm.resident(), SemanticWork::default());
            }
        }

        // A cache-only result must be evicted on a miss before the cold fill
        // starts. Otherwise its old 400 rows falsely refuse a 480-row fill.
        let mut cache = HashMap::new();
        let mut warm = SemanticBudget::uniform(600).unwrap();
        let before = warm.replay_snapshot();
        warm.admit(evidence_rows(480)).unwrap();
        warm.release_admission(evidence_rows(80));
        let holder = Arc::new(());
        warm.bind_replay_holder(&holder, &before);
        let admission = warm.memo_admission_since(&before, &holder);
        cache.insert(0, holder);
        assert!(warm.admit_memo_hit(&admission).is_err());
        assert_eq!(warm.refusal_count(), 0);
        drop(cache.remove(&0).unwrap());
        let before = warm.replay_snapshot();
        warm.admit(evidence_rows(480)).unwrap();
        warm.release_admission(evidence_rows(80));
        let holder = Arc::new(());
        warm.bind_replay_holder(&holder, &before);
        let mut cold = SemanticBudget::uniform(600).unwrap();
        cold.admit(evidence_rows(480)).unwrap();
        cold.release_admission(evidence_rows(80));
        assert_eq!(warm.resident(), cold.resident());
        assert_eq!(warm.refusal_count(), cold.refusal_count());

        // The fill inherited this dependency. Its interval peak alone omits it.
        let dependency = Arc::new(());
        let mut fill = SemanticBudget::uniform(150).unwrap();
        fill.admit(evidence_rows(100)).unwrap();
        fill.track_replay_holder(&dependency, evidence_rows(100));
        let untouched = Arc::new(());
        fill.admit_held(evidence_rows(20)).unwrap();
        fill.track_replay_holder(&untouched, evidence_rows(20));
        let before = fill.replay_snapshot();
        assert!(fill.has_replay_holder(&dependency));
        fill.admit(evidence_rows(1)).unwrap();
        let result = Arc::new(());
        let admission = fill.memo_admission_since(&before, &result);
        assert!(
            !admission
                .owners
                .contains_key(&(Arc::as_ptr(&untouched) as usize))
        );
        for limit in [100, 101] {
            let mut warm = SemanticBudget::uniform(limit).unwrap();
            let accepted = warm.admit_memo_hit(&admission).is_ok();
            assert_eq!(accepted, limit == 101);
            assert_eq!(warm.refusal_count(), 0);
            assert_eq!(warm.refusal_origins(), SemanticRefusalOrigins::default());
            let mut cold = SemanticBudget::uniform(limit).unwrap();
            cold.admit_held(evidence_rows(100)).unwrap();
            cold.track_replay_holder(&dependency, evidence_rows(100));
            assert_eq!(cold.check_admission(evidence_rows(1)).is_ok(), accepted);
            if accepted {
                assert_eq!(warm.resident(), cold.resident());
                assert_eq!(
                    warm.resident_owners.keys().collect::<Vec<_>>(),
                    cold.resident_owners.keys().collect::<Vec<_>>()
                );
            } else {
                assert_eq!(warm.resident(), SemanticWork::default());
            }
        }
        drop(dependency);
        let expired = Arc::new(());
        let mut fill = SemanticBudget::uniform(150).unwrap();
        fill.admit(evidence_rows(100)).unwrap();
        fill.track_replay_holder(&expired, evidence_rows(100));
        let before = fill.replay_snapshot();
        assert!(fill.has_replay_holder(&expired));
        drop(expired);
        fill.admit(evidence_rows(1)).unwrap();
        let expired_admission = fill.memo_admission_since(&before, &Arc::new(()));
        assert!(
            SemanticBudget::uniform(50)
                .unwrap()
                .admit_memo_hit(&expired_admission)
                .is_err()
        );
        let mut fresh = SemanticBudget::uniform(150).unwrap();
        assert!(matches!(
            fresh.admit_memo_hit(&admission),
            Err(SemanticMemoAdmissionMiss::MissingDependency)
        ));
    }

    #[test]
    #[hardwon(
        "#10530: a second lookup of a resident cached product was refused for scratch room it never allocates"
    )]
    fn a_repeat_lookup_of_a_resident_product_needs_no_transient_room() {
        // A refinement that kept 400 rows but needed 80 more while it was derived.
        let descriptor_with_scratch = || SemanticBudgetReplay {
            retained: evidence_rows(400),
            resident_peak: evidence_rows(480),
            ..SemanticBudgetReplay::default()
        };
        let mut budget = SemanticBudget::uniform(600).unwrap();
        // A 400-row refinement whose derivation held no more than it keeps.
        let before = budget.replay_snapshot();
        budget.admit(evidence_rows(400)).unwrap();
        let owner = Arc::new(());
        budget.bind_replay_holder(&owner, &before);
        let descriptor = budget.replay_since(&before);
        assert_eq!(descriptor.retained.evidence, 400);
        assert_eq!(descriptor.resident_peak.evidence, 400);
        // The product is resident, so the second lookup allocates nothing and
        // is not refused although 400 more rows would not fit under 600.
        let (replay, already_held) = budget.replay_for_holder(&owner, descriptor);
        assert!(already_held);
        assert_eq!(replay.retained, SemanticWork::default());
        assert_eq!(replay.resident_peak, SemanticWork::default());
        budget.replay_continuation(replay).unwrap();
        assert_eq!(budget.resident().evidence, 400);
        // A cached product that is not resident needs room for its returned
        // rows, but not for the scratch its derivation used.
        let stranger = Arc::new(());
        let (replay, already_held) = budget.replay_for_holder(&stranger, descriptor);
        assert!(!already_held);
        assert_eq!(replay.retained.evidence, 400);
        assert_eq!(replay.resident_peak, SemanticWork::default());
        assert!(
            !budget.replay_product_fits(replay),
            "400 more do not fit beside 400"
        );
        let mut roomy = SemanticBudget::uniform(450).unwrap();
        let (replay, _) = roomy.replay_for_holder(&stranger, descriptor_with_scratch());
        assert!(roomy.replay_product_fits(replay));
        roomy.replay_continuation(replay).unwrap();
    }

    #[test]
    #[hardwon(
        "#10530: an expired holder inflated the peak recorded for the interval that enclosed a replay"
    )]
    fn an_expired_holder_does_not_inflate_the_recorded_peak() {
        let inner = SemanticBudgetReplay {
            retained: evidence_rows(50),
            resident_peak: evidence_rows(50),
            ..SemanticBudgetReplay::default()
        };
        // The holder was admitted before the interval and expires inside it.
        let mut budget = SemanticBudget::uniform(100).unwrap();
        let before_holder = budget.replay_snapshot();
        budget.admit(evidence_rows(60)).unwrap();
        let holder = Arc::new(());
        budget.bind_replay_holder(&holder, &before_holder);
        drop(before_holder);
        let outer = budget.replay_snapshot();
        drop(holder);
        budget.replay_product(inner).unwrap();
        let enclosing = budget.replay_since(&outer);
        assert_eq!(enclosing.resident_peak.evidence, 50);
        assert!(
            SemanticBudget::uniform(100)
                .unwrap()
                .replay_product_fits(enclosing)
        );

        // The holder was admitted inside the interval and expires inside it.
        let mut budget = SemanticBudget::uniform(100).unwrap();
        let outer = budget.replay_snapshot();
        let before_holder = budget.replay_snapshot();
        budget.admit(evidence_rows(60)).unwrap();
        let holder = Arc::new(());
        budget.bind_replay_holder(&holder, &before_holder);
        drop(holder);
        budget.replay_product(inner).unwrap();
        let enclosing = budget.replay_since(&outer);
        // 60 while the holder lived, then 50 on its own: never 110.
        assert_eq!(enclosing.resident_peak.evidence, 60);
        assert!(
            SemanticBudget::uniform(100)
                .unwrap()
                .replay_product_fits(enclosing)
        );
    }

    #[test]
    #[hardwon(
        "#10530: a root's inherited holder expiring hid the rows the root then used, so its replay passed where recomputing refuses"
    )]
    fn a_root_reports_its_own_peak_when_an_inherited_holder_expires() {
        let mut parent = SemanticBudget::uniform(100).unwrap();
        let held = parent.replay_snapshot();
        parent.admit(evidence_rows(80)).unwrap();
        let inherited = Arc::new(());
        parent.bind_replay_holder(&inherited, &held);
        drop(held);
        let before = parent.replay_snapshot();
        let mut root = SemanticBudget::new_root_child(&parent);
        drop(inherited);
        // The inherited 80 are gone; the root needs 60 temporary rows of its own.
        root.admit(evidence_rows(60)).unwrap();
        root.release_admission(evidence_rows(60));
        parent.absorb_root_work(root);
        let replay = parent.replay_since(&before);
        assert_eq!(replay.resident_peak.evidence, 60);
        // Recomputing on a ledger of 50 refuses the root's 60; so must the replay.
        let mut fresh = SemanticBudget::uniform(50).unwrap();
        let mut fresh_root = SemanticBudget::new_root_child(&fresh);
        assert!(fresh_root.admit(evidence_rows(60)).is_err());
        assert!(fresh.replay_product(replay).is_err());
    }

    #[test]
    #[hardwon(
        "#10530: sibling children carved from the same allowance could together exceed the limit without a refusal, so their replay was refused where the live run was not"
    )]
    fn children_that_do_not_fit_together_are_refused_when_applied() {
        let mut parent = SemanticBudget::uniform(100).unwrap();
        parent.admit(evidence_rows(10)).unwrap();
        let before = parent.replay_snapshot();
        let scope = parent.scope_snapshot();
        // Both children are carved from the same 90 remaining rows.
        let mut first = SemanticBudget::new_carved_child(parent.remaining(), &scope);
        let mut second = SemanticBudget::new_carved_child(parent.remaining(), &scope);
        first.admit(evidence_rows(60)).unwrap();
        first.release_admission(evidence_rows(50));
        // The second child needs 90 at its peak and keeps only 5, so its
        // retained rows fit and only its peak does not.
        second.admit(evidence_rows(90)).unwrap();
        second.release_admission(evidence_rows(85));
        let first = first.into_child_charge();
        let second = second.into_child_charge();

        parent
            .apply_child_charge(SemanticWork::default(), first)
            .unwrap();
        assert_eq!(parent.resident().evidence, 20);
        // 20 held + the second child's 90 is 110 on a limit of 100.
        assert!(
            parent
                .check_child_charge(SemanticWork::default(), &second)
                .is_err()
        );
        assert!(
            parent
                .apply_child_charge(SemanticWork::default(), second)
                .is_err()
        );
        assert!(parent.first_refusal().is_some());
        assert_eq!(
            parent.resident().evidence,
            20,
            "a refused child admits nothing"
        );
        // The live run recorded only what it really held, and its replay agrees.
        let replay = parent.replay_since(&before);
        assert_eq!(replay.resident_peak.evidence, 60);
        assert!(
            SemanticBudget::uniform(80)
                .unwrap()
                .replay_product_fits(replay)
        );
        assert!(
            !SemanticBudget::uniform(50)
                .unwrap()
                .replay_product_fits(replay)
        );
    }

    #[test]
    #[hardwon(
        "#10530: a child under an allowance of its own was recorded beside its parent, so a stored product depended on the balance it was replayed on"
    )]
    fn an_independent_child_does_not_add_its_peak_beside_its_parent() {
        let mut parent = SemanticBudget::uniform(100).unwrap();
        parent.admit(evidence_rows(10)).unwrap();
        let before = parent.replay_snapshot();
        // An allowance of its own that happens to be within what the parent has
        // left, as a class-set root's engine allotment can be.
        let scope = parent.scope_snapshot();
        let mut applied = SemanticBudget::new_child(evidence_rows(60), &scope);
        applied.admit(evidence_rows(60)).unwrap();
        applied.release_admission(evidence_rows(55));
        parent.admit(evidence_rows(40)).unwrap();
        // 50 held + the child's 60 is over the limit, and that is not its concern.
        parent
            .apply_child_charge(SemanticWork::default(), applied.into_child_charge())
            .unwrap();
        let mut absorbed = SemanticBudget::new_child(evidence_rows(60), &scope);
        absorbed.admit(evidence_rows(60)).unwrap();
        absorbed.release_admission(evidence_rows(60));
        parent.absorb_root_work(absorbed);
        let replay = parent.replay_since(&before);
        // Only the parent's own 40 and the child's 5 kept rows are on the record.
        assert_eq!(replay.resident_peak.evidence, 45);
    }

    #[test]
    #[hardwon(
        "#10530: a child's discarded staged work kept its peak from the observers but not from the peak the child reports to its parent"
    )]
    fn a_childs_retained_staged_work_keeps_its_peak_for_the_parent() {
        let mut parent = SemanticBudget::uniform(100).unwrap();
        let before = parent.replay_snapshot();
        let mut root = SemanticBudget::new_root_child(&parent);
        // The staging copy admits 60 rows and is discarded, as the heap oracle
        // does when its publication is interrupted.
        let mut staged = root.clone();
        staged.admit(evidence_rows(60)).unwrap();
        root.retain_performed_work(&staged);
        parent.absorb_root_work(root);
        let replay = parent.replay_since(&before);
        assert_eq!(replay.resident_peak.evidence, 60);
        let mut fresh = SemanticBudget::uniform(50).unwrap();
        let fresh_root = SemanticBudget::new_root_child(&fresh);
        let mut fresh_staged = fresh_root.clone();
        assert!(fresh_staged.admit(evidence_rows(60)).is_err());
        assert!(fresh.replay_product(replay).is_err());
    }

    #[test]
    #[hardwon("#8389: refused replay preflight recorded a refusal on the live budget")]
    fn replay_fit_does_not_record_a_refusal() {
        let mut budget = SemanticBudget::uniform(2).unwrap();
        let replay = SemanticBudgetReplay {
            retained: SemanticWork {
                events: 3,
                ..SemanticWork::default()
            },
            ..SemanticBudgetReplay::default()
        };
        assert!(!budget.replay_product_fits(replay));
        assert_eq!(budget.refusal_count(), 0);
        assert!(budget.first_refusal().is_none());
        assert!(budget.replay_product(replay).is_err());
        assert_eq!(budget.refusal_count(), 1);
        assert!(budget.first_refusal().is_some());
    }

    #[test]
    #[hardwon("#7421: a revived cached consumer kept an artifact after its census was refunded")]
    fn reconciliation_uses_one_observation_for_refund_and_retention() {
        let census = SemanticWork {
            program_points: 7,
            ..SemanticWork::default()
        };
        let mut entries = HashMap::from([(0, ((), census))]);
        let mut used = census;
        let mut observations = 0;
        refund_expired_residents(&mut entries, &mut used, |_| {
            observations += 1;
            // The first observation sees only cache pins. A concurrent policy
            // takes the artifact before a second observation would run.
            observations > 1
        });
        assert_eq!(observations, 1);
        assert!(entries.is_empty());
        assert_eq!(used, SemanticWork::default());
        // A later consumer has no retained admission and must pay again.
        entries.insert(0, ((), census));
        used = used.conservative_add(census);
        refund_expired_residents(&mut entries, &mut used, |_| true);
        assert_eq!(entries.len(), 1);
        assert_eq!(used, census);
        refund_expired_residents(&mut entries, &mut used, |_| false);
        assert_eq!(used, SemanticWork::default());
    }

    #[test]
    #[hardwon("#5113: failed refinement derivations left scratch admitted after return")]
    fn temporary_derivation_admissions_close_on_success_and_error() {
        let mut budget = SemanticBudget::uniform(100).expect("positive grant");
        let held = SemanticWork {
            nested_entries: 5,
            ..SemanticWork::default()
        };
        budget.admit(held).expect("outer held rows");
        for fail in [false, true] {
            let result = budget.with_temporary_admissions(|budget| {
                budget.admit(SemanticWork {
                    nested_entries: 20,
                    ..SemanticWork::default()
                })?;
                budget.charge_work(SemanticWork {
                    events: 10,
                    ..SemanticWork::default()
                });
                if fail {
                    budget.admit(SemanticWork {
                        nested_entries: 100,
                        ..SemanticWork::default()
                    })?;
                }
                Ok::<_, SemanticBudgetExceeded>(7)
            });
            assert_eq!(result.is_err(), fail);
            assert_eq!(budget.resident(), held);
        }
        assert_eq!(budget.resident_peak().nested_entries, 25);
        assert_eq!(budget.used().nested_entries, 45);
        assert_eq!(budget.root_work_peak().events, 20);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5113: mixed cached charges filled resident lanes and lost independent root allowances"
    )]
    fn budget_replay_keeps_independent_roots_and_never_refuses_work() {
        let events = |events| SemanticWork {
            events,
            ..SemanticWork::default()
        };
        let mut cold = SemanticBudget::uniform(10).unwrap();
        let before = cold.replay_snapshot();
        let mut first = SemanticBudget::new_root_child(&cold);
        first.admit(events(6)).unwrap();
        first.charge_work(events(7));
        assert_eq!(first.resident().events, 6);
        first.release_resident();
        cold.absorb_root_work(first);
        let mut second = SemanticBudget::new_root_child(&cold);
        second.charge_work(events(8));
        cold.absorb_root_work(second);
        let replay = cold.replay_since(&before);
        assert_eq!(replay.cumulative.events, 21);
        assert_eq!(replay.root_work_peak.events, 8);
        assert_eq!(replay.retained.events, 0);
        let mut warm = SemanticBudget::uniform(10).unwrap();
        warm.replay_product(replay).unwrap();
        assert_eq!(warm.used(), cold.used());
        assert_eq!(warm.root_work_peak(), cold.root_work_peak());
        assert_eq!(warm.resident().events, 0);
        let mut narrow = SemanticBudget::uniform(7).unwrap();
        narrow.replay_product(replay).unwrap();
        assert_eq!(narrow.used(), cold.used());
        assert_eq!(narrow.root_work_peak().events, 8);
        assert_eq!(narrow.resident(), SemanticWork::default());
        let mut interrupted = SemanticBudget::uniform(10).unwrap();
        let mut staged = interrupted.clone();
        staged.admit(events(6)).unwrap();
        staged.charge_work(events(7));
        interrupted.retain_performed_work(&staged);
        assert_eq!(interrupted.resident().events, 0);
        assert_eq!(interrupted.used().events, 13);
        assert_eq!(interrupted.root_work_peak().events, 7);
        interrupted.charge_work(events(4));
        assert_eq!(interrupted.root_work_peak().events, 11);
        assert!(interrupted.first_refusal().is_none());
        let mut query = SemanticBudget::uniform(10).unwrap();
        let before = query.replay_snapshot();
        for amount in [7, 8] {
            let mut child = SemanticBudget::new_child(query.remaining(), &query.scope_snapshot());
            child.charge_work(events(amount));
            query
                .apply_child_charge(SemanticWork::default(), child.into_child_charge())
                .unwrap();
        }
        let replay = query.replay_since(&before);
        assert_eq!(replay.cumulative.events, 15);
        assert_eq!(replay.root_work_peak.events, 8);
        let mut warm = SemanticBudget::uniform(10).unwrap();
        warm.replay_product(replay).unwrap();
        assert_eq!(query.used(), warm.used());
        assert_eq!(query.root_work_peak(), warm.root_work_peak());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5113: prepared source scans accumulated as resident debt after session release"
    )]
    fn source_admissions_transfer_only_with_their_actual_holder() {
        let mut parent = SemanticBudget::uniform(10).unwrap();
        let parent_source = Arc::new(());
        parent.admit_source(&parent_source, 8).unwrap();
        let mut root = SemanticBudget::new_root_child(&parent);
        root.admit_source(&parent_source, 8).unwrap();
        assert_eq!(root.resident().source_bytes, 8);
        assert_eq!(
            root.used().source_bytes,
            0,
            "the root took over a live admission"
        );
        drop(root);
        let scope = parent.scope_snapshot();
        let mut independent_work = SemanticBudget::new_child(parent.remaining(), &scope);
        independent_work.charge_work(SemanticWork {
            source_bytes: 9,
            ..Default::default()
        });
        assert_eq!(independent_work.root_work_peak().source_bytes, 9);
        let mut probe = SemanticBudget::new_child(parent.remaining(), &scope);
        assert!(
            probe.admit_source(&parent_source, 8).is_err(),
            "a continuation has no unowned source credit"
        );
        let mut child = SemanticBudget::new_child(parent.remaining(), &scope);
        let child_source = Arc::new(());
        child.admit_source(&child_source, 2).unwrap();
        child.charge_work(SemanticWork {
            source_bytes: 1,
            ..Default::default()
        });
        let charge = child.into_child_charge();
        parent
            .apply_child_charge(SemanticWork::default(), charge)
            .unwrap();
        assert_eq!(parent.resident().source_bytes, 10);
        drop(child_source);
        assert_eq!(parent.resident().source_bytes, 8);
        drop(parent_source);
        assert_eq!(parent.resident().source_bytes, 0);
        assert_eq!(
            parent.used().source_bytes,
            11,
            "holder release never refunds performed counters"
        );
        assert_eq!(parent.root_work_peak().source_bytes, 1);
        let old_source = Arc::new(());
        parent.admit_source(&old_source, 8).unwrap();
        let before = parent.replay_snapshot();
        drop(old_source);
        let replacement = Arc::new(());
        parent.admit_source(&replacement, 2).unwrap();
        assert_eq!(
            parent.replay_since(&before).retained.source_bytes,
            2,
            "a new holder is retained even when a larger old holder expired"
        );
        let cached_source = Arc::new(());
        let mut root = SemanticBudget::new_root_child(&parent);
        root.admit_source(&cached_source, 8).unwrap();
        parent.absorb_root_work(root);
        assert_eq!(parent.resident().source_bytes, 10);
        drop(cached_source);
        assert_eq!(parent.resident().source_bytes, 2);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5113: expired admission identities refunded live census twice during child handoff"
    )]
    fn expired_holders_do_not_erase_live_admissions_during_handoff() {
        let mut parent = SemanticBudget::uniform(10).unwrap();
        let expired = Arc::new(());
        let live = Arc::new(());
        parent.admit_source(&expired, 8).unwrap();
        parent.admit_source(&live, 2).unwrap();
        drop(expired);
        assert_eq!(parent.resident().source_bytes, 2);

        let mut root = SemanticBudget::new_root_child(&parent);
        assert_eq!(root.resident().source_bytes, 2);
        assert!(root.admit_source(&Arc::new(()), 9).is_err());
        drop(root);

        let mut child = SemanticBudget::new_child(parent.remaining(), &parent.scope_snapshot());
        let temporary = Arc::new(());
        child.admit_source(&live, 2).unwrap();
        child.admit_source(&temporary, 3).unwrap();
        drop(temporary);
        parent
            .apply_child_charge(SemanticWork::default(), child.into_child_charge())
            .unwrap();
        assert_eq!(parent.resident().source_bytes, 2);
        assert_eq!(parent.used().source_bytes, 15);

        // An independently bounded prepass can finish before its cached holder
        // is evicted. The handoff admits only what is still live at import.
        let mut parent = SemanticBudget::uniform(4).unwrap();
        let live = Arc::new(());
        parent.admit_source(&live, 2).unwrap();
        let mut prepass = SemanticBudget::new_child(parent.limits(), &parent.scope_snapshot());
        let temporary = Arc::new(());
        prepass.admit_source(&temporary, 3).unwrap();
        let charge = prepass.into_child_charge();
        drop(temporary);
        parent
            .check_child_charge(SemanticWork::default(), &charge)
            .expect("an evicted holder needs no admission");
        parent
            .apply_child_charge(SemanticWork::default(), charge)
            .unwrap();
        assert_eq!(parent.resident().source_bytes, 2);
        assert_eq!(parent.used().source_bytes, 5);
    }

    fn mock_file() -> ProjectFile {
        ProjectFile::new(std::env::temp_dir(), "src/mock.ts")
    }

    #[test]
    #[hardwon("#16193: a rejected field-slot replay must not report a cold refusal")]
    fn released_artifact_replay_miss_does_not_record_a_refusal() {
        let mut budget = SemanticBudget::uniform(10).unwrap();
        let census = SemanticWork {
            nested_entries: 8,
            ..SemanticWork::default()
        };
        budget.admit_artifact_rows(census).unwrap();
        let key = StableDigest::sha256(b"released artifact");
        assert!(budget.replay_released_artifact_census(key, census).is_err());
        assert_eq!(budget.refusal_count(), 0);
        assert!(budget.admit_artifact_rows(census).is_err());
        assert_eq!(budget.refusal_count(), 1);
    }

    #[test]
    fn sibling_conversion_census_charges_are_independent_of_batch_order() {
        let parent = SemanticBudget::uniform(4096).expect("parent");
        let snapshot = parent.scope_snapshot();
        let artifact = StableDigest::sha256(b"conversion file census");
        let full = SemanticWork {
            source_bytes: 800,
            nested_entries: 200,
            ..SemanticWork::default()
        };
        let run = |budget: &mut SemanticBudget| {
            budget
                .charge_complete_artifact_hit(artifact, full)
                .expect("first touch");
            budget
                .charge_complete_artifact_hit(artifact, full)
                .expect("repeat touch");
            budget.used()
        };
        let alone = run(&mut SemanticBudget::new_child(parent.limits(), &snapshot));
        for order in [[0, 1], [1, 0]] {
            let mut siblings = [
                SemanticBudget::new_child(parent.limits(), &snapshot),
                SemanticBudget::new_child(parent.limits(), &snapshot),
            ];
            for index in order {
                assert_eq!(run(&mut siblings[index]), alone);
            }
        }
    }

    #[test]
    fn scope_identity_does_not_retain_the_charged_artifact_snapshot() {
        let mut budget = SemanticBudget::default();
        budget.record_charged_artifact(StableDigest::sha256(b"charged artifact"));
        let artifact_snapshot_owners = Arc::strong_count(&budget.charged_artifacts);
        let scope_owners = Arc::strong_count(&budget.scope);

        let identity = budget.scope_identity();

        assert_eq!(
            Arc::strong_count(&budget.charged_artifacts),
            artifact_snapshot_owners,
            "a logical-scope token must not pin copy-on-write artifact state"
        );
        assert_eq!(Arc::strong_count(&budget.scope), scope_owners + 1);
        drop(identity);
        assert_eq!(Arc::strong_count(&budget.scope), scope_owners);
    }

    #[test]
    fn complete_artifact_hit_replays_full_and_repeat_work_across_imported_paid_sets() {
        let already_paid = StableDigest::sha256(b"already paid");
        let sibling_paid = StableDigest::sha256(b"sibling paid");
        let newly_paid = StableDigest::sha256(b"newly paid");
        let full_work = SemanticWork {
            procedures: 2,
            blocks: 3,
            events: 5,
            ..SemanticWork::default()
        };

        let mut parent = SemanticBudget::uniform(32).expect("parent budget");
        parent.record_charged_artifact(already_paid);
        parent.record_charged_artifact(sibling_paid);
        let parent_scope = parent.scope_snapshot();
        let mut child = SemanticBudget::new_child(SemanticWork::uniform(32), &parent_scope);

        child
            .charge_complete_artifact_hit(newly_paid, full_work)
            .expect("an uncharged artifact pays its full census");
        child
            .charge_complete_artifact_hit(already_paid, full_work)
            .expect("an imported paid artifact pays one lookup");
        child
            .charge_complete_artifact_hit(sibling_paid, full_work)
            .expect("every imported paid identity uses the repeat price");

        assert_eq!(
            child.used(),
            SemanticWork {
                procedures: 2,
                blocks: 3,
                events: 5,
                nested_entries: 2,
                ..SemanticWork::default()
            }
        );
        assert!(child.has_charged_artifact(newly_paid));

        parent
            .apply_child_charge(SemanticWork::default(), child.into_child_charge())
            .expect("the child charge fits and imports its new paid identity");
        assert!(parent.has_charged_artifact(already_paid));
        assert!(parent.has_charged_artifact(sibling_paid));
        assert!(parent.has_charged_artifact(newly_paid));
        assert_eq!(parent.used().nested_entries, 2);

        let before = parent.clone();
        let oversized = SemanticWork {
            procedures: 33,
            ..SemanticWork::default()
        };
        assert!(
            parent
                .charge_complete_artifact_hit(StableDigest::sha256(b"over limit"), oversized)
                .is_err()
        );
        assert_eq!(parent.used(), before.used());
        assert_eq!(
            parent.charged_artifact_count(),
            before.charged_artifact_count(),
            "a refused full charge must not import the artifact identity"
        );
    }

    #[test]
    fn child_charge_import_is_scope_bound_conservative_and_atomic() {
        let mut parent = SemanticBudget::uniform(4).expect("parent budget");
        let parent_scope = parent.scope_snapshot();
        let artifact = StableDigest::sha256(b"child artifact");
        let child_charge = || {
            let mut child = SemanticBudget::new_child(SemanticWork::uniform(4), &parent_scope);
            child
                .admit(SemanticWork {
                    procedures: 2,
                    ..SemanticWork::default()
                })
                .expect("child work fits");
            child.record_charged_artifact(artifact);
            child.into_child_charge()
        };
        let checked_charge = child_charge();

        let before = parent.used();
        assert!(
            parent
                .check_child_charge(
                    SemanticWork {
                        procedures: 5,
                        ..SemanticWork::default()
                    },
                    &checked_charge,
                )
                .is_err()
        );
        assert_eq!(parent.used(), before);
        assert!(!parent.has_charged_artifact(artifact));
        assert!(
            parent
                .apply_child_charge(
                    SemanticWork {
                        procedures: 5,
                        ..SemanticWork::default()
                    },
                    checked_charge,
                )
                .is_err()
        );
        assert_eq!(parent.used(), before);
        assert!(!parent.has_charged_artifact(artifact));

        parent
            .apply_child_charge(SemanticWork::default(), child_charge())
            .expect("the exact child work fits");
        assert_eq!(parent.used().procedures, 2);
        assert!(parent.has_charged_artifact(artifact));

        let parent_scope = parent.scope_snapshot();
        let continuation = SemanticBudget::new_child(SemanticWork::uniform(4), &parent_scope);
        assert!(continuation.has_charged_artifact(artifact));
        assert_eq!(continuation.used(), SemanticWork::default());
    }

    #[test]
    #[should_panic(expected = "semantic child charge belongs to a different logical scope")]
    fn child_charge_import_rejects_an_unrelated_budget_scope() {
        let mut parent = SemanticBudget::uniform(1).expect("parent budget");
        let unrelated = SemanticBudget::uniform(1).expect("unrelated budget");
        let unrelated_scope = unrelated.scope_snapshot();
        let child = SemanticBudget::new_child(SemanticWork::uniform(1), &unrelated_scope);
        let _ = parent.apply_child_charge(SemanticWork::default(), child.into_child_charge());
    }

    #[test]
    fn execution_fork_preserves_overlap_and_replays_exact_child_work() {
        let first = mock_file();
        let second = ProjectFile::new(std::env::temp_dir(), "src/second.ts");
        let third = ProjectFile::new(std::env::temp_dir(), "src/third.ts");
        let execution = SemanticExecutionBudget::new(2);

        assert!(execution.admit_materialization(&first));
        assert!(execution.charge_traversal(1));
        let (before, child) = execution.fork_with_materialized_file_limit(1);
        assert!(before.contains_materialized_file(&first));
        assert!(!before.contains_materialized_file(&second));

        assert!(child.admit_materialization(&first));
        assert!(child.admit_materialization(&second));
        assert!(!child.admit_materialization(&third));
        assert!(child.charge_traversal(1));
        let charge = child
            .charge_since(&before)
            .expect("forked child extends its exact parent state");

        let work_before_preflight = execution.work();
        assert!(execution.can_replay_charge(&before, &charge));
        assert_eq!(
            execution.work(),
            work_before_preflight,
            "execution replay preflight is non-mutating"
        );
        assert!(execution.replay_charge(&before, &charge));
        assert_eq!(execution.work().materialized_files, 2);
        assert_eq!(execution.work().traversal_steps, 2);
        assert!(execution.work().exhausted);
        assert!(!execution.can_replay_charge(&before, &charge));
        assert!(!execution.replay_charge(&before, &charge));
    }

    #[test]
    fn execution_union_capture_records_precharged_files_and_overlapping_replays() {
        let a = mock_file();
        let b = ProjectFile::new(std::env::temp_dir(), "src/union-b.ts");
        let fill = SemanticExecutionBudget::new(4);
        assert!(fill.admit_materialization(&a));
        let capture = fill.capture_touches();
        assert!(fill.admit_materialization(&a));
        assert!(fill.admit_materialization(&b));
        assert!(fill.charge_external_query_work(1, 3));
        let charge = fill.charge_for_touches(&capture).unwrap();
        assert_eq!(charge.materialized_files.len(), 2);
        let consumer = SemanticExecutionBudget::new(4);
        assert!(consumer.admit_materialization(&a));
        let enclosing = consumer.capture_touches();
        assert!(
            consumer
                .replay_union_charge_with(&charge, || Some(()))
                .is_some()
        );
        assert_eq!(consumer.work().materialized_files, 3);
        assert_eq!(consumer.work().traversal_steps, 3);
        assert_eq!(
            consumer
                .charge_for_touches(&enclosing)
                .unwrap()
                .materialized_files
                .len(),
            2
        );
        assert!(
            consumer
                .replay_union_charge_with(&charge, || Some(()))
                .is_some()
        );
        assert_eq!(consumer.work().materialized_files, 4);
        assert_eq!(consumer.work().traversal_steps, 6);
        let before = consumer.snapshot();
        let execution =
            Arc::new(brokk_bifrost_core::analyzer::carried_context::EvaluationExecution::default());
        let _scope = execution.install();
        assert!(
            consumer
                .replay_union_charge_with(&charge, || -> Option<()> {
                    panic!("rejected union must not stage companion")
                })
                .is_none()
        );
        assert_eq!(consumer.snapshot(), before);
        assert_eq!(consumer.refusal_count(), 0);
        assert!(execution.verdict().is_content());
    }

    #[test]
    fn execution_touch_capture_does_not_copy_or_scan_existing_files() {
        let execution = SemanticExecutionBudget::new(2048);
        for index in 0..1024 {
            assert!(execution.admit_materialization(&ProjectFile::new(
                std::env::temp_dir(),
                format!("src/existing-{index}.rs")
            )));
        }
        let address = {
            let state = execution.state.lock().unwrap();
            assert_eq!(Arc::strong_count(&state.materialized_files), 1);
            Arc::as_ptr(&state.materialized_files)
        };
        EXECUTION_FULL_DELTA_TEST_COUNT.with(|count| count.set(0));
        let capture = execution.capture_touches();
        assert_eq!(
            Arc::strong_count(&execution.state.lock().unwrap().materialized_files),
            1
        );
        let new_file = ProjectFile::new(std::env::temp_dir(), "src/new-capture.rs");
        assert!(execution.admit_materialization(&new_file));
        let charge = execution.charge_for_touches(&capture).unwrap();
        assert_eq!(&*charge.materialized_files, &[new_file]);
        assert_eq!(
            Arc::as_ptr(&execution.state.lock().unwrap().materialized_files),
            address
        );
        EXECUTION_FULL_DELTA_TEST_COUNT.with(|count| assert_eq!(count.get(), 0));
    }

    #[test]
    fn execution_fork_with_zero_new_files_allows_only_known_file_revisits() {
        let known = mock_file();
        let new = ProjectFile::new(std::env::temp_dir(), "src/new.ts");
        let execution = SemanticExecutionBudget::new(2);
        assert!(execution.admit_materialization(&known));

        let (before, child) = execution.fork_with_materialized_file_limit(0);
        assert!(child.admit_materialization(&known));
        assert!(!child.admit_materialization(&new));
        let charge = child
            .charge_since(&before)
            .expect("forked child extends its exact parent state");

        assert!(execution.replay_charge(&before, &charge));
        assert_eq!(execution.work().materialized_files, 1);
        assert!(execution.work().exhausted);
    }

    #[test]
    fn execution_charge_retained_bytes_accounts_for_owned_file_paths() {
        let short_file = mock_file();
        let long_rel = format!("src/{}/subject.ts", "nested".repeat(128));
        let long_file = ProjectFile::new(std::env::temp_dir(), &long_rel);
        let charge_for = |file| SemanticExecutionBudgetCharge {
            materialized_files: vec![file].into_boxed_slice(),
            externally_materialized_files: 0,
            traversal_steps: 0,
            exhausted: false,
        };

        let short = charge_for(short_file).retained_bytes();
        let long = charge_for(long_file).retained_bytes();
        assert!(
            long >= short.saturating_add(long_rel.len() / 2),
            "cached execution charges must account for owned path storage"
        );
    }

    #[test]
    fn execution_budget_unifies_external_and_nested_provider_work() {
        let first = mock_file();
        let second = ProjectFile::new(std::env::temp_dir(), "src/second.ts");
        let third = ProjectFile::new(std::env::temp_dir(), "src/third.ts");
        let execution = SemanticExecutionBudget::new(3);
        assert!(execution.charge_external_query_work(1, 1));
        assert!(execution.admit_materialization(&first));
        assert!(execution.admit_materialization(&second));

        let mut budget = SemanticBudget::uniform(10).unwrap();
        let mut staged_budget = budget.clone();
        let cancellation = CancellationToken::default();
        let request =
            SemanticRequest::with_execution_budget(&mut budget, &cancellation, &execution);
        let staged = request.staged(&mut staged_budget);
        assert!(staged.charge_execution_traversal(2));
        assert!(!staged.admit_materialization(&third));

        assert_eq!(
            execution.work(),
            SemanticExecutionWork {
                materialized_files: 3,
                traversal_steps: 3,
                exhausted: true,
            }
        );
    }

    #[test]
    fn shared_summary_limit_caps_the_combined_summary_dimensions() {
        let mut parent = SemanticBudget::uniform(64)
            .unwrap()
            .with_shared_summary_expansion_limit(64);
        parent
            .admit(SemanticWork {
                call_sites: 19,
                ..SemanticWork::default()
            })
            .unwrap();
        let mut child =
            SemanticBudget::new_child(SemanticWork::uniform(64), &parent.scope_snapshot());
        child
            .admit(SemanticWork {
                memory_locations: 45,
                ..SemanticWork::default()
            })
            .unwrap();
        assert!(
            child
                .admit(SemanticWork {
                    captures: 1,
                    ..SemanticWork::default()
                })
                .is_err()
        );
        let child_charge = child.into_child_charge();
        parent
            .apply_child_charge(child_charge.work, child_charge)
            .unwrap();

        let used = parent.used();
        assert_eq!(summary_expansion_count(used), 64);
        let refusal = parent
            .admit(SemanticWork {
                captures: 1,
                ..SemanticWork::default()
            })
            .unwrap_err();
        assert_eq!(refusal.dimension(), SemanticBudgetDimension::Captures);
        assert_eq!(refusal.limit(), 64);
        assert_eq!(refusal.attempted(), 65);
        assert_eq!(parent.used(), used, "refused group charges are atomic");
    }

    #[test]
    fn public_budget_lanes_have_stable_labels_and_cover_every_dimension() {
        assert_eq!(
            SemanticBudgetLane::LABELS,
            &["source", "rows", "retained_bytes", "files"]
        );
        assert_eq!(SemanticBudgetLane::Source.label(), "source");
        assert_eq!(SemanticBudgetLane::Rows.label(), "rows");
        assert_eq!(SemanticBudgetLane::RetainedBytes.label(), "retained_bytes");
        assert_eq!(SemanticBudgetLane::Files.label(), "files");

        let expected = [
            (
                SemanticBudgetDimension::SourceBytes,
                SemanticBudgetLane::Source,
            ),
            (
                SemanticBudgetDimension::Procedures,
                SemanticBudgetLane::Rows,
            ),
            (SemanticBudgetDimension::Blocks, SemanticBudgetLane::Rows),
            (
                SemanticBudgetDimension::ProgramPoints,
                SemanticBudgetLane::Rows,
            ),
            (SemanticBudgetDimension::Values, SemanticBudgetLane::Rows),
            (
                SemanticBudgetDimension::Allocations,
                SemanticBudgetLane::Rows,
            ),
            (SemanticBudgetDimension::CallSites, SemanticBudgetLane::Rows),
            (
                SemanticBudgetDimension::MemoryLocations,
                SemanticBudgetLane::Rows,
            ),
            (SemanticBudgetDimension::Captures, SemanticBudgetLane::Rows),
            (
                SemanticBudgetDimension::SourceMappings,
                SemanticBudgetLane::Rows,
            ),
            (SemanticBudgetDimension::Evidence, SemanticBudgetLane::Rows),
            (SemanticBudgetDimension::Gaps, SemanticBudgetLane::Rows),
            (SemanticBudgetDimension::Events, SemanticBudgetLane::Rows),
            (
                SemanticBudgetDimension::ControlEdges,
                SemanticBudgetLane::Rows,
            ),
            (
                SemanticBudgetDimension::NestedEntries,
                SemanticBudgetLane::Rows,
            ),
            (
                SemanticBudgetDimension::OwnedTextBytes,
                SemanticBudgetLane::RetainedBytes,
            ),
        ];
        for (dimension, lane) in expected {
            assert_eq!(dimension.public_lane(), lane, "{}", dimension.label());
        }
    }

    #[test]
    fn budget_error_display_uses_public_lane_labels() {
        let mut limits = SemanticWork::default_limits();
        limits.owned_text_bytes = 0;
        let invalid = SemanticBudget::new(limits).unwrap_err();
        assert_eq!(
            invalid.to_string(),
            "semantic budget limit `retained_bytes` must be positive"
        );

        let mut budget = SemanticBudget::uniform(1).unwrap();
        let exceeded = budget
            .admit(SemanticWork {
                program_points: 2,
                ..SemanticWork::default()
            })
            .unwrap_err();
        assert_eq!(
            exceeded.to_string(),
            "semantic resident `rows` (`program_points`) attempted 2 against limit 1"
        );
        let refusal = budget
            .first_refusal()
            .expect("the refused charge is recorded");
        assert_eq!(refusal.exceeded, exceeded);
        assert_eq!(refusal.site.file(), file!());
    }

    #[test]
    fn total_payload_dimensions_are_charged_atomically() {
        let mut budget = SemanticBudget::uniform(10).unwrap();
        budget
            .admit(SemanticWork {
                events: 7,
                control_edges: 8,
                nested_entries: 9,
                owned_text_bytes: 10,
                ..SemanticWork::default()
            })
            .unwrap();

        let remaining = budget.remaining();
        assert_eq!(remaining.events, 3);
        assert_eq!(remaining.control_edges, 2);
        assert_eq!(remaining.nested_entries, 1);
        assert_eq!(remaining.owned_text_bytes, 0);

        let before = budget.used();
        let error = budget
            .admit(SemanticWork {
                owned_text_bytes: 1,
                ..SemanticWork::default()
            })
            .unwrap_err();
        assert_eq!(error.dimension(), SemanticBudgetDimension::OwnedTextBytes);
        assert_eq!(budget.used(), before);
    }

    #[test]
    fn failed_budget_charge_is_atomic_and_identifies_the_limit() {
        let mut budget = SemanticBudget::uniform(2).unwrap();
        budget
            .admit(SemanticWork {
                procedures: 2,
                ..SemanticWork::default()
            })
            .unwrap();
        let before = budget.used();
        let error = budget
            .admit(SemanticWork {
                procedures: 1,
                ..SemanticWork::default()
            })
            .unwrap_err();
        assert_eq!(error.dimension(), SemanticBudgetDimension::Procedures);
        assert_eq!(error.limit(), 2);
        assert_eq!(error.attempted(), 3);
        assert_eq!(budget.used(), before);
    }

    #[test]
    fn overflowing_budget_charge_is_rejected_even_at_the_maximum_limit() {
        let mut telemetry = SemanticBudget::uniform(1).unwrap();
        for _ in 0..2 {
            telemetry.charge_work(SemanticWork {
                procedures: usize::MAX,
                ..SemanticWork::default()
            });
        }
        assert_eq!(telemetry.used().procedures, usize::MAX);
        assert_eq!(telemetry.root_work_peak().procedures, usize::MAX);
        assert_eq!(telemetry.used().events, 0);
        assert!(telemetry.first_refusal().is_none());
        telemetry
            .admit(SemanticWork {
                events: 1,
                ..SemanticWork::default()
            })
            .unwrap();

        let mut budget = SemanticBudget::uniform(usize::MAX).unwrap();
        budget
            .admit(SemanticWork {
                procedures: usize::MAX,
                ..SemanticWork::default()
            })
            .unwrap();
        let before = budget.used();

        let error = budget
            .admit(SemanticWork {
                procedures: 1,
                ..SemanticWork::default()
            })
            .expect_err("overflow must be a budget error, not a panic");

        assert_eq!(error.dimension(), SemanticBudgetDimension::Procedures);
        assert_eq!(error.limit(), usize::MAX);
        assert_eq!(error.attempted(), usize::MAX);
        assert_eq!(budget.used(), before);
    }

    #[test]
    fn outcome_mapping_preserves_variant_partial_data_and_work() {
        let work = SemanticWork {
            program_points: 3,
            ..SemanticWork::default()
        };
        let outcomes = [
            SemanticOutcome::Complete { value: 1, work },
            SemanticOutcome::Ambiguous {
                candidates: 2,
                work,
            },
            SemanticOutcome::Unknown {
                partial: Some(3),
                work,
            },
            SemanticOutcome::Unsupported {
                capability: SemanticCapability::ExceptionalControlFlow,
                partial: Some(4),
                work,
            },
            SemanticOutcome::Unproven { partial: 5, work },
            SemanticOutcome::ExceededBudget {
                partial: Some(6),
                exceeded: SemanticBudgetExceeded::new(SemanticBudgetDimension::ProgramPoints, 2, 3),
                work,
            },
            SemanticOutcome::Cancelled {
                partial: Some(7),
                work,
            },
        ];

        let mapped = outcomes.map(|outcome| outcome.map(|value| value.to_string()));
        for (index, outcome) in mapped.iter().enumerate() {
            let expected = (index + 1).to_string();
            assert_eq!(outcome.work(), work);
            assert_eq!(
                outcome.available_value().map(String::as_str),
                Some(expected.as_str())
            );
        }
        assert!(mapped[0].is_complete());
        assert!(!mapped[1].is_complete());
    }

    #[test]
    fn completed_replay_keeps_finished_payloads_and_rejects_request_interruptions() {
        let work = SemanticWork {
            program_points: 3,
            ..SemanticWork::default()
        };
        let complete = SemanticOutcome::Complete { value: 1_u32, work }
            .completed_replay()
            .expect("a completed payload is replayable");
        let partial = SemanticOutcome::Unknown {
            partial: Some(2_u32),
            work,
        }
        .completed_replay()
        .expect("a finished partial payload is replayable");
        assert_eq!(complete.available_value(), Some(&1));
        assert_eq!(partial.available_value(), Some(&2));
        assert_eq!(complete.work(), SemanticWork::default());
        assert_eq!(partial.work(), SemanticWork::default());

        assert!(
            SemanticOutcome::<u32>::Unknown {
                partial: None,
                work,
            }
            .completed_replay()
            .is_none()
        );
        assert!(
            SemanticOutcome::ExceededBudget {
                partial: Some(3_u32),
                exceeded: SemanticBudgetExceeded::new(SemanticBudgetDimension::ProgramPoints, 2, 3),
                work,
            }
            .completed_replay()
            .is_none()
        );
        assert!(
            SemanticOutcome::Cancelled {
                partial: Some(4_u32),
                work,
            }
            .completed_replay()
            .is_none()
        );
    }

    #[test]
    fn exceeded_budget_mapping_preserves_full_measurement() {
        let exceeded = SemanticBudgetExceeded::new(SemanticBudgetDimension::NestedEntries, 8, 13);
        let work = SemanticWork {
            nested_entries: 8,
            ..SemanticWork::default()
        };
        let mapped = SemanticOutcome::ExceededBudget {
            partial: Some(21_u32),
            exceeded,
            work,
        }
        .map(|value| value.to_string());

        assert_eq!(mapped.budget_exceeded(), Some(exceeded));
        assert_eq!(mapped.work(), work);
        assert_eq!(mapped.available_value().map(String::as_str), Some("21"));
    }

    #[test]
    fn execution_budget_snapshot_replays_exact_file_and_traversal_work() {
        let first = mock_file();
        let second = ProjectFile::new(first.root(), "src/second.rs");
        let source = SemanticExecutionBudget::new(4);
        assert!(source.admit_materialization(&first));
        assert!(source.charge_external_work(1, 2).is_ok());
        let before = source.snapshot();
        assert!(source.admit_materialization(&second));
        assert!(source.charge_external_work(1, 3).is_ok());
        let after = source.snapshot();
        let charge = source.charge_since(&before).expect("monotonic charge");

        let replay = SemanticExecutionBudget::new(4);
        assert!(replay.admit_materialization(&first));
        assert!(replay.charge_external_work(1, 2).is_ok());
        assert_eq!(replay.snapshot(), before);
        assert!(replay.replay_charge(&before, &charge));
        assert_eq!(replay.snapshot(), after);

        let already_replayed = replay.snapshot();
        assert!(!replay.replay_charge(&before, &charge));
        assert_eq!(replay.snapshot(), already_replayed);
    }

    #[test]
    fn output_unit_readmits_an_artifact_held_by_its_batch() {
        use crate::analyzer::semantic::*;
        let key = SemanticArtifactKey::new(
            WorkspaceMountId::hash_bytes(b"unit"),
            WorkspaceRelativePath::try_from_path(std::path::Path::new("unit.rs")).unwrap(),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"unit"),
            },
            AdapterSemanticsVersion::new("unit", StableDigest::sha256(b"unit")).unwrap(),
            SemanticIrVersion::current(),
            ConfigurationFingerprint::hash_bytes(b"unit"),
            DependencyFingerprint::hash_bytes(b"unit"),
        );
        let mut artifact = SemanticArtifact::try_new(key, Default::default(), vec![]).unwrap();
        artifact.include_candidate_census(SemanticWork {
            nested_entries: 3,
            ..Default::default()
        });
        let artifact = Arc::new(artifact);
        let mut limits = SemanticWork::uniform(usize::MAX);
        limits.nested_entries = artifact.work().nested_entries - 1;
        let batch = SemanticBudget::new(limits).unwrap();
        assert!(batch.unit_ledger().admit_held_artifact(&artifact).is_err());
        let mut batch = SemanticBudget::producer();
        batch.charge_complete_artifact(&artifact).unwrap();
        batch.ledger = batch.ledger.with_limits(limits);
        assert!(batch.unit_ledger().admit_held_artifact(&artifact).is_err());
    }

    #[test]
    #[hardwon(
        "#10530: Output units shared one resident ledger, so a unit was charged and refused for the rows earlier units left"
    )]
    fn a_unit_ledger_starts_empty_and_refuses_on_its_own() {
        let mut batch = SemanticBudget::uniform(100).unwrap();
        batch.admit(evidence_rows(70)).unwrap();
        let mut unit = batch.unit_ledger();
        assert_eq!(unit.resident(), SemanticWork::default());
        assert_eq!(unit.limits(), batch.limits());

        // 80 rows do not fit beside the batch's 70 but fit a unit's own ledger.
        unit.admit(evidence_rows(80)).unwrap();
        assert!(unit.admit(evidence_rows(30)).is_err());
        assert!(unit.refusal_count() > 0);
        assert_eq!(
            batch.refusal_count(),
            0,
            "a unit's refusal is not the batch's"
        );
        assert!(batch.first_refusal().is_none());

        let unit_cumulative = unit.used();
        let batch_cumulative = batch.used();
        batch.absorb_unit(unit);
        assert_eq!(
            batch.resident().evidence,
            70,
            "a unit's resident rows die with the unit"
        );
        assert_eq!(batch.refusal_count(), 0);
        assert!(batch.first_refusal().is_none());
        assert_eq!(
            batch.used(),
            batch_cumulative.saturating_add(unit_cumulative),
            "the unit's work is the batch's work"
        );
    }

    #[test]
    #[hardwon(
        "#10530: a unit's rows were counted on the batch's own measurement as well, so the batch product charged them twice"
    )]
    fn absorbing_a_unit_adds_its_work_but_not_its_rows_to_an_open_measurement() {
        let mut batch = SemanticBudget::uniform(100).unwrap();
        batch.admit(evidence_rows(10)).unwrap();
        let before = batch.replay_snapshot();
        let mut unit = batch.unit_ledger();
        unit.admit(evidence_rows(80)).unwrap();
        unit.release_admission(evidence_rows(75));
        // The unit is measured on its own ledger.
        assert_eq!(unit.resident().evidence, 5);
        batch.absorb_unit(unit);
        // The batch's measurement sees the unit's work, which is performed, but
        // neither the 5 rows it kept nor the 80 it held: the unit was not
        // running beside the batch's rows.
        let replay = batch.replay_since(&before);
        assert_eq!(replay.cumulative.evidence, 80);
        assert_eq!(replay.retained.evidence, 0);
        assert_eq!(replay.resident_peak.evidence, 0);
    }

    #[test]
    #[hardwon(
        "#10530: whether a stored unit replayed depended on the rows earlier units held, so warm runs differed from cold ones"
    )]
    fn a_unit_replay_fits_by_its_own_product_not_by_the_batch_balance() {
        let mut measured = SemanticBudget::uniform(200).unwrap();
        let before = measured.replay_snapshot();
        measured.admit(evidence_rows(80)).unwrap();
        measured.release_admission(evidence_rows(60));
        let replay = measured.replay_since(&before);
        assert_eq!(replay.retained.evidence, 20);
        assert_eq!(replay.resident_peak.evidence, 80);

        // A batch that already holds 60 rows cannot take 80 more under 100, yet a
        // fresh unit would run on an empty ledger and fit, so the replay does.
        let mut batch = SemanticBudget::uniform(100).unwrap();
        batch.admit(evidence_rows(60)).unwrap();
        assert!(!batch.replay_product_fits(replay));
        assert!(batch.replay_unit_fits(replay));
        let cumulative = batch.used();
        batch.replay_unit(replay).unwrap();
        assert_eq!(
            batch.resident().evidence,
            60,
            "a replayed unit leaves no resident rows"
        );
        assert_eq!(
            batch.used().evidence,
            cumulative.evidence + replay.cumulative.evidence
        );

        // The limit still binds: a unit whose own peak exceeds it is refused,
        // and nothing changes.
        let mut small = SemanticBudget::uniform(50).unwrap();
        let used = small.used();
        assert!(!small.replay_unit_fits(replay));
        assert!(small.replay_unit(replay).is_err());
        assert_eq!(small.used(), used);
        assert_eq!(small.resident(), SemanticWork::default());
        assert_eq!(small.refusal_count(), 0, "a refused replay is the unit's");
    }

    #[test]
    fn a_unit_ledger_shares_paid_artifacts_with_the_batch() {
        let already_paid = StableDigest::sha256(b"paid before the unit");
        let paid_by_unit = StableDigest::sha256(b"paid by the unit");
        let full_work = SemanticWork {
            procedures: 2,
            blocks: 3,
            ..SemanticWork::default()
        };
        let mut batch = SemanticBudget::uniform(64).unwrap();
        batch.record_charged_artifact(already_paid);
        let mut unit = batch.unit_ledger();
        assert!(unit.has_charged_artifact(already_paid));
        unit.charge_complete_artifact_hit(paid_by_unit, full_work)
            .unwrap();
        assert!(unit.has_charged_artifact(paid_by_unit));
        assert!(!batch.has_charged_artifact(paid_by_unit));
        batch.absorb_unit(unit);
        assert!(
            batch.has_charged_artifact(paid_by_unit),
            "a later unit pays the repeat price"
        );
        let later = batch.unit_ledger();
        assert!(later.has_charged_artifact(paid_by_unit));
    }
    // The sweep's outer transaction can still fail after individual fills
    // succeed. Keep their touches private until the whole sequence commits.
    fn replay_sweep(budget: &mut SemanticBudget, fills: &[SemanticMemoFill]) -> Option<()> {
        let mut probe = budget.speculative();
        let touches = probe.isolate_memo_touches();
        for fill in fills {
            probe.replay_memo_fill_with(fill, None).ok()?;
        }
        probe.commit_memo_touches(touches);
        budget.commit_probe(probe);
        Some(())
    }

    #[test]
    fn rejected_sweep_does_not_publish_dependency_touches_or_refusals() {
        let holder = Arc::new(());
        let mut cold = SemanticBudget::default();
        let start = cold.replay_snapshot();
        cold.admit_held(evidence_rows(20)).unwrap();
        cold.track_replay_holder(&holder, evidence_rows(20));
        let first = cold.capture_memo_fill(&start);
        let start = cold.replay_snapshot();
        cold.admit(evidence_rows(10)).unwrap();
        let mut second = cold.capture_memo_fill(&start);
        // Exercise refusal in the retained replay after dependency admission
        // succeeds, as when another policy changes the balance mid-replay.
        second.admission.transient_peak = SemanticWork::default();
        let fills = [first, second];
        let mut original = SemanticBudget::uniform(25).unwrap();
        let snapshot = original.replay_snapshot();
        let mut sequential = original.clone();
        sequential.replay_memo_fill_with(&fills[0], None).unwrap();
        assert!(sequential.replay_memo_fill_with(&fills[1], None).is_err());
        // The oracle's successful prefix really touched the dependency.
        assert_eq!(snapshot.owner.lock().unwrap().owners.len(), 1);
        snapshot.owner.lock().unwrap().owners.clear();
        assert!(replay_sweep(&mut original, &fills).is_none());
        assert!(snapshot.owner.lock().unwrap().owners.is_empty());
        assert_eq!(
            original.replay_since(&snapshot),
            SemanticBudgetReplay::default()
        );
        assert_eq!(original.resident(), SemanticWork::default());
        assert_eq!(original.refusal_count(), 0);
        assert_eq!(original.first_refusal(), None);
        assert_eq!(
            original.refusal_origins(),
            SemanticRefusalOrigins::default()
        );
        // Also discard a successful sequence on a later fence/stop rejection.
        let mut probe = original.speculative();
        let touches = probe.isolate_memo_touches();
        probe.replay_memo_fill_with(&fills[0], None).unwrap();
        drop(probe);
        drop(touches);
        assert!(snapshot.owner.lock().unwrap().owners.is_empty());
    }

    proptest::proptest! {
        #[test]
        fn sweep_budget_replay_matches_ordered_fills_with_retained_residency(
            members in proptest::collection::vec((0usize..4, 1usize..12, 0usize..8, 0usize..8), 0..30),
            limit in 20usize..500,
            initial_work in 0usize..30,
            prepaid in 0u8..16,
            inherit in proptest::bool::ANY,
        ) {
            let holders: Vec<_> = (0..4).map(|_| Arc::new(())).collect();
            let mut fills = Vec::new();
            for &(owner, scratch, work, retained) in &members {
                let mut cold = SemanticBudget::default();
                let before = cold.replay_snapshot();
                let census = evidence_rows(owner + 1);
                cold.admit_held(census).unwrap();
                cold.track_replay_holder(&holders[owner], census);
                cold.admit(evidence_rows(scratch)).unwrap();
                cold.release_admission(evidence_rows(scratch));
                cold.charge_work(evidence_rows(work));
                cold.admit(evidence_rows(retained)).unwrap();
                fills.push(cold.capture_memo_fill(&before));
            }
            let mut initial = SemanticBudget::uniform(limit).unwrap();
            for (index, holder) in holders.iter().enumerate() {
                if prepaid & (1 << index) != 0 {
                    initial.admit_held(evidence_rows(index + 1)).unwrap();
                    initial.track_replay_holder(holder, evidence_rows(index + 1));
                }
            }
            if inherit { initial = SemanticBudget::new_root_child(&initial); }
            initial.charge_work(evidence_rows(initial_work));
            let outer = initial.replay_snapshot();
            let inner = initial.replay_snapshot();
            let mut sweep = initial.clone();
            let accepted = replay_sweep(&mut sweep, &fills).is_some();
            if !accepted {
                proptest::prop_assert_eq!(sweep.used(), initial.used());
                proptest::prop_assert_eq!(sweep.resident(), initial.resident());
                proptest::prop_assert_eq!(sweep.replay_since(&outer), initial.replay_since(&outer));
                proptest::prop_assert_eq!(sweep.memo_touch_counts_for_test(), vec![(0, 0), (0, 0)]);
            }
            let mut sequential = initial.clone();
            let oracle_accepted = fills.iter().all(|fill| sequential.replay_memo_fill_with(fill, None).is_ok());
            proptest::prop_assert_eq!(accepted, oracle_accepted);
            if accepted {
                proptest::prop_assert_eq!(sweep.used(), sequential.used());
                proptest::prop_assert_eq!(sweep.performed(), sequential.performed());
                proptest::prop_assert_eq!(sweep.root_work_peak(), sequential.root_work_peak());
                proptest::prop_assert_eq!(sweep.resident(), sequential.resident());
                proptest::prop_assert_eq!(sweep.resident_peak(), sequential.resident_peak());
                proptest::prop_assert_eq!(sweep.own.peak, sequential.own.peak);
                proptest::prop_assert_eq!(sweep.replay_since(&outer), sequential.replay_since(&outer));
                proptest::prop_assert_eq!(sweep.replay_since(&inner), sequential.replay_since(&inner));
                let result = Arc::new(());
                let containing_sweep = sweep.memo_admission_since(&outer, &result);
                let containing_sequential = sequential.memo_admission_since(&outer, &result);
                for allowance in [10, 20, 50, 100, 500] {
                    let mut a = SemanticBudget::uniform(allowance).unwrap();
                    let mut b = SemanticBudget::uniform(allowance).unwrap();
                    proptest::prop_assert_eq!(a.admit_memo_hit(&containing_sweep).is_ok(), b.admit_memo_hit(&containing_sequential).is_ok());
                }
            }
            proptest::prop_assert_eq!(initial.refusal_count(), 0);
            proptest::prop_assert_eq!(sweep.refusal_count(), 0);
            proptest::prop_assert_eq!(sweep.refusal_origins(), SemanticRefusalOrigins::default());
        }
    }

    #[test]
    fn sweep_replays_work_above_lane_limit_when_residency_fits() {
        let holder = Arc::new(());
        let mut cold = SemanticBudget::default();
        let start = cold.replay_snapshot();
        cold.admit_held(evidence_rows(2)).unwrap();
        cold.track_replay_holder(&holder, evidence_rows(2));
        cold.charge_work(evidence_rows(10));
        let fill = cold.capture_memo_fill(&start);
        let fills = vec![fill; 100];
        let mut budget = SemanticBudget::uniform(10).unwrap();
        budget.charge_work(evidence_rows(100));
        assert!(replay_sweep(&mut budget, &fills).is_some());
        assert_eq!(budget.resident_peak().evidence, 4);
        assert_eq!(budget.resident().evidence, 2);
        assert_eq!(budget.root_work_peak().evidence, 1100);
        assert_eq!(budget.refusal_count(), 0);
    }

    #[test]
    #[hardwon(
        "9a220f29bf1e: sweep fit peaks counted an acquired retained dependency twice in containing memos"
    )]
    fn sweep_acquired_member_commits_ordinary_peak_to_every_observer() {
        let held = Arc::new(());
        let mut cold = SemanticBudget::default();
        let before = cold.replay_snapshot();
        cold.admit_held(evidence_rows(20)).unwrap();
        cold.track_replay_holder(&held, evidence_rows(20));
        cold.admit(evidence_rows(80)).unwrap();
        cold.release_admission(evidence_rows(80));
        let member = cold.capture_memo_fill(&before);
        assert_eq!(member.admission.acquired_owners.len(), 1);
        assert_eq!(member.admission.transient_peak.evidence, 100);
        for allowance in [99, 100, 119, 120, 150] {
            let mut initial = SemanticBudget::uniform(allowance).unwrap();
            let outer = initial.replay_snapshot();
            let inner = initial.replay_snapshot();
            let mut sequential = initial.clone();
            let ordinary = sequential.replay_memo_fill_with(&member, None).is_ok();
            let mut sweep = initial.clone();
            assert_eq!(
                replay_sweep(&mut sweep, std::slice::from_ref(&member)).is_some(),
                ordinary
            );
            assert_eq!(ordinary, allowance >= 100);
            assert_eq!(sweep.resident_peak(), sequential.resident_peak());
            assert_eq!(sweep.own.peak, sequential.own.peak);
            for observer in [&outer, &inner] {
                assert_eq!(
                    sweep.replay_since(observer),
                    sequential.replay_since(observer)
                );
            }
            let (_, ordinary_demand) = initial.with_admission_peak(|budget| {
                budget.clone().replay_memo_fill_with(&member, None).ok();
            });
            let (_, sweep_demand) = initial.with_admission_peak(|budget| {
                replay_sweep(&mut budget.clone(), std::slice::from_ref(&member));
            });
            assert_eq!(sweep_demand, ordinary_demand);
        }
    }
}

/// Portable accounting for a cached product. Each object remains SQL-readable
/// when persisted in a policy unit's JSONB product.
///
/// The work counters (`cumulative`, `performed`, `root_work_peak`) are
/// execution-dependent physical telemetry (#10893, #16321). So are the direct
/// SourceBytes work fields and all SourceBytes physical-work metrics in every
/// policy family: cumulative, root-work peak, performed and evaluation source
/// bytes. Their values depend on schedule and cache state, including which unit
/// hydrates shared stored semantic IR. Cross-run determinism comparisons
/// normalize this telemetry. No semantic admission or replay cap reads the
/// rendered values. `charge_work` never refuses, and `replay_product` admits on
/// `resident_peak` and `retained` only.
/// `budgeted_work.peak_tracked_bytes` is NOT telemetry; it feeds replay
/// admission and must not be normalized or zeroed (#21670).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticBudgetReplay {
    /// Admitted plus worked per lane; held-and-scanned bytes can count twice.
    /// This cumulative telemetry is not a bound.
    pub cumulative: SemanticWork,
    /// Performed work only, without the resident holds that merely re-enter a
    /// later region's ledger. This is the read/hash/parse lane.
    #[serde(default)]
    pub performed: SemanticWork,
    pub root_work_peak: SemanticWork,
    pub retained: SemanticWork,
    /// The most resident rows the computation held above where it started, at
    /// any point and scratch included. A replay must fit this, not only the
    /// retained census, or it would pass where a fresh run is refused. Absent
    /// in a descriptor built without a measurement, which then checks only
    /// `retained`.
    #[serde(default)]
    pub resident_peak: SemanticWork,
}

/// Request-local memo accounting, including unowned retained residency.
#[derive(Debug, Clone)]
pub struct SemanticMemoFill {
    id: u64,
    admission: SemanticMemoAdmission,
    work: SemanticBudgetReplay,
}

/// A memo replay whose ledger and dependency touches are not yet published.
#[doc(hidden)]
#[must_use = "commit an accepted replay, or drop it to reject the hit"]
pub struct StagedSemanticMemoFill<'budget, 'fill> {
    target: &'budget mut SemanticBudget,
    staged: SemanticBudget,
    admission: &'fill SemanticMemoAdmission,
    touched_owners: Vec<usize>,
    // Recorded on commit, after the staged copy has replaced the live set,
    // so the identity set is not copied for every staged hit.
    newly_paid: Option<&'fill SemanticMemoFill>,
}

impl StagedSemanticMemoFill<'_, '_> {
    /// Publish the staged ledger and its dependency touches as one accepted hit.
    pub fn commit(self) {
        self.target.commit_probe(self.staged);
        if let Some(fill) = self.newly_paid {
            self.target.mark_memo_fill(fill);
        }
        self.target
            .touch_memo_dependencies(self.admission, &self.touched_owners);
    }
}

impl SemanticMemoFill {
    /// Visit the admission's weak dependencies and owned descriptors. Work is inline.
    #[doc(hidden)]
    pub fn retained_allocations(
        &self,
        census: &mut impl crate::analyzer::semantic::service::ArtifactRetentionVisitor,
    ) {
        self.admission.retained_allocations(census);
    }

    pub fn retained_bytes(&self) -> usize {
        self.admission.retained_bytes()
    }
}

/// In-memory admission receipt; no work telemetry or persisted fields.
#[derive(Debug, Clone)]
pub struct SemanticMemoAdmission {
    acquired_owners: HashSet<usize>,
    acquired_artifacts: HashSet<(StableDigest, usize)>,
    owners: ResidentOwners,
    artifacts: ResidentArtifacts,
    inherited_components: HashMap<usize, ResidentComponent>,
    transient_peak: SemanticWork,
    construction_receipt: Arc<ArtifactConstructionReceipt>,
}

impl SemanticMemoAdmission {
    /// Descriptor allocations and actual control owners only. Weak receipts
    /// do not pin or upgrade the semantic value's nested payload.
    pub fn retained_allocations(
        &self,
        census: &mut impl crate::analyzer::semantic::service::ArtifactRetentionVisitor,
    ) {
        census.shared_allocation(Arc::as_ptr(&self.construction_receipt) as usize, || {
            self.construction_receipt.heap_bytes()
        });
        census.hash_set(&self.acquired_owners);
        census.hash_set(&self.acquired_artifacts);
        census.map(&self.owners);
        census.map(&self.artifacts);
        census.map(&self.artifacts.components);
        census.map(&self.inherited_components);
        for component in self.inherited_components.values() {
            census.weak_allocation(component.key(), component.allocation_bytes);
        }
        for (component, _) in self.artifacts.components.values() {
            census.weak_allocation(component.key(), component.allocation_bytes);
        }
        for (owner, _) in self.owners.values() {
            census.weak_allocation(
                owner.allocation.as_ptr().cast::<()>() as usize,
                owner.allocation_bytes,
            );
            if let Some(dependency) = &owner.dependency {
                census.artifact_key(&dependency.procedure().0);
                if let MemoOwnerDependency::PayloadProjection {
                    artifacts,
                    arenas,
                    provenance,
                    ..
                } = dependency
                {
                    if census.shared_allocation(Arc::as_ptr(artifacts) as usize, || {
                        std::mem::size_of_val(artifacts.as_ref()) + 2 * std::mem::size_of::<usize>()
                    }) {
                        census.owned_vec(artifacts);
                    }
                    for artifact in artifacts.iter() {
                        census.weak_allocation(
                            artifact.as_ptr() as usize,
                            std::mem::size_of::<SemanticArtifact>()
                                + 2 * std::mem::size_of::<usize>(),
                        );
                    }
                    if census.shared_allocation(Arc::as_ptr(arenas) as usize, || {
                        std::mem::size_of_val(arenas.as_ref()) + 2 * std::mem::size_of::<usize>()
                    }) {
                        census.owned_vec(arenas);
                    }
                    if census.shared_allocation(Arc::as_ptr(provenance) as usize, || {
                        std::mem::size_of_val(provenance.as_ref())
                            + 2 * std::mem::size_of::<usize>()
                    }) {
                        census.owned_vec(provenance);
                    }
                    for arena in arenas.iter() {
                        census.weak_allocation(
                            arena.as_ptr() as usize,
                            std::mem::size_of::<crate::analyzer::semantic::OracleRelationArena>()
                                + 2 * std::mem::size_of::<usize>(),
                        );
                    }
                }
            }
        }
        for (artifact, _) in self.artifacts.values() {
            census.owned_vec(&artifact.components);
            census.weak_allocation(
                artifact.allocation.as_ptr() as usize,
                std::mem::size_of::<SemanticArtifact>() + 2 * std::mem::size_of::<usize>(),
            );
            census.artifact_key(&artifact.key);
            census.shared_allocation(Arc::as_ptr(&artifact.cache_pins) as usize, || {
                std::mem::size_of_val(artifact.cache_pins.as_ref())
                    + 2 * std::mem::size_of::<usize>()
            });
        }
    }

    /// Payload capacity census for the descriptor's owned hash tables.
    pub fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::{conservative_heap_bytes, hash_table_heap_bytes};
        let identities = self
            .owners
            .values()
            .filter_map(|(owner, _)| owner.dependency.as_ref())
            .map(|dependency| {
                dependency
                    .procedure()
                    .0
                    .path()
                    .as_str()
                    .len()
                    .saturating_add(match dependency {
                        MemoOwnerDependency::PayloadProjection {
                            artifacts,
                            arenas,
                            provenance,
                            ..
                        } => {
                            3 * (std::mem::size_of::<Vec<StableDigest>>()
                                + 2 * std::mem::size_of::<usize>())
                                + artifacts.capacity()
                                    * std::mem::size_of::<Weak<SemanticArtifact>>()
                                + arenas.capacity()
                                    * std::mem::size_of::<
                                        Weak<crate::analyzer::semantic::OracleRelationArena>,
                                    >()
                                + provenance.capacity() * std::mem::size_of::<StableDigest>()
                        }
                        MemoOwnerDependency::Source(_) => 0,
                    })
            })
            .chain(
                self.artifacts
                    .values()
                    .map(|(artifact, _)| artifact.key.path().as_str().len()),
            )
            .fold(0usize, usize::saturating_add);
        identities
            .saturating_add(self.construction_receipt.heap_bytes())
            .saturating_add(
                self.acquired_owners.capacity() * (std::mem::size_of::<usize>() + 1)
                    + self.acquired_artifacts.capacity()
                        * (std::mem::size_of::<(StableDigest, usize)>() + 1),
            )
            .saturating_add(self.owners.capacity().saturating_mul(
                std::mem::size_of::<(usize, (ResidentOwnerReceipt, SemanticWork))>() + 1,
            ))
            .saturating_add(self.artifacts.capacity().saturating_mul(
                std::mem::size_of::<((StableDigest, usize), (ResidentArtifact, SemanticWork))>()
                    + 1,
            ))
            .saturating_add(hash_table_heap_bytes(
                self.artifacts.components.capacity(),
                std::mem::size_of::<(usize, (ResidentComponent, usize))>(),
            ))
            .saturating_add(hash_table_heap_bytes(
                self.inherited_components.capacity(),
                std::mem::size_of::<(usize, ResidentComponent)>(),
            ))
            .saturating_add(self.artifacts.values().fold(0usize, |sum, (artifact, _)| {
                sum.saturating_add(conservative_heap_bytes(
                    artifact
                        .components
                        .capacity()
                        .saturating_mul(std::mem::size_of::<ResidentComponent>()),
                ))
            }))
            // Each component's Weak keeps its Arc allocation alive after the
            // last strong holder drops; charge every distinct one once, as the
            // allocation visitor does.
            .saturating_add(
                self.inherited_components
                    .values()
                    .filter(|component| !self.artifacts.components.contains_key(&component.key()))
                    .chain(
                        self.artifacts
                            .components
                            .values()
                            .map(|(component, _)| component),
                    )
                    .fold(0usize, |sum, component| {
                        sum.saturating_add(component.allocation_bytes)
                    }),
            )
    }
}

#[cfg(test)]
thread_local! {
    static MEMO_HIT_HOOK: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Runs on this thread after a memo hit's dependencies are admitted, and again
/// before a memo fill's work is replayed: the points where another policy can
/// change the residency of a cached artifact.
#[cfg(test)]
fn run_memo_hit_hook() {
    if let Some(mut hook) = MEMO_HIT_HOOK.with(|slot| slot.borrow_mut().take()) {
        hook();
        MEMO_HIT_HOOK.with(|slot| *slot.borrow_mut() = Some(hook));
    }
}

#[derive(Debug, Clone, Copy)]
pub enum SemanticMemoAdmissionMiss {
    MissingDependency,
    Residency(SemanticBudgetExceeded),
}

/// Private dependency receipts owned by one speculative budget clone.
pub struct MemoTouchTransaction(Vec<MemoTouchBranch>);
struct MemoTouchBranch {
    original: std::sync::Weak<Mutex<MemoDependencyTouches>>,
    local: Arc<Mutex<MemoDependencyTouches>>,
}

#[derive(Debug, Default)]
struct MemoDependencyTouches {
    construction_receipt: ArtifactConstructionReceiptBuilder,
    owners: HashSet<usize>,
    artifacts: HashSet<(StableDigest, usize)>,
    inherited_components: HashMap<usize, ResidentComponent>,
}

/// Query-local measurement interval. Dropping it retires its observer even
/// when a computation returns early; staging copies preserve value semantics.
#[derive(Debug)]
pub struct SemanticBudgetReplaySnapshot {
    construction_peak: Option<ExecutionMemoryPeak>,
    owner: Arc<Mutex<MemoDependencyTouches>>,
    cumulative: SemanticWork,
    performed: SemanticWork,
    artifacts: Arc<ResidentArtifacts>,
    owners: Arc<ResidentOwners>,
    raw_resident: SemanticWork,
}

#[derive(Debug, Clone)]
struct ReplayObserver {
    owner: Weak<Mutex<MemoDependencyTouches>>,
    base: SemanticWork,
    peak: SemanticWork,
    resident: ResidentInterval,
}

/// The most rows a computation held at once above what it inherited, scratch
/// included. `base` is the balance the interval began with that is still held:
/// when an inherited holder expires mid-interval the base drops by its census,
/// so the expiry is not mistaken for room the computation can count on, and a
/// later admission is measured against what is really still there.
#[derive(Debug, Clone)]
struct ResidentInterval {
    base: SemanticWork,
    peak: SemanticWork,
    /// Whether the interval ran beside its parent's holders (a root child) or
    /// under an allowance of its own.
    coexists: bool,
    inherited_owners: Arc<ResidentOwners>,
    inherited_artifacts: Arc<ResidentArtifacts>,
    /// Inherited components that expired inside the interval. Kept apart so
    /// an expiry never copies the shared inherited registry.
    retired_inherited_components: Arc<HashSet<usize>>,
    used_inherited_components: Arc<HashMap<usize, ResidentComponent>>,
}

impl ResidentInterval {
    fn independent() -> Self {
        Self {
            base: SemanticWork::default(),
            peak: SemanticWork::default(),
            coexists: false,
            inherited_owners: Arc::default(),
            inherited_artifacts: Arc::default(),
            retired_inherited_components: Arc::default(),
            used_inherited_components: Arc::default(),
        }
    }

    fn beginning(
        used: SemanticWork,
        owners: &Arc<ResidentOwners>,
        artifacts: &Arc<ResidentArtifacts>,
        coexists: bool,
    ) -> Self {
        Self {
            base: used,
            peak: SemanticWork::default(),
            coexists,
            inherited_owners: Arc::clone(owners),
            inherited_artifacts: Arc::clone(artifacts),
            retired_inherited_components: Arc::default(),
            used_inherited_components: Arc::default(),
        }
    }

    fn observe(&mut self, used: SemanticWork) {
        self.peak = self.peak.component_max(used.saturating_sub(self.base));
    }

    fn record_components<'a>(
        &mut self,
        components: impl IntoIterator<Item = &'a ResidentComponent>,
    ) {
        for component in components {
            if self.holds_inherited_component(component.key()) {
                Arc::make_mut(&mut self.used_inherited_components)
                    .entry(component.key())
                    .or_insert_with(|| component.clone());
            }
        }
    }

    fn owner_expired(&mut self, key: &usize, census: SemanticWork) {
        if self.inherited_owners.contains_key(key) {
            self.base = self.base.saturating_sub(census);
        }
    }

    /// Registered or borrowed at the interval's start and not yet retired. A
    /// root child of a carved ledger inherits borrowed identities that have
    /// no local registry entry, and they are dependencies all the same.
    fn holds_inherited_component(&self, key: usize) -> bool {
        (self.inherited_artifacts.components.contains_key(&key)
            || self.inherited_artifacts.borrowed.contains(&key))
            && !self.retired_inherited_components.contains(&key)
    }

    fn artifact_component_expired(&mut self, key: usize, census: SemanticWork) {
        // Only registered components are in `base`; borrowed ones were never
        // charged here.
        if self.inherited_artifacts.components.contains_key(&key)
            && !self.retired_inherited_components.contains(&key)
        {
            Arc::make_mut(&mut self.retired_inherited_components).insert(key);
            self.base = self.base.saturating_sub(census);
        }
    }
}

type ResidentOwner = dyn std::any::Any + Send + Sync;

type ResidentOwners = HashMap<usize, (ResidentOwnerReceipt, SemanticWork)>;

#[derive(Debug, Clone)]
struct ResidentOwnerReceipt {
    allocation: Weak<ResidentOwner>,
    // A Weak keeps the allocation's inline storage after the value drops.
    // Capture its concrete size before erasure; never inspect a dead value.
    allocation_bytes: usize,
    dependency: Option<MemoOwnerDependency>,
}

#[derive(Debug, Clone)]
enum MemoOwnerDependency {
    Source(MemoSourceDependency),
    PayloadProjection {
        procedure: crate::analyzer::semantic::DurableProcedureKey,
        digest: StableDigest,
        artifacts: Arc<Vec<Weak<SemanticArtifact>>>,
        arenas: Arc<Vec<Weak<crate::analyzer::semantic::OracleRelationArena>>>,
        provenance: Arc<Vec<StableDigest>>,
    },
}

impl MemoOwnerDependency {
    fn same_projection(&self, other: &Self) -> bool {
        // Order-independent identity-set equality in linear time.
        fn same_owners<T>(left: &[Weak<T>], right: &[Weak<T>]) -> bool {
            let identity = |owner: &Weak<T>| owner.as_ptr().cast::<()>() as usize;
            if left.len() != right.len() {
                return false;
            }
            if let ([owner], [other]) = (left, right) {
                return owner.strong_count() > 0 && owner.ptr_eq(other);
            }
            let distinct = |owners: &[Weak<T>]| {
                owners
                    .iter()
                    .map(identity)
                    .collect::<std::collections::HashSet<usize>>()
            };
            let right = distinct(right);
            right.len() == left.len()
                && distinct(left) == right
                && left.iter().all(|owner| owner.strong_count() > 0)
        }
        match (self, other) {
            (
                Self::PayloadProjection {
                    procedure: left_procedure,
                    digest: left_digest,
                    artifacts: left_artifacts,
                    arenas: left_arenas,
                    provenance: left_provenance,
                },
                Self::PayloadProjection {
                    procedure: right_procedure,
                    digest: right_digest,
                    artifacts: right_artifacts,
                    arenas: right_arenas,
                    provenance: right_provenance,
                },
            ) => {
                left_procedure == right_procedure
                    && left_digest == right_digest
                    && same_owners(left_artifacts, right_artifacts)
                    && same_owners(left_arenas, right_arenas)
                    && left_provenance == right_provenance
            }
            _ => false,
        }
    }

    fn procedure(&self) -> &crate::analyzer::semantic::DurableProcedureKey {
        match self {
            Self::Source(source) => &source.procedure,
            Self::PayloadProjection { procedure, .. } => procedure,
        }
    }
}

impl ResidentOwnerReceipt {
    fn strong_count(&self) -> usize {
        self.allocation.strong_count()
    }
    fn upgrade(&self) -> Option<Arc<ResidentOwner>> {
        self.allocation.upgrade()
    }
}

/// Exact source address; the artifact key includes the blob and adapter identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoSourceDependency {
    pub procedure: crate::analyzer::semantic::DurableProcedureKey,
    pub acquisition: MemoSourceAcquisition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoSourceAcquisition {
    Admit,
    Hold,
    Readmit,
}

/// A real allocation retained by the current region, never a residency marker.
#[derive(Clone)]
pub struct MemoDependencyGuard {
    // All staging clones share release, so no discarded probe can prolong a
    // provider's source lifetime after another clone reconciles its ledger.
    allocation: Arc<Mutex<Option<Arc<ResidentOwner>>>>,
    pub census: SemanticWork,
    provider_lifetime: Option<Weak<()>>,
}

impl MemoDependencyGuard {
    /// Source guards use the active provider's lifetime. Region-owned
    /// allocations may omit it; all staging clones share allocation release.
    pub fn new<T: Send + Sync + 'static>(
        allocation: Arc<T>,
        census: SemanticWork,
        provider_lifetime: Option<Weak<()>>,
    ) -> Self {
        Self {
            allocation: Arc::new(Mutex::new(Some(allocation))),
            census,
            provider_lifetime,
        }
    }

    fn allocation(&self) -> Option<Arc<ResidentOwner>> {
        self.allocation
            .lock()
            .expect("memo dependency allocation poisoned")
            .clone()
    }

    fn retain_while_provider_lives(&self) -> bool {
        if self
            .provider_lifetime
            .as_ref()
            .is_none_or(|owner| owner.strong_count() > 0)
        {
            return true;
        }
        self.allocation
            .lock()
            .expect("memo dependency allocation poisoned")
            .take();
        false
    }
}

impl fmt::Debug for MemoDependencyGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoDependencyGuard")
            .field("census", &self.census)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub enum MemoDependencyRefusal {
    MissingDependency,
    SourceAdmission(SemanticBudgetExceeded),
    Provider(SemanticProviderError),
}

pub trait MemoDependencyReacquirer {
    fn resident_payload_projection(
        &self,
        _procedure: &crate::analyzer::semantic::DurableProcedureKey,
        _artifact: &Weak<SemanticArtifact>,
    ) -> Result<MemoDependencyGuard, MemoDependencyRefusal> {
        Err(MemoDependencyRefusal::MissingDependency)
    }

    fn hold_source(
        &self,
        key: &MemoSourceDependency,
        max_bytes: usize,
    ) -> Result<MemoDependencyGuard, MemoDependencyRefusal>;

    fn readmit_source(
        &self,
        key: &MemoSourceDependency,
        max_bytes: usize,
    ) -> Result<MemoDependencyGuard, MemoDependencyRefusal> {
        self.hold_source(key, max_bytes)
    }

    fn admit_source(
        &self,
        _key: &MemoSourceDependency,
        _max_bytes: usize,
    ) -> Result<MemoDependencyGuard, MemoDependencyRefusal> {
        Err(MemoDependencyRefusal::MissingDependency)
    }

    // A validity key alone does not select stored-publication provenance.
    // Providers without an exact cache acquisition path must retain the miss.
    fn artifact(
        &self,
        _key: &crate::analyzer::semantic::SemanticArtifactKey,
        _capabilities: &SemanticCapabilities,
    ) -> Result<Arc<SemanticArtifact>, MemoDependencyRefusal> {
        Err(MemoDependencyRefusal::MissingDependency)
    }
}

fn weak_resident_owner<T: Send + Sync + 'static>(owner: &Arc<T>) -> ResidentOwnerReceipt {
    // Match the shared census's Arc inline-plus-two-counter convention.
    // This excludes nested allocations owned only by a live strong value.
    let allocation_bytes = std::mem::size_of::<T>() + 2 * std::mem::size_of::<usize>();
    let erased: Arc<ResidentOwner> = Arc::clone(owner) as Arc<ResidentOwner>;
    ResidentOwnerReceipt {
        allocation: Arc::downgrade(&erased),
        allocation_bytes,
        dependency: None,
    }
}

#[derive(Debug, Clone)]
struct ResidentArtifact {
    allocation: Weak<SemanticArtifact>,
    construction_peak: u64,
    construction_peak_key: [u8; 32],
    resident_refused: bool,
    cache_pins: Arc<crate::analyzer::semantic::ir::ArtifactCachePins>,
    key: crate::analyzer::semantic::SemanticArtifactKey,
    capabilities: SemanticCapabilities,
    components: Vec<ResidentComponent>,
}

/// A weak allocation identity keeps its address reserved without making a
/// cache-only artifact count as a consumer.
#[derive(Debug, Clone)]
struct ResidentComponent {
    allocation: Weak<dyn std::any::Any + Send + Sync>,
    allocation_bytes: usize,
    census: SemanticWork,
}

impl ResidentComponent {
    fn new<T: Send + Sync + 'static>(allocation: &Arc<T>, census: SemanticWork) -> Self {
        let erased: Arc<dyn std::any::Any + Send + Sync> = allocation.clone();
        Self {
            allocation: Arc::downgrade(&erased),
            allocation_bytes: std::mem::size_of::<T>() + 2 * std::mem::size_of::<usize>(),
            census,
        }
    }

    fn key(&self) -> usize {
        self.allocation.as_ptr().cast::<()>() as usize
    }
}

fn artifact_components(artifact: &Arc<SemanticArtifact>) -> Vec<ResidentComponent> {
    let mut components = Vec::new();
    let mut layer = artifact;
    while let Some(base) = layer.shared_ownership_base() {
        components.push(ResidentComponent::new(
            layer,
            layer.work().saturating_sub(base.work()),
        ));
        layer = base;
    }
    let base = layer.base_allocation().expect("native artifact has a base");
    components.push(ResidentComponent::new(
        layer,
        layer.work().saturating_sub(base.base_work()),
    ));
    components.push(ResidentComponent::new(base, base.base_work()));
    debug_assert_eq!(
        components
            .iter()
            .fold(SemanticWork::default(), |sum, item| sum
                .conservative_add(item.census)),
        artifact.work()
    );
    components
}

impl ResidentArtifact {
    fn new(artifact: &Arc<SemanticArtifact>) -> Self {
        Self {
            allocation: Arc::downgrade(artifact),
            construction_peak: artifact.construction_peak(),
            construction_peak_key: *artifact.construction_peak_key().as_bytes(),
            resident_refused: crate::analyzer::semantic::leases::artifact_resident_refused(
                artifact,
            ),
            key: artifact.key().clone(),
            capabilities: artifact.capabilities().clone(),
            cache_pins: Arc::clone(&artifact.cache_pins),
            components: artifact_components(artifact),
        }
    }

    fn upgrade(&self) -> Option<Arc<SemanticArtifact>> {
        self.allocation.upgrade()
    }

    fn has_consumer(&self) -> bool {
        let pins = self.cache_pins.lock();
        self.allocation
            .upgrade()
            .is_some_and(|artifact| Arc::strong_count(&artifact) > *pins + 1)
    }

    fn consumer(&self) -> Option<Arc<SemanticArtifact>> {
        let pins = self.cache_pins.lock();
        let artifact = self.allocation.upgrade()?;
        if Arc::strong_count(&artifact) > *pins + 1 {
            Some(artifact)
        } else {
            // Drop the observation under the mutex, so another observer
            // cannot count it as a root pin after this lock is released.
            drop(artifact);
            None
        }
    }
}

/// Refund and remove using one liveness observation per admission.
#[cfg(test)]
fn refund_expired_residents<Key: Eq + std::hash::Hash, Owner>(
    entries: &mut HashMap<Key, (Owner, SemanticWork)>,
    used: &mut SemanticWork,
    is_live: impl FnMut(&Owner) -> bool,
) -> SemanticWork {
    refund_expired_residents_noting(entries, used, is_live, |_, _| {})
}

/// [`refund_expired_residents`] that also names each admission it removed.
fn refund_expired_residents_noting<Key: Eq + std::hash::Hash, Owner>(
    entries: &mut HashMap<Key, (Owner, SemanticWork)>,
    used: &mut SemanticWork,
    mut is_live: impl FnMut(&Owner) -> bool,
    mut expired: impl FnMut(&Key, &SemanticWork),
) -> SemanticWork {
    let mut refunded = SemanticWork::default();
    entries.retain(|key, (owner, work)| {
        if is_live(owner) {
            true
        } else {
            expired(key, work);
            *used = used.saturating_sub(*work);
            refunded = refunded.saturating_add(*work);
            false
        }
    });
    refunded
}

type ResidentArtifactKey = (StableDigest, usize);

#[derive(Default)]
struct RetiredComponents {
    census: SemanticWork,
    components: Vec<ResidentComponent>,
}

impl RetiredComponents {
    fn append(&mut self, other: Self) {
        self.census = self.census.conservative_add(other.census);
        self.components.extend(other.components);
    }
}

#[derive(Debug, Clone, Default)]
struct ResidentArtifacts {
    entries: HashMap<ResidentArtifactKey, (ResidentArtifact, SemanticWork)>,
    components: HashMap<usize, (ResidentComponent, usize)>,
    borrowed: HashSet<usize>,
}

impl std::ops::Deref for ResidentArtifacts {
    type Target = HashMap<ResidentArtifactKey, (ResidentArtifact, SemanticWork)>;
    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

impl<'a> IntoIterator for &'a ResidentArtifacts {
    type Item = (
        &'a ResidentArtifactKey,
        &'a (ResidentArtifact, SemanticWork),
    );
    type IntoIter =
        std::collections::hash_map::Iter<'a, ResidentArtifactKey, (ResidentArtifact, SemanticWork)>;
    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter()
    }
}

impl ResidentArtifacts {
    fn extend(
        &mut self,
        entries: impl IntoIterator<Item = (ResidentArtifactKey, (ResidentArtifact, SemanticWork))>,
    ) {
        for (key, value) in entries {
            if !self.entries.contains_key(&key) {
                self.insert(key, value);
            }
        }
    }
    fn total(&self) -> SemanticWork {
        self.components
            .iter()
            .fold(SemanticWork::default(), |sum, (key, (component, _))| {
                if self.borrowed.contains(key) {
                    sum
                } else {
                    sum.conservative_add(component.census)
                }
            })
    }

    /// Census held only by holders without a live consumer. While every
    /// holder is live this is a liveness scan with no census arithmetic.
    fn expired_census(&self) -> SemanticWork {
        if self.entries.values().all(|(owner, _)| owner.has_consumer()) {
            return SemanticWork::default();
        }
        self.total().saturating_sub(self.live_total())
    }

    fn live_total(&self) -> SemanticWork {
        let mut seen = HashSet::new();
        let mut total = SemanticWork::default();
        for (owner, _) in self.entries.values() {
            if owner.has_consumer() {
                for component in &owner.components {
                    if !self.borrowed.contains(&component.key()) && seen.insert(component.key()) {
                        total = total.conservative_add(component.census);
                    }
                }
            }
        }
        total
    }

    /// No allocation is needed while every registered holder is live.
    fn live_component_keys(&self) -> Option<HashSet<usize>> {
        if self.entries.values().all(|(owner, _)| owner.has_consumer()) {
            return None;
        }
        let mut keys = HashSet::new();
        for (owner, _) in self.entries.values() {
            if owner.has_consumer() {
                keys.extend(owner.components.iter().map(ResidentComponent::key));
            }
        }
        Some(keys)
    }

    fn component_is_live(&self, key: usize, keys: &Option<HashSet<usize>>) -> bool {
        self.borrowed.contains(&key)
            || keys.as_ref().map_or_else(
                || self.components.contains_key(&key),
                |keys| keys.contains(&key),
            )
    }

    fn marginal(&self, artifact: &ResidentArtifact) -> SemanticWork {
        artifact
            .components
            .iter()
            .fold(SemanticWork::default(), |sum, component| {
                if self.has_component(component.key()) {
                    sum
                } else {
                    sum.conservative_add(component.census)
                }
            })
    }

    fn has_component(&self, key: usize) -> bool {
        self.components.contains_key(&key) || self.borrowed.contains(&key)
    }

    fn insert(
        &mut self,
        key: ResidentArtifactKey,
        entry: (ResidentArtifact, SemanticWork),
    ) -> SemanticWork {
        assert!(!self.entries.contains_key(&key));
        let delta = self.marginal(&entry.0);
        for component in &entry.0.components {
            let resident = self
                .components
                .entry(component.key())
                .or_insert((component.clone(), 0));
            assert_eq!(resident.0.census, component.census);
            resident.1 += 1;
        }
        self.entries.insert(key, entry);
        delta
    }

    fn remove(&mut self, key: &ResidentArtifactKey) -> Option<RetiredComponents> {
        let (artifact, _) = self.entries.remove(key)?;
        let mut retired = RetiredComponents::default();
        for component in artifact.components {
            let resident = self
                .components
                .get_mut(&component.key())
                .expect("tracked component");
            assert!(resident.1 > 0, "component holder count underflow");
            resident.1 -= 1;
            if resident.1 == 0 {
                let (component, _) = self
                    .components
                    .remove(&component.key())
                    .expect("tracked component");
                if !self.borrowed.contains(&component.key()) {
                    retired.census = retired.census.conservative_add(component.census);
                    retired.components.push(component);
                }
            }
        }
        Some(retired)
    }

    fn retain(
        &mut self,
        mut keep: impl FnMut(&ResidentArtifactKey, &(ResidentArtifact, SemanticWork)) -> bool,
    ) -> RetiredComponents {
        let removed: Vec<_> = self
            .entries
            .iter()
            .filter_map(|(key, entry)| (!keep(key, entry)).then_some(*key))
            .collect();
        let mut retired = RetiredComponents::default();
        for key in removed {
            retired.append(self.remove(&key).expect("entry exists"));
        }
        retired
    }
}

/// Artifact-free procedure identity and the source regions it does not own.
#[derive(Debug, Clone)]
pub struct SemanticProcedureInventoryEntry {
    pub locator: crate::analyzer::semantic::SemanticLocator,
    pub kind: crate::analyzer::semantic::ProcedureKind,
    pub source_range_holes: Vec<crate::analyzer::semantic::SourceSpan>,
}

/// The identity-only result of a language's procedure inventory.
pub type SemanticProcedureInventory = SemanticOutcome<Vec<SemanticProcedureInventoryEntry>>;

pub use brokk_bifrost_semantic_api::analyzer::semantic::provider::StorageLanguageKey;

use std::collections::HashMap;

use crate::analyzer::semantic::leases::SemanticArtifactLeaseChild;

#[cfg(test)]
mod demand_admission_peak_tests {
    use super::*;

    #[test]
    fn demand_admission_peak_observes_discarded_clones_without_changing_default_replay() {
        let initial = SemanticWork {
            program_points: 3,
            ..SemanticWork::default()
        };
        let extra = SemanticWork {
            program_points: 7,
            ..SemanticWork::default()
        };
        let mut baseline = SemanticBudget::default();
        baseline.admit(initial).unwrap();
        let before = baseline.replay_snapshot();
        let mut ordinary = baseline.clone();
        ordinary.admit(extra).unwrap();
        let expected = ordinary.replay_since(&before);
        let (observed, peak) = baseline.with_admission_peak(|tracked| {
            let mut clone = tracked.clone();
            clone.admit(extra).unwrap();
            clone
        });
        assert_eq!(observed.replay_since(&before), expected);
        assert_eq!(
            baseline.replay_since(&before),
            SemanticBudgetReplay::default()
        );
        assert_eq!(peak.required, extra);
        assert_eq!(peak.checks, 1);
        assert!(peak.replayable);
        assert_eq!(baseline.resident(), initial);
        assert_eq!(baseline.refusal_count(), 0);
    }

    #[test]
    fn demand_admission_peak_includes_nested_stage_room_and_ignores_performed_work() {
        let mut baseline = SemanticBudget::default();
        baseline
            .admit(SemanticWork {
                values: 5,
                ..SemanticWork::default()
            })
            .unwrap();
        let (_, peak) = baseline.with_admission_peak(|tracked| {
            let mut first = tracked.clone();
            first
                .admit(SemanticWork {
                    values: 4,
                    ..SemanticWork::default()
                })
                .unwrap();
            let mut nested = first.clone();
            nested
                .admit(SemanticWork {
                    values: 8,
                    ..SemanticWork::default()
                })
                .unwrap();
            nested.charge_work(SemanticWork {
                values: 1000,
                ..SemanticWork::default()
            });
        });
        assert_eq!(peak.required.values, 12);
        assert_eq!(peak.checks, 2);
        assert_eq!(baseline.resident().values, 5);
        assert_eq!(baseline.performed().values, 5);
    }
    #[test]
    fn demand_admission_peak_refuses_credit_from_expired_inherited_holders() {
        let rows = SemanticWork {
            values: 5,
            ..Default::default()
        };
        let owner = Arc::new(());
        let mut baseline = SemanticBudget::default();
        baseline.admit(rows).unwrap();
        baseline.track_replay_holder(&owner, rows);
        let (_, peak) = baseline.with_admission_peak(|tracked| {
            drop(owner);
            let mut staged = tracked.clone();
            staged
                .admit(SemanticWork {
                    values: 3,
                    ..Default::default()
                })
                .unwrap();
        });
        assert!(
            !peak.replayable,
            "a warm body must fall back to cold admission"
        );
        assert_eq!(baseline.refusal_count(), 0);
    }
}

#[cfg(test)]
mod live_invocation_tests {
    use super::*;
    use crate::analyzer::semantic::*;
    use brokk_bifrost_core::analyzer::model::Language;

    fn invocation_anchor(start: u32, end: u32) -> SourceAnchor {
        SourceAnchor::new(
            SourceSpan::new(
                SourcePosition::new(start, 0, start),
                SourcePosition::new(end, 0, end),
            )
            .unwrap(),
            0,
        )
    }

    fn invocation_parts(language: Language, deferred: bool) -> ProcedureSemanticsParts {
        let file_anchor = invocation_anchor(0, 100);
        let call_anchor = invocation_anchor(20, 30);
        let declaration = DeclarationLocator::new(vec![
            DeclarationSegment::named(DeclarationSegmentKind::Function, "run", file_anchor, 0)
                .unwrap(),
        ])
        .unwrap();
        let locator = SemanticLocator::new(
            WorkspaceMountId::hash_bytes(b"live-invocation-coverage"),
            WorkspaceRelativePath::new("fixture.js").unwrap(),
            SemanticLanguage::Standard(language),
            declaration,
            SemanticRole::Procedure,
            file_anchor,
        );
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        let call_source = SourceMappingId::new(1);
        let mut parts = ProcedureSemanticsParts::new(
            ProcedureId::new(0),
            locator.clone(),
            ProcedureKind::Function,
            source,
            evidence,
            ProcedureSemanticsParts::may_replace_properties(),
        );
        parts.source_mappings.push(SourceMapping {
            id: source,
            locator: locator.clone(),
            kind: SourceMappingKind::Exact,
            ast_identity: None,
        });
        parts.source_mappings.push(SourceMapping {
            id: call_source,
            locator: locator.with_declaration_role_anchor(
                locator.declaration().clone(),
                SemanticRole::CallSite,
                call_anchor,
            ),
            kind: SourceMappingKind::Exact,
            ast_identity: None,
        });
        let call_id = CallSiteId::new(0);
        let call = SemanticCallSite {
            id: call_id,
            point: ProgramPointId::new(0),
            invocation_mode: CallInvocationMode::Ordinary,
            execution_timing: ExecutionTiming::SameInvocation,
            callee: ValueId::new(0),
            receiver: None,
            member_selection: None,
            arguments: Box::new([]),
            normal_results: Box::new([]),
            result: None,
            thrown: None,
            declared_targets: CallableTargetResolution::Unknown,
            target_evidence: evidence,
            normal_continuation: ControlContinuation::Unknown,
            exceptional_continuation: ControlContinuation::Unknown,
            source: call_source,
            evidence,
        };
        let calls_gap = SemanticGap {
            id: SemanticGapId::new(0),
            point: call.point,
            subject: SemanticGapSubject::CallSite(call_id),
            capability: SemanticCapability::Calls,
            impacts: SemanticGapImpacts::single(SemanticGapImpact::CallEvaluation),
            kind: SemanticGapKind::Unknown,
            budget: None,
            discharge: SemanticGapDischarge::None,
            dispatch: CallTargetDispatch::Unspecified,
            detail: Arc::from("unknown call target"),
            source: call_source,
            evidence,
        };
        let callable_gap = SemanticGap {
            id: SemanticGapId::new(1),
            point: call.point,
            subject: SemanticGapSubject::Value(call.callee),
            capability: SemanticCapability::CallableReferences,
            impacts: SemanticGapImpacts::single(SemanticGapImpact::ValueFlow),
            kind: SemanticGapKind::Unknown,
            budget: None,
            discharge: SemanticGapDischarge::None,
            dispatch: CallTargetDispatch::Unspecified,
            detail: Arc::from("unknown callable reference"),
            source: call_source,
            evidence,
        };
        let mut obligations = vec![CallTargetObligation {
            call: call_id,
            gap: calls_gap.id,
            impacts: calls_gap.impacts,
        }];
        parts.gaps.extend([calls_gap, callable_gap]);
        if deferred {
            let dispatch = SemanticGap {
                id: SemanticGapId::new(2),
                point: call.point,
                subject: SemanticGapSubject::CallSite(call_id),
                capability: SemanticCapability::DynamicDispatch,
                impacts: SemanticGapImpacts::single(SemanticGapImpact::DispatchCoverage),
                kind: SemanticGapKind::Unknown,
                budget: None,
                discharge: SemanticGapDischarge::None,
                dispatch: CallTargetDispatch::Unspecified,
                detail: Arc::from("dynamic dispatch"),
                source: call_source,
                evidence,
            };
            obligations.push(CallTargetObligation {
                call: call_id,
                gap: dispatch.id,
                impacts: dispatch.impacts,
            });
            parts.gaps.push(dispatch);
        }
        parts.call_sites.push(call);
        parts.footprint_coverage.contract_version = FOOTPRINT_COVERAGE_CONTRACT_VERSION;
        parts.footprint_coverage.boundary = if deferred {
            Err(FootprintRefusal::DeferredCallResultConversion)
        } else {
            Ok(())
        };
        parts.footprint_coverage.classes = [FootprintDisposition::Represented; 15];
        if deferred {
            parts.footprint_coverage.classes
                [(FootprintClass::ConversionInitialization.code() - 1) as usize] =
                FootprintDisposition::Refused(FootprintRefusal::DeferredCallResultConversion);
            parts
                .footprint_coverage
                .residual_conversions
                .push(ResidualConversionSite {
                    start: 20,
                    end: 30,
                    kind: ResidualConversionKind::Call,
                });
        }
        parts.footprint_coverage.call_target_obligations = obligations.clone();
        parts.call_control_coverage.source_boundary = Ok(());
        parts.call_control_coverage.admission = if deferred {
            Err(FootprintRefusal::DeferredCallResultConversion)
        } else {
            Ok(())
        };
        parts
            .call_control_coverage
            .branches
            .push(CallControlBranch {
                start: 20,
                end: 30,
                kind: CallControlKind::ExplicitCall,
                disposition: CallControlDisposition::Represented,
            });
        parts.call_control_coverage.call_target_obligations = obligations;
        if deferred {
            parts
                .call_control_coverage
                .residual_conversions
                .push(ResidualConversionSite {
                    start: 20,
                    end: 30,
                    kind: ResidualConversionKind::Call,
                });
        }
        parts
    }

    #[test]
    fn live_coverage_keeps_full_and_scoped_decisions_independent() {
        let mut parts = invocation_parts(Language::JavaScript, false);
        parts.call_control_coverage.admission = Err(FootprintRefusal::RelevantGap);
        parts.call_control_coverage.branches[0].disposition =
            CallControlDisposition::Refused(FootprintRefusal::RelevantGap);
        let coverage = LiveInvocationCoverage::from_source_parts(&mut parts)
            .expect("full coverage remains independently available");
        let mut budget = SemanticBudget::default();
        let cancellation = CancellationToken::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        assert!(matches!(
            coverage.admission(true, &mut request).unwrap(),
            FootprintAdmission::Admitted { .. }
        ));
        assert_eq!(
            coverage.admission(false, &mut request).unwrap(),
            FootprintAdmission::Refused(FootprintAdmissionRefusal::RefusedCoverage)
        );
    }

    #[test]
    fn live_coverage_rejects_unclassified_python_and_mismatched_rows() {
        let mut unclassified = invocation_parts(Language::Python, false);
        unclassified.footprint_coverage = ProcedureFootprintCoverage::unclassified();
        unclassified.call_control_coverage = ProcedureCallControlCoverage::default();
        assert!(!LiveInvocationCoverage::candidate(&unclassified));
        assert!(LiveInvocationCoverage::from_source_parts(&mut unclassified).is_none());

        let mut wrong_pair = invocation_parts(Language::JavaScript, false);
        wrong_pair.footprint_coverage.call_target_obligations[0].gap = SemanticGapId::new(1);
        wrong_pair.call_control_coverage.call_target_obligations[0].gap = SemanticGapId::new(1);
        assert!(LiveInvocationCoverage::from_source_parts(&mut wrong_pair).is_none());

        let mut wrong_span = invocation_parts(Language::JavaScript, true);
        wrong_span.footprint_coverage.residual_conversions[0].start = 21;
        wrong_span.call_control_coverage.residual_conversions[0].start = 21;
        assert!(LiveInvocationCoverage::from_source_parts(&mut wrong_span).is_none());
    }

    #[test]
    fn live_coverage_refuses_missing_obligations_and_ambiguous_call_anchors() {
        let mut missing = invocation_parts(Language::TypeScript, true);
        missing.footprint_coverage.call_target_obligations.clear();
        missing
            .call_control_coverage
            .call_target_obligations
            .clear();
        assert!(LiveInvocationCoverage::from_source_parts(&mut missing).is_none());

        let mut ambiguous = invocation_parts(Language::JavaScript, true);
        let mut second = ambiguous.call_sites[0].clone();
        second.id = CallSiteId::new(1);
        ambiguous.call_sites.push(second);
        let bounds = live_coverage_source_bounds(&ambiguous).unwrap();
        let spans = live_call_span_index(&ambiguous, bounds);
        assert_eq!(spans.get(&(20, 30)), Some(&None));
        assert!(LiveInvocationCoverage::from_source_parts(&mut ambiguous).is_none());
    }

    #[test]
    fn live_coverage_accepts_only_exact_js_ts_call_only_deferrals() {
        for language in [Language::JavaScript, Language::TypeScript] {
            let mut parts = invocation_parts(language, true);
            let coverage = LiveInvocationCoverage::from_source_parts(&mut parts)
                .expect("exact same-site call and dispatch gaps are admitted");
            let mut budget = SemanticBudget::default();
            let cancellation = CancellationToken::default();
            let mut request = SemanticRequest::new(&mut budget, &cancellation);
            assert!(matches!(
                coverage.admission(true, &mut request).unwrap(),
                FootprintAdmission::DeferredCallResultConversion { .. }
            ));
            assert!(matches!(
                coverage.admission(false, &mut request).unwrap(),
                FootprintAdmission::DeferredCallResultConversion { .. }
            ));
        }

        let mut python = invocation_parts(Language::Python, true);
        assert!(LiveInvocationCoverage::from_source_parts(&mut python).is_none());

        let mut with_write = invocation_parts(Language::JavaScript, true);
        let write = ResidualConversionSite {
            start: 40,
            end: 45,
            kind: ResidualConversionKind::Write,
        };
        with_write
            .footprint_coverage
            .residual_conversions
            .push(write);
        with_write
            .call_control_coverage
            .residual_conversions
            .push(write);
        assert!(LiveInvocationCoverage::from_source_parts(&mut with_write).is_none());
    }

    #[test]
    fn live_coverage_budget_refusal_keeps_its_typed_stop() {
        let mut parts = invocation_parts(Language::JavaScript, true);
        let coverage = LiveInvocationCoverage::from_source_parts(&mut parts).unwrap();
        let mut budget = SemanticBudget::uniform(1).unwrap();
        let refusal_mark = budget.refusal_mark();
        let cancellation = CancellationToken::default();
        let mut request =
            SemanticRequest::new(&mut budget, &cancellation).observing_refusals_since(refusal_mark);
        let (judged, refusal) = request.judged_with_refusal(|request| {
            let result = coverage.admission(true, request).unwrap();
            assert!(request.stop_observed());
            result
        });
        assert!(matches!(
            judged.value,
            FootprintAdmission::Refused(FootprintAdmissionRefusal::CoverageUnavailable)
        ));
        assert_eq!(
            refusal.unwrap().exceeded.dimension(),
            SemanticBudgetDimension::NestedEntries
        );
    }
}
