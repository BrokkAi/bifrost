//! Shared snapshot, publication, and complete-cache mechanics for language lowerers.
use crate::analyzer::semantic::ids::SemanticIrVersionCurrent;

use std::collections::HashMap;
use std::mem::size_of;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::Weak;
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::{AtomicBool, AtomicU8};
use std::sync::atomic::{AtomicU64, Ordering};

use brokk_bifrost_core::budgeted_value_cache::{
    BudgetedValueAcquisition, BudgetedValueCache, BudgetedValuePermit,
};
use brokk_bifrost_core::gitblob::BlobKey;
use brokk_bifrost_core::retention_budget::{
    AllocationCharge, BudgetRegion, BudgetedValue, RetainedBytes, RetentionBudget, SelfCharged,
    SharedAllocation, SharedValue,
};

use brokk_bifrost_core::complete_value_cache::CompleteValueWait;

use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;

use brokk_bifrost_core::analyzer::model::LanguageDialect;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use super::retained_weight::{self, ProcedureRows, SharedAllocations, heap};

use super::ContentIdentity;

use super::OverlaySnapshotId;

use crate::analyzer::semantic::ProcedureSemantics;

use crate::analyzer::semantic::ProcedureSemanticsParts;

use crate::analyzer::semantic::SemanticArtifact;

use crate::analyzer::semantic::SemanticArtifactBuildError;

use crate::analyzer::semantic::SemanticArtifactKey;

use crate::analyzer::semantic::SemanticCapabilities;

use crate::analyzer::semantic::SemanticIrVersion;

use crate::analyzer::semantic::SemanticOutcome;

use crate::analyzer::semantic::SemanticProviderError;

use crate::analyzer::semantic::SemanticRequest;

use crate::analyzer::semantic::SemanticWork;

use crate::analyzer::semantic::SourceRevision;

use crate::analyzer::semantic::WorkspaceMountId;

use crate::analyzer::semantic::WorkspaceRelativePath;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProvenancedArtifactKey {
    pub artifact: SemanticArtifactKey,
    pub built_from: crate::analyzer::semantic::StableDigest,
}

impl RetainedBytes for ProvenancedArtifactKey {
    fn retained_bytes(&self) -> usize {
        self.artifact
            .retained_bytes()
            .saturating_add(size_of::<crate::analyzer::semantic::StableDigest>())
    }
}

/// A lowerer's private classification, separate from the unchanged public error.
#[doc(hidden)]
pub struct LoweringFailure {
    pub error: SemanticProviderError,
    pub deterministic: bool,
}

impl LoweringFailure {
    pub fn deterministic(error: SemanticProviderError) -> Self {
        Self {
            error,
            deterministic: true,
        }
    }
}

impl From<SemanticProviderError> for LoweringFailure {
    fn from(error: SemanticProviderError) -> Self {
        Self {
            error,
            deterministic: false,
        }
    }
}

#[derive(Clone)]
struct CachedLoweringFailure {
    error: SemanticProviderError,
    work: SemanticWork,
}

impl RetainedBytes for CachedLoweringFailure {
    fn retained_bytes(&self) -> usize {
        brokk_bifrost_core::allocation_size::allocation_size(size_of::<Self>()).saturating_add(
            brokk_bifrost_core::allocation_size::allocation_size(self.error.to_string().len()),
        )
    }
}

/// Immutable complete-artifact cache shared by one concrete analyzer adapter.
///
/// The owner's retention budget bounds kept bytes. Incomplete outcomes are
/// never presented to this type, so a lookup can always be treated as a fully
/// validated immutable artifact. The in-flight map serializes construction for
/// one exact artifact key without retaining completed work.
#[derive(Clone)]
#[doc(hidden)]
pub struct CompleteSemanticArtifactCache {
    retention_budget: RetentionBudget,
    #[doc(hidden)]
    pub inner: BudgetedValueCache<ProvenancedArtifactKey, CachedSemanticArtifact>,
    /// The instance this cache published for each key, held weakly. The
    /// region revives a charged artifact after eviction, but it refuses one
    /// the budget could not charge, so a later miss would build a second
    /// instance while the first is still held. `ProcedureHandle` compares its
    /// artifact by pointer, so that second instance splits the handles a
    /// policy plan was compiled against from the ones its solve resolves and
    /// drops real flow (#2307). Reusing the live instance keeps one identity
    /// per key; the map holds no strong reference, so it bounds identity, not
    /// memory. It is keyed like `inner`, by provenance too, so an instance
    /// built from another stored publication is never reused (#9784).
    live: Arc<Mutex<LiveArtifacts>>,
    /// Independent deterministic typestate-continuation eviction witnesses
    /// shared by analyzer clones. Production builds carry neither the flags
    /// nor the control surface.
    #[cfg(any(test, feature = "test-support"))]
    selector_continuation_invalidation_armed: Arc<AtomicBool>,
    #[cfg(any(test, feature = "test-support"))]
    evaluation_root_continuation_invalidation_armed: Arc<AtomicBool>,
    #[cfg(any(test, feature = "test-support"))]
    active_invalidation_witness: Arc<AtomicU8>,
    #[cfg(any(test, feature = "test-support"))]
    selector_continuation_revival_census: Arc<Mutex<SemanticCacheRevivalCensus>>,
    #[cfg(any(test, feature = "test-support"))]
    evaluation_root_continuation_revival_census: Arc<Mutex<SemanticCacheRevivalCensus>>,
    /// How this analyzer produced each file's semantics, per file. Shared by
    /// analyzer clones for the same reason the cache itself is.
    #[cfg(any(test, feature = "test-support"))]
    materializations: Arc<Mutex<HashMap<WorkspaceRelativePath, SemanticMaterializationCensus>>>,
    #[cfg(any(test, feature = "test-support"))]
    acquiring: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(any(test, feature = "test-support"))]
impl Default for CompleteSemanticArtifactCache {
    fn default() -> Self {
        Self::new(SEMANTIC_MATERIALIZATION_CACHE_BYTES)
    }
}

impl CompleteSemanticArtifactCache {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn new(max_retained_bytes: u64) -> Self {
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
            max_retained_bytes,
        );
        Self::new_with_budget(&budget)
    }

    pub fn new_with_budget(budget: &RetentionBudget) -> Self {
        Self {
            retention_budget: budget.clone(),
            inner: BudgetedValueCache::new(budget.region("semantic.complete_artifact", None)),
            live: Arc::new(Mutex::new(LiveArtifacts::default())),
            #[cfg(any(test, feature = "test-support"))]
            selector_continuation_invalidation_armed: Arc::new(AtomicBool::new(false)),
            #[cfg(any(test, feature = "test-support"))]
            evaluation_root_continuation_invalidation_armed: Arc::new(AtomicBool::new(false)),
            #[cfg(any(test, feature = "test-support"))]
            active_invalidation_witness: Arc::new(AtomicU8::new(NO_SEMANTIC_INVALIDATION_WITNESS)),
            #[cfg(any(test, feature = "test-support"))]
            selector_continuation_revival_census: Arc::new(Mutex::new(
                SemanticCacheRevivalCensus::default(),
            )),
            #[cfg(any(test, feature = "test-support"))]
            evaluation_root_continuation_revival_census: Arc::new(Mutex::new(
                SemanticCacheRevivalCensus::default(),
            )),
            #[cfg(any(test, feature = "test-support"))]
            materializations: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(any(test, feature = "test-support"))]
            acquiring: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    pub fn retention_budget(&self) -> &RetentionBudget {
        &self.retention_budget
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn record_lowering(&self, path: &WorkspaceRelativePath) {
        let mut census = self
            .materializations
            .lock()
            .expect("semantic materialization census mutex poisoned");
        let file = census.entry(path.clone()).or_default();
        file.lowerings = file.lowerings.saturating_add(1);
    }

    #[cfg(any(test, feature = "test-support"))]
    fn record_hit(&self, path: &WorkspaceRelativePath, repeat: bool) {
        let mut census = self
            .materializations
            .lock()
            .expect("semantic materialization census mutex poisoned");
        let file = census.entry(path.clone()).or_default();
        if repeat {
            file.repeat_hits = file.repeat_hits.saturating_add(1);
        } else {
            file.census_hits = file.census_hits.saturating_add(1);
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn materialization_census_for_test(
        &self,
    ) -> Vec<(WorkspaceRelativePath, SemanticMaterializationCensus)> {
        let mut census: Vec<_> = self
            .materializations
            .lock()
            .expect("semantic materialization census mutex poisoned")
            .iter()
            .map(|(path, file)| (path.clone(), *file))
            .collect();
        census.sort_by(|left, right| left.0.cmp(&right.0));
        census
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn arm_selector_continuation_invalidation_for_test(&self) {
        self.arm_continuation_invalidation_for_test(&self.selector_continuation_invalidation_armed);
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn invalidate_selector_continuation_if_armed_for_test(&self) {
        self.invalidate_continuation_if_armed_for_test(
            &self.selector_continuation_invalidation_armed,
            SELECTOR_CONTINUATION_INVALIDATION_WITNESS,
            &self.selector_continuation_revival_census,
        );
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn arm_evaluation_root_continuation_invalidation_for_test(&self) {
        self.arm_continuation_invalidation_for_test(
            &self.evaluation_root_continuation_invalidation_armed,
        );
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn invalidate_evaluation_root_continuation_if_armed_for_test(&self) {
        self.invalidate_continuation_if_armed_for_test(
            &self.evaluation_root_continuation_invalidation_armed,
            EVALUATION_ROOT_CONTINUATION_INVALIDATION_WITNESS,
            &self.evaluation_root_continuation_revival_census,
        );
    }

    #[cfg(any(test, feature = "test-support"))]
    fn arm_continuation_invalidation_for_test(&self, armed: &AtomicBool) {
        armed.store(true, Ordering::Release);
    }

    #[cfg(any(test, feature = "test-support"))]
    fn invalidate_continuation_if_armed_for_test(
        &self,
        armed: &AtomicBool,
        witness: u8,
        census: &Mutex<SemanticCacheRevivalCensus>,
    ) {
        if !armed.swap(false, Ordering::AcqRel) {
            return;
        }
        self.activate_invalidation_witness_for_test(witness, census);
    }

    #[cfg(any(test, feature = "test-support"))]
    fn activate_invalidation_witness_for_test(
        &self,
        witness: u8,
        census: &Mutex<SemanticCacheRevivalCensus>,
    ) {
        self.latch_active_invalidation_revival_census_for_test();
        *census
            .lock()
            .expect("semantic invalidation revival census mutex poisoned") =
            SemanticCacheRevivalCensus::default();
        self.active_invalidation_witness
            .store(witness, Ordering::Release);
        self.inner.region().reset_revival_census_for_test();
        self.inner.region().evict_all_for_test();
    }

    #[cfg(any(test, feature = "test-support"))]
    fn latch_active_invalidation_revival_census_for_test(&self) {
        let current =
            SemanticCacheRevivalCensus::from_region(self.inner.region().revival_census_for_test());
        let retained = match self.active_invalidation_witness.load(Ordering::Acquire) {
            SELECTOR_CONTINUATION_INVALIDATION_WITNESS => {
                &self.selector_continuation_revival_census
            }
            EVALUATION_ROOT_CONTINUATION_INVALIDATION_WITNESS => {
                &self.evaluation_root_continuation_revival_census
            }
            NO_SEMANTIC_INVALIDATION_WITNESS => return,
            witness => panic!("unknown semantic invalidation witness {witness}"),
        };
        let mut retained = retained
            .lock()
            .expect("semantic invalidation revival census mutex poisoned");
        *retained = retained.component_max(current);
    }

    #[cfg(any(test, feature = "test-support"))]
    fn invalidation_revival_census_for_test(
        &self,
        witness: u8,
        census: &Mutex<SemanticCacheRevivalCensus>,
    ) -> SemanticCacheRevivalCensus {
        let retained = *census
            .lock()
            .expect("semantic invalidation revival census mutex poisoned");
        if self.active_invalidation_witness.load(Ordering::Acquire) == witness {
            retained.component_max(SemanticCacheRevivalCensus::from_region(
                self.inner.region().revival_census_for_test(),
            ))
        } else {
            retained
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn selector_continuation_revival_census_for_test(&self) -> SemanticCacheRevivalCensus {
        self.invalidation_revival_census_for_test(
            SELECTOR_CONTINUATION_INVALIDATION_WITNESS,
            &self.selector_continuation_revival_census,
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn evaluation_root_continuation_revival_census_for_test(
        &self,
    ) -> SemanticCacheRevivalCensus {
        self.invalidation_revival_census_for_test(
            EVALUATION_ROOT_CONTINUATION_INVALIDATION_WITNESS,
            &self.evaluation_root_continuation_revival_census,
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn insert(&self, key: ProvenancedArtifactKey, artifact: Arc<SemanticArtifact>) {
        if artifact.allocation_charge().is_charged() {
            self.inner
                .region()
                .insert_shared(key, CachedSemanticArtifact::new(&artifact));
        }
    }

    #[doc(hidden)]
    pub fn acquire(
        &self,
        key: &ProvenancedArtifactKey,
        cancellation: &crate::analyzer::semantic::CancellationToken,
    ) -> (
        BudgetedValueAcquisition<ProvenancedArtifactKey, CachedSemanticArtifact>,
        CompleteValueWait,
    ) {
        #[cfg(any(test, feature = "test-support"))]
        self.acquiring.fetch_add(1, Ordering::AcqRel);
        let (acquisition, wait) = self.inner.acquire(key, cancellation);
        #[cfg(any(test, feature = "test-support"))]
        self.acquiring.fetch_sub(1, Ordering::AcqRel);
        let acquisition = match acquisition {
            BudgetedValueAcquisition::Leader { permit } => match self.live_instance(key) {
                Some(artifact) => BudgetedValueAcquisition::Cached {
                    value: self.publish(permit, &artifact),
                },
                None => BudgetedValueAcquisition::Leader { permit },
            },
            other => other,
        };
        (acquisition, wait)
    }

    /// Complete a flight with its artifact. The region keeps a charged one;
    /// an uncharged one is request-owned. Either way its identity is recorded
    /// first, so no flight that starts after this one completes can miss it.
    #[doc(hidden)]
    pub fn publish(
        &self,
        permit: BudgetedValuePermit<ProvenancedArtifactKey, CachedSemanticArtifact>,
        artifact: &Arc<SemanticArtifact>,
    ) -> BudgetedValue<CachedSemanticArtifact> {
        self.live
            .lock()
            .expect("semantic live-artifact map poisoned")
            .record(permit.key(), artifact);
        let cached = CachedSemanticArtifact::new(artifact);
        if artifact.allocation_charge().is_charged() {
            permit.publish_shared(cached)
        } else {
            permit.publish_request_owned(cached)
        }
    }

    /// Complete the artifact flight with a source-derived failure. This uses
    /// the artifact's own region and wakes concurrent waiters even when owner
    /// budget pressure prevents retention.
    #[doc(hidden)]
    pub fn publish_deterministic_failure(
        &self,
        permit: BudgetedValuePermit<ProvenancedArtifactKey, CachedSemanticArtifact>,
        error: &SemanticProviderError,
        work: SemanticWork,
    ) {
        assert!(
            error.is_file_scoped(),
            "only a failure the source alone decides is cached: {error}"
        );
        permit.publish_complete(CachedSemanticArtifact {
            artifact: None,
            failure: Some(Box::new(CachedLoweringFailure {
                error: error.clone(),
                work,
            })),
        });
    }

    /// Drop every artifact and fence every running build, forgetting the live
    /// identities too, so an invalidated instance cannot be reused (#3377).
    #[doc(hidden)]
    pub fn invalidate_all(&self) {
        self.inner.invalidate_all();
        self.live
            .lock()
            .expect("semantic live-artifact map poisoned")
            .instances
            .clear();
    }

    fn live_instance(&self, key: &ProvenancedArtifactKey) -> Option<Arc<SemanticArtifact>> {
        let mut live = self
            .live
            .lock()
            .expect("semantic live-artifact map poisoned");
        let artifact = live.instances.get(key)?.upgrade();
        if artifact.is_none() {
            live.instances.remove(key);
        }
        artifact
    }

    /// Look one already-published artifact up without reserving a flight.
    ///
    /// A caller that has not read the file cannot lead a lowering, so it must
    /// not take a permit: it asks only whether the artifact is already there.
    #[doc(hidden)]
    pub fn get_ready(
        &self,
        key: &ProvenancedArtifactKey,
        cancellation: &crate::analyzer::semantic::CancellationToken,
    ) -> Option<Arc<SemanticArtifact>> {
        self.inner.get_ready(key, cancellation).and_then(|value| {
            value
                .artifact
                .as_ref()
                .map(|artifact| Arc::clone(artifact.arc()))
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> u64 {
        self.inner.region().stats().entries as u64
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn waiting_count(&self) -> usize {
        self.acquiring.load(Ordering::Acquire)
    }
}

/// Weak identities of published artifacts, swept of dropped ones whenever the
/// map doubles past its last sweep, so a sweep costs amortized constant time
/// per publication and dead entries never outnumber live ones by much.
#[derive(Default)]
struct LiveArtifacts {
    instances: HashMap<ProvenancedArtifactKey, Weak<SemanticArtifact>>,
    sweep_at: usize,
}

impl LiveArtifacts {
    const MIN_SWEEP_KEYS: usize = 1024;

    fn record(&mut self, key: &ProvenancedArtifactKey, artifact: &Arc<SemanticArtifact>) {
        debug_assert_eq!(&key.artifact, artifact.key());
        self.instances.insert(key.clone(), Arc::downgrade(artifact));
        if self.instances.len() > self.sweep_at.max(Self::MIN_SWEEP_KEYS) {
            self.instances.retain(|_, weak| weak.strong_count() > 0);
            self.sweep_at = self.instances.len().saturating_mul(2);
        }
    }
}

/// How many derived content digests one analyzer retains.
///
/// One entry is a 20-byte blob identity, a 32-byte digest, and moka's per-entry
/// bookkeeping. Entries are fixed size, so bounding the count bounds the bytes:
/// this cap is on the order of a few megabytes, well under the artifact cache
/// beside it, and it is a bound rather than a target.
const SOURCE_CONTENT_IDENTITY_MEMO_ENTRIES: u64 = 32_768;

/// Content digests already derived from one exact source snapshot, keyed by
/// that snapshot's blob identity.
///
/// The mapping is a pure function of content. Both sides are taken from one
/// atomic snapshot: the key is the git blob identity of exactly the bytes the
/// value digests. An entry therefore cannot become stale, and two files with
/// identical content share one entry. The freshness question lives entirely on
/// the lookup side, in the caller's proof that the analyzer generation still
/// has that blob identity -- see `TreeSitterAnalyzer::reusable_live_oid`.
///
/// Bounded like the artifact cache beside it, and shared by clones of one
/// analyzer for the same reason: the digests are content-addressed, so sharing
/// them across analyzer snapshots is always correct.
#[derive(Clone)]
#[doc(hidden)]
pub struct SourceContentIdentityMemo {
    entries: BudgetRegion<SourceBlobKey, ContentIdentity>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct SourceBlobKey(BlobKey);

impl RetainedBytes for SourceBlobKey {
    fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            + brokk_bifrost_core::allocation_size::allocation_size(self.0.lang.capacity())
    }
}

impl SourceContentIdentityMemo {
    pub fn new(budget: &RetentionBudget) -> Self {
        Self {
            entries: budget.region(
                "semantic_source_content_identity",
                Some(SOURCE_CONTENT_IDENTITY_MEMO_ENTRIES as usize),
            ),
        }
    }
    #[doc(hidden)]
    pub fn get(&self, source: BlobKey) -> Option<ContentIdentity> {
        self.entries.get(&SourceBlobKey(source)).map(|value| *value)
    }

    #[doc(hidden)]
    pub fn record(&self, source: BlobKey, content: ContentIdentity) {
        self.entries.insert(SourceBlobKey(source), content);
    }
}

/// The wrapper row, the shared body allocation and everything the body
/// retains, without the derived indexes weighed beside it. Weights follow the
/// retained allocations (see `retained_weight`), not the row census.
#[doc(hidden)]
///
/// Memoized on the shared body: every ownership projection over the same body
/// weighs it again, and the body never changes.
pub fn frozen_procedure_row_bytes(procedure: &ProcedureSemantics) -> u64 {
    procedure.rows_weight_with(|| {
        #[cfg(any(test, feature = "test-support"))]
        BODY_WALKS.with(|walks| walks.set(walks.get() + 1));
        let (_, standalone) = procedure_rows_bytes(procedure, &mut SharedAllocations::default());
        standalone
    })
}

/// One body's wrapper row, the shared body allocation and everything it
/// retains, charging each shared allocation its rows reach once. Returns the
/// contribution to the enclosing weight and the body's standalone weight.
fn procedure_rows_bytes(
    procedure: &ProcedureSemantics,
    shared: &mut SharedAllocations,
) -> (u64, u64) {
    let fixed = (size_of::<ProcedureSemantics>() as u64).saturating_add(heap(
        crate::analyzer::semantic::ir::artifact::PROCEDURE_BODY_ALLOCATION_BYTES,
    ));
    let (body_shared, standalone) = ProcedureRows::of_body(procedure).heap_bytes(shared);
    (
        fixed.saturating_add(body_shared),
        fixed.saturating_add(standalone),
    )
}

/// Conservative retained size of a lowered or decoded procedure, including
/// its inline header and frozen CFG index arrays.
pub fn procedure_parts_retained_bytes(parts: &ProcedureSemanticsParts) -> usize {
    let (headers, _) = parts.retained_layout();
    let mut shared = SharedAllocations::default();
    let (body, _) = ProcedureRows::of_parts(parts).heap_bytes(&mut shared);
    let mut bytes = (headers as u64).saturating_add(body);
    if let Some((alternate, candidates)) = parts.candidate_macro_alternate_parts() {
        shared.begin_body();
        let (alternate, _) = ProcedureRows::of_parts(alternate).heap_bytes(&mut shared);
        bytes = bytes
            .saturating_add(alternate)
            .saturating_add(retained_weight::array(candidates));
    }
    usize::try_from(bytes).unwrap_or(usize::MAX)
}

/// Live nested heap bytes of completed procedure parts before CFG freeze,
/// excluding the outer inline header already charged to the owning vector and
/// the freeze-only CFG index arrays reserved later during freeze.
pub(crate) fn procedure_parts_live_nested_bytes(parts: &ProcedureSemanticsParts) -> usize {
    let nested_headers = parts.nested_heap_header_bytes();
    let mut shared = SharedAllocations::default();
    let (body, _) = ProcedureRows::of_parts(parts).live_heap_bytes(&mut shared);
    let mut bytes = (nested_headers as u64).saturating_add(body);
    if let Some((alternate, candidates)) = parts.candidate_macro_alternate_parts() {
        shared.begin_body();
        let (alternate, _) = ProcedureRows::of_parts(alternate).live_heap_bytes(&mut shared);
        bytes = bytes
            .saturating_add(alternate)
            .saturating_add(retained_weight::array(candidates));
    }
    usize::try_from(bytes).unwrap_or(usize::MAX)
}

pub(crate) fn procedure_parts_weighing_scratch_bytes(parts: &ProcedureSemanticsParts) -> u64 {
    let mut visits = SharedAllocations::counting();
    ProcedureRows::of_parts(parts).live_heap_bytes(&mut visits);
    if let Some((alternate, _)) = parts.candidate_macro_alternate_parts() {
        visits.begin_body();
        ProcedureRows::of_parts(alternate).live_heap_bytes(&mut visits);
    }
    visits.scratch_bytes()
}

/// Count every possible allocation identity reached by the existing weighing
/// walk before admitting its tables. The counting walk uses no tables and is
/// independent of whether the retained-weight memo is already populated.
pub(crate) fn artifact_weighing_scratch_bytes(artifact: &SemanticArtifact) -> u64 {
    fn visit(artifact: &SemanticArtifact, visits: &mut SharedAllocations) {
        for procedure in artifact.procedures() {
            visits.begin_body();
            ProcedureRows::of_body(procedure).heap_bytes(visits);
            if let Some(alternate) = procedure.guarded_alternate() {
                visits.begin_body();
                ProcedureRows::of_body(alternate).heap_bytes(visits);
            }
        }
        for (header, cause) in artifact.unavailable_slots() {
            visits.begin_body();
            retained_weight::locator(&header.locator, visits);
            retained_weight::semantic_error(&cause.failure, visits);
        }
        if let Some(base) = artifact.base_allocation() {
            base.procedures_by_locator_retained_bytes(visits);
        }
        artifact.for_each_retained_candidate_arena(|arena| visit(arena, visits));
    }
    let mut visits = SharedAllocations::counting();
    visit(artifact, &mut visits);
    visits.scratch_bytes()
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static ALTERNATE_WALKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static BODY_WALKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many times this thread walked a procedure body to weigh its rows or its
/// derived indexes, for tests that check a body's weight is memoized.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn body_weight_walks_on_this_thread() -> usize {
    BODY_WALKS.with(std::cell::Cell::get)
}

/// How many times this thread walked guarded alternates to weigh them, for
/// tests that check a weight is memoized.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn guarded_alternate_walks_on_this_thread() -> usize {
    ALTERNATE_WALKS.with(std::cell::Cell::get)
}

/// What the artifact's guarded alternates retain: each alternate's wrapper,
/// rows, derived indexes and candidate records. Immutable after construction,
/// so it is computed once per artifact.
fn guarded_alternates_bytes(artifact: &SemanticArtifact) -> u64 {
    artifact.guarded_alternates_weight_with(|| {
        #[cfg(any(test, feature = "test-support"))]
        ALTERNATE_WALKS.with(|walks| walks.set(walks.get() + 1));
        let mut shared = SharedAllocations::default();
        artifact.procedures().iter().fold(0u64, |bytes, procedure| {
            let Some((alternate, candidates)) =
                procedure.candidate_macro_alternate().or_else(|| {
                    procedure
                        .guarded_alternate()
                        .map(|alternate| (alternate, &[][..]))
                })
            else {
                return bytes;
            };
            shared.begin_body();
            let (rows, _) = ProcedureRows::of_body(alternate).heap_bytes(&mut shared);
            bytes
                .saturating_add(procedure.guarded_alternate_wrapper_bytes())
                .saturating_add(rows)
                .saturating_add(procedure_index_bytes(alternate))
                .saturating_add(retained_weight::array(candidates))
        })
    })
}

/// The strings an artifact key owns, each its own allocation: the path and the
/// adapter name. Every artifact, ownership projections included, holds its own
/// clone of its key.
#[doc(hidden)]
pub fn artifact_key_heap_bytes(key: &SemanticArtifactKey) -> u64 {
    retained_weight::text(key.path().as_str())
        .saturating_add(retained_weight::text(key.adapter().name()))
}

/// One artifact allocation and what only it holds, without its shared base
/// container and without a retained arena child: its own header and key, any
/// query source, its guarded alternates and their candidate records. Only the
/// alternates are memoized: the source and the evidence can still be attached
/// before the artifact is shared.
fn artifact_exclusive_bytes(artifact: &SemanticArtifact) -> u64 {
    let key = artifact.key();
    let alternates = guarded_alternates_bytes(artifact);
    let source_bytes = artifact.work().source_bytes;
    // The holder's pointer, then the allocation, which includes the key.
    (size_of::<Arc<SemanticArtifact>>() as u64)
        .saturating_add(heap(size_of::<SemanticArtifact>() + 2 * size_of::<usize>()))
        // Each artifact owns its own `Arc<ArtifactCachePins>`: two counters
        // and the pin count.
        .saturating_add(heap(
            std::mem::size_of_val(artifact.cache_pins.as_ref()) + 2 * size_of::<usize>(),
        ))
        .saturating_add(artifact_key_heap_bytes(key))
        .saturating_add(if source_bytes == 0 {
            0
        } else {
            // An `Arc<str>`: two counters, then the text.
            heap(source_bytes.saturating_add(2 * size_of::<usize>()))
        })
        .saturating_add(alternates)
        .saturating_add(heap(artifact.guarded_slice_retained_bytes() as usize))
        .saturating_add(match artifact.candidate_evidence_retained_bytes() {
            0 => 0,
            // An `Arc` allocation: two counters, then the evidence.
            bytes => heap(bytes.saturating_add(2 * size_of::<usize>())),
        })
        .saturating_add(heap(artifact.alternate_extents_retained_bytes() as usize))
}

/// Conservative retained weight of one artifact allocation with the base
/// container it holds, without a retained arena child. An ownership
/// projection has no base container and weighs its own demand rows.
#[doc(hidden)]
pub fn retained_artifact_bytes(key: &SemanticArtifactKey, artifact: &SemanticArtifact) -> u64 {
    // `key` is intentionally used here as an invariant check: the cache must
    // weigh the same immutable identity embedded in the artifact.
    debug_assert_eq!(key, artifact.key());
    artifact_own_retained_bytes(artifact)
}

/// One artifact's own allocation and the rows it holds itself, without a
/// retained candidate arena child.
fn artifact_own_retained_bytes(artifact: &SemanticArtifact) -> u64 {
    if let Some(bytes) = artifact.ownership_projection_retained_bytes() {
        return bytes;
    }
    artifact_exclusive_bytes(artifact).saturating_add(artifact_held_base_bytes(artifact))
}

fn artifact_held_base_bytes(artifact: &SemanticArtifact) -> u64 {
    artifact
        .base_allocation()
        .map_or(0, |base| artifact_base_retained_bytes(base))
}

pub fn semantic_artifact_retained_bytes(artifact: &SemanticArtifact) -> u64 {
    artifact_own_retained_bytes(artifact).saturating_add(artifact.candidate_arena_retained_bytes())
}

/// Bytes of one shared base container: its procedure table with each body's
/// rows and derived indexes, its locator and lexical indexes and its call
/// extents. Root and guarded child over the same container charge it once.
#[doc(hidden)]
pub fn artifact_base_retained_bytes(base: &crate::analyzer::semantic::ArtifactBase) -> u64 {
    base.weight_with(|| weigh_artifact_base(base))
}

fn weigh_artifact_base(base: &crate::analyzer::semantic::ArtifactBase) -> u64 {
    let table = base.procedure_table();
    let table_bytes = std::mem::size_of_val(table);
    // One ledger covers every body and the locator index, so a path or
    // declaration allocation shared by several rows is charged once.
    let mut shared = SharedAllocations::default();
    let mut rows = 0u64;
    for slot in table {
        match slot {
            crate::analyzer::semantic::ir::ProcedureSlot::Available(procedure) => {
                #[cfg(any(test, feature = "test-support"))]
                BODY_WALKS.with(|walks| walks.set(walks.get() + 1));
                shared.begin_body();
                let (body_shared, standalone) = procedure_rows_bytes(procedure, &mut shared);
                procedure.rows_weight_with(|| standalone);
                rows = rows
                    .saturating_add(body_shared)
                    .saturating_add(procedure_index_bytes(procedure));
                rows = rows.saturating_add(
                    size_of::<crate::analyzer::semantic::ir::ProcedureSlot>()
                        .saturating_sub(size_of::<ProcedureSemantics>()) as u64,
                );
            }
            crate::analyzer::semantic::ir::ProcedureSlot::Unavailable(unavailable) => {
                let crate::analyzer::semantic::ir::UnavailableProcedure { header, cause } =
                    unavailable.as_ref();
                rows = rows.saturating_add(heap(size_of::<
                    crate::analyzer::semantic::ir::UnavailableProcedure,
                >()));
                rows = rows.saturating_add(
                    size_of::<crate::analyzer::semantic::ir::ProcedureSlot>() as u64,
                );
                rows = rows.saturating_add(
                    retained_weight::locator(&header.locator, &mut shared).shared(),
                );
                rows = rows.saturating_add(retained_weight::array(&header.call_coverage_holes));
                shared.begin_body();
                rows = rows.saturating_add(
                    retained_weight::semantic_error(&cause.failure, &mut shared).shared(),
                );
            }
        }
    }
    // One allocation: the container and the Arc's two counters.
    heap(size_of::<crate::analyzer::semantic::ArtifactBase>() + 2 * size_of::<usize>())
        .saturating_add(heap(table_bytes).saturating_sub(table_bytes as u64))
        .saturating_add(retained_weight::array(
            base.go_predeclared_builtin_assumptions(),
        ))
        .saturating_add(retained_weight::array(
            base.exceeded_partial_flow_procedures(),
        ))
        .saturating_add(base.procedures_by_locator_retained_bytes(&mut shared))
        .saturating_add(base.lexical_children_index_retained_bytes())
        .saturating_add(base.call_source_extents_retained_bytes())
        .saturating_add(rows)
}

pub(crate) fn procedure_index_bytes(procedure: &ProcedureSemantics) -> u64 {
    procedure.index_weight_with(|| {
        #[cfg(any(test, feature = "test-support"))]
        BODY_WALKS.with(|walks| walks.set(walks.get() + 1));
        procedure
            .call_indexes_retained_bytes()
            .saturating_add(procedure.cleanup_chains().index_retained_bytes() as u64)
            .saturating_add(procedure.callable_selection_dominance_reserved_bytes())
            .saturating_add(procedure.call_gap_index_reserved_bytes())
            .saturating_add(procedure.used_values_index_reserved_bytes())
            .saturating_add(procedure.value_identity_index_retained_bytes())
    })
}

/// What an artifact weighs beyond its shared base container, excluding any
/// retained arena child: the part only this allocation holds. For an artifact
/// with no sharing, `exclusive + base` equals its whole own weight.
#[doc(hidden)]
pub fn artifact_exclusive_retained_bytes(artifact: &SemanticArtifact) -> u64 {
    if let Some(bytes) = artifact.ownership_projection_retained_bytes() {
        return bytes;
    }
    artifact_exclusive_bytes(artifact)
}

impl SemanticArtifact {
    /// Admission for the temporary allocation-identity sets used by the
    /// retention-weight walk. Parse-time and query production use this same
    /// computed reservation before recording the construction peak.
    #[doc(hidden)]
    pub fn reserve_publication_scratch(
        &self,
        budget: &crate::analyzer::semantic::SemanticBudget,
    ) -> Result<
        super::ArtifactConstructionReservation,
        brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
    > {
        let bytes = artifact_weighing_scratch_bytes(self);
        let mut scratch = budget.construction_reservation();
        scratch.reserve(usize::try_from(bytes).unwrap_or(usize::MAX))?;
        Ok(scratch)
    }

    /// Complete the construction-to-retention hand-over for one producer.
    /// The execution charge remains on a request-owned artifact when
    /// retention refuses or when the producer intentionally stays local.
    fn hand_over_construction(
        &mut self,
        lowering: &Arc<Mutex<super::LoweringMemory>>,
        baseline: usize,
    ) -> Result<(), SemanticProviderError> {
        let mut lowering = lowering.lock().expect("lowering memory poisoned");
        if self.charge.is_charged() {
            lowering.release_parts_since(baseline);
        } else {
            let pinned_base = self
                .base_allocation()
                .filter(|base| base.pin().is_some())
                .map_or(0, |base| artifact_base_retained_bytes(base));
            let retained =
                usize::try_from(semantic_artifact_retained_bytes(self).saturating_sub(pinned_base))
                    .expect("live artifact size fits usize");
            lowering
                .resize_parts_since(baseline, retained)
                .map_err(|error| {
                    let failure = SemanticProviderError::Memory(error);
                    // dual-write: failure
                    brokk_bifrost_core::analyzer::carried_context::mark_budget_refusal();
                    failure
                })?;
            *self
                .construction_reservation
                .lock()
                .expect("construction reservation poisoned") =
                Some(lowering.take_parts_since(baseline));
        }
        Ok(())
    }

    /// Charge a freshly published root as two independent parts: the shared
    /// base container, whose own pin it hands to the container, and what the
    /// root holds alone. A guarded child that outlives the root keeps the
    /// container charged, and the root's exclusive bytes are released when the
    /// root drops. Both are charged or neither.
    #[doc(hidden)]
    pub fn charge_published_root(&mut self, budget: &RetentionBudget) {
        let base = self.base_retained_bytes();
        let exclusive = semantic_artifact_retained_bytes(self).saturating_sub(base);
        let (charge, pin) =
            AllocationCharge::acquire_over_shared(budget, base as usize, exclusive as usize);
        self.exclusive_credit = if charge.is_charged() {
            artifact_exclusive_retained_bytes(self).min(charge.bytes())
        } else {
            0
        };
        self.charge = charge;
        if let Some(pin) = pin {
            self.pin_base(pin);
        }
    }

    /// Charge a guarded candidate child, or a demand ownership projection. A
    /// child's base container carries its own
    /// charge in `budget` when the root published it there, and holds it until
    /// the container's last holder, this child included, drops. The child then
    /// pays only for what it holds alone. A child over a base whose charge is
    /// absent or belongs to another budget pays its whole standalone weight: a
    /// charge is dropped only on proven shared identity.
    #[doc(hidden)]
    pub fn charge_guarded_arena(&mut self, budget: &RetentionBudget) {
        // The new acquire runs before an old charge drops, so charging twice
        // needs room for both (#16225).
        debug_assert!(!self.charge.is_charged(), "an artifact is charged once");
        let base_pinned = self.base_is_pinned_to(budget);
        let bytes = if base_pinned {
            artifact_exclusive_retained_bytes(self)
        } else {
            // An ownership projection shares its original body with the native
            // base container. The container's own charge, held while the
            // projection holds its native artifact, already pays for it.
            semantic_artifact_retained_bytes(self)
                .saturating_sub(self.original_body_bytes_charged_by_base(budget))
        };
        let charge = AllocationCharge::acquire(budget, bytes as usize);
        self.exclusive_credit = if base_pinned && charge.is_charged() {
            artifact_exclusive_retained_bytes(self).min(charge.bytes())
        } else {
            0
        };
        self.charge = charge;
    }
}

impl super::ArtifactConstructionScope {
    fn weighing_scratch(
        &self,
        artifact: &SemanticArtifact,
    ) -> Result<super::construction_memory::ConstructionReservation, SemanticProviderError> {
        let bytes = artifact_weighing_scratch_bytes(artifact);
        let mut scratch = super::construction_memory::ConstructionReservation::tracked(
            self.execution.as_ref(),
            Some(Arc::clone(&self.lowering)),
        );
        scratch
            .reserve(usize::try_from(bytes).unwrap_or(usize::MAX))
            .map_err(|error| {
                let failure = SemanticProviderError::Memory(error);
                // dual-write: failure
                brokk_bifrost_core::analyzer::carried_context::mark_budget_refusal();
                failure
            })?;
        Ok(scratch)
    }

    /// Transfer this producer's parts after its retention attempt.
    #[doc(hidden)]
    pub fn hand_over(&self, artifact: &mut SemanticArtifact) -> Result<(), SemanticProviderError> {
        let _scratch = self.weighing_scratch(artifact)?;
        artifact.hand_over_construction(&self.lowering, self.baseline)
    }

    /// Weigh, attempt retention and hand over while the weighing scratch is
    /// still admitted. A refusal leaves a request-owned reservation.
    #[doc(hidden)]
    pub fn charge_guarded_and_hand_over(
        &self,
        artifact: &mut SemanticArtifact,
        retention: &RetentionBudget,
    ) -> Result<(), SemanticProviderError> {
        let _scratch = self.weighing_scratch(artifact)?;
        artifact.charge_guarded_arena(retention);
        artifact.hand_over_construction(&self.lowering, self.baseline)
    }
}

#[cfg(feature = "test-support")]
impl SemanticArtifact {
    /// Record this canonical artifact allocation and its existing budget
    /// ownership for an explicit test-support census.
    #[doc(hidden)]
    pub fn retention_census_for_test(
        self: &Arc<Self>,
        census: &mut brokk_bifrost_core::retention_census::RetentionCensus<'_>,
        family: &'static str,
    ) {
        use brokk_bifrost_core::retention_census::{
            AllocationAccounting, FamilyLifetime, UnknownKind,
        };

        let mut pending = vec![Arc::clone(self)];
        let mut visited = std::collections::HashSet::new();
        while let Some(artifact) = pending.pop() {
            if !visited.insert(Arc::as_ptr(&artifact) as usize) {
                continue;
            }

            if let Some(base) = artifact.shared_ownership_base() {
                pending.push(Arc::clone(base));
            }
            let accounting = if artifact.charge.is_charged() {
                AllocationAccounting::AlreadyBudgeted
            } else {
                AllocationAccounting::OutsideBudget
            };
            let estimated_bytes = artifact_exclusive_retained_bytes(&artifact);
            let retained_candidate = artifact.retained_candidate_arena_for_test();
            if let Some(base) = artifact.base_allocation() {
                // Classify the container by who actually charges it, never by
                // which artifact happened to reach it: its own pin, else the
                // standalone charge of a charged guarded child, which includes
                // the base when no pin covers it. A charged artifact over an
                // unpinned base is such a child, and a root reaches its
                // retained arena child, so every visitor agrees.
                let standalone_child_pays = |child: &SemanticArtifact| {
                    child.charge.is_charged() && child.shares_base_with(&artifact)
                };
                let base_accounting = if base.pin().is_some()
                    || standalone_child_pays(&artifact)
                    || retained_candidate
                        .as_deref()
                        .is_some_and(standalone_child_pays)
                {
                    AllocationAccounting::AlreadyBudgeted
                } else {
                    AllocationAccounting::OutsideBudget
                };
                census.record_arc_allocation(
                    Arc::clone(base),
                    family,
                    FamilyLifetime::Persistent,
                    "semantic-artifact-base",
                    artifact_base_retained_bytes(base),
                    base_accounting,
                );
            }
            census.record_arc_allocation(
                Arc::clone(&artifact),
                family,
                FamilyLifetime::Persistent,
                "semantic-artifact",
                estimated_bytes,
                accounting,
            );
            census.record_unknown(
                family,
                FamilyLifetime::Persistent,
                UnknownKind::Coverage,
                "semantic_artifact_estimate_omits_shared_cache_pin_and_opaque_evidence_allocations",
            );
            if let Some(retained_candidate) = retained_candidate {
                pending.push(retained_candidate);
            }
        }
    }
}

impl SelfCharged for SemanticArtifact {
    fn allocation_charge(&self) -> &AllocationCharge {
        &self.charge
    }

    fn shared_pin_drops_with_owner(&self) -> bool {
        self.base_is_exclusively_owned()
    }
}

/// Snapshot-stable adapter identity. Only intrafile extraction inputs belong
/// here; workspace dispatch generations are ICFG state and deliberately absent.
pub use brokk_bifrost_semantic_api::analyzer::semantic::service::SemanticAdapterIdentity;

/// The private boundary implemented by one real language lowering adapter.
///
/// `work` in the returned outcome is prospective/observed work only. The
/// service merges it with the validated artifact's retained work at
/// publication, and only publication mutates the caller's budget.
#[doc(hidden)]
pub trait ProgramSemanticsLowerer: Send + Sync {
    /// A lowerer that consumes declaration properties opts into the ordinary
    /// primary source producer on the exact prepared tree.
    fn primary_declaration_lowerer(&self) -> Option<&dyn PrimaryDeclarationSemanticsLowerer> {
        None
    }

    fn identity(&self) -> SemanticAdapterIdentity;

    fn capabilities(&self) -> SemanticCapabilities {
        SemanticCapabilities::default()
    }

    /// Enumerate stable procedure addresses without constructing executable IR.
    fn procedure_inventory(
        &self,
        _file: &ProjectFile,
        _prepared: &PreparedSyntaxTree,
        _budget: &crate::analyzer::semantic::SemanticBudget,
        _cancellation: &crate::analyzer::semantic::CancellationToken,
    ) -> Result<Option<crate::analyzer::semantic::SemanticProcedureInventory>, SemanticProviderError>
    {
        Ok(None)
    }

    fn lower(
        &self,
        file: &ProjectFile,
        prepared: &PreparedSyntaxTree,
        budget: &crate::analyzer::semantic::SemanticBudget,
        cancellation: &crate::analyzer::semantic::CancellationToken,
        _memory_owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<SemanticOutcome<Vec<ProcedureSemanticsParts>>, SemanticProviderError>;

    /// Preserve explicit content-failure classification for in-memory reuse.
    fn lower_classified(
        &self,
        file: &ProjectFile,
        prepared: &PreparedSyntaxTree,
        budget: &crate::analyzer::semantic::SemanticBudget,
        cancellation: &crate::analyzer::semantic::CancellationToken,
        memory_owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<SemanticOutcome<Vec<ProcedureSemanticsParts>>, LoweringFailure> {
        self.lower(file, prepared, budget, cancellation, memory_owner)
            .map_err(Into::into)
    }
}

/// A language's stateless lowerer, handed to blob preparation so a blob's
/// semantic IR is written as rows when the blob is parsed. The field is
/// crate-private on purpose: the lowering contract is not public API.
pub struct ParseTimeSemanticLowerer {
    inner: &'static dyn ProgramSemanticsLowerer,
}

impl ParseTimeSemanticLowerer {
    #[doc(hidden)]
    pub const fn new(inner: &'static dyn ProgramSemanticsLowerer) -> Self {
        Self { inner }
    }

    #[doc(hidden)]
    pub fn lowerer(&self) -> &'static dyn ProgramSemanticsLowerer {
        self.inner
    }
}

/// Executable lowering that also consumes the primary declaration projection.
#[doc(hidden)]
pub trait PrimaryDeclarationSemanticsLowerer: Send + Sync {
    fn lower_with_primary_declarations(
        &self,
        file: &ProjectFile,
        prepared: &PreparedSyntaxTree,
        primary: &brokk_bifrost_core::analyzer::parsed_file::ParsedFile,
        budget: &crate::analyzer::semantic::SemanticBudget,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<SemanticOutcome<Vec<ProcedureSemanticsParts>>, SemanticProviderError>;
}

#[path = "primary_declarations.rs"]
#[doc(hidden)]
pub mod primary_declarations;

/// Process-wide counts of how complete semantic artifacts were answered. The
/// counts are relaxed atomics read only by the `BIFROST_TIMING` notes, so a
/// note carries the running totals at the moment it is written.
#[doc(hidden)]
pub struct ServeCounts {
    complete_hits: AtomicU64,
    #[doc(hidden)]
    pub rows_hits: AtomicU64,
    #[doc(hidden)]
    pub rows_misses: AtomicU64,
    #[doc(hidden)]
    pub lowerings: AtomicU64,
    #[doc(hidden)]
    pub lowerer_ns: AtomicU64,
    #[doc(hidden)]
    pub repeat_lowerer_ns: AtomicU64,
}

#[doc(hidden)]
pub static SERVE_COUNTS: ServeCounts = ServeCounts {
    complete_hits: AtomicU64::new(0),
    rows_hits: AtomicU64::new(0),
    rows_misses: AtomicU64::new(0),
    lowerings: AtomicU64::new(0),
    lowerer_ns: AtomicU64::new(0),
    repeat_lowerer_ns: AtomicU64::new(0),
};

/// Count one serve of `event` for `path` and note it with the running totals.
#[doc(hidden)]
pub fn note_serve(counter: &AtomicU64, event: &str, path: impl std::fmt::Display) {
    counter.fetch_add(1, Ordering::Relaxed);
    brokk_bifrost_core::profiling::note_with(|| {
        let total = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        format!(
            "semantic.{event} {path} complete_hits={} rows_hits={} rows_misses={} lowerings={} lowerer_seconds={:.9} repeat_lowerer_seconds={:.9}",
            total(&SERVE_COUNTS.complete_hits),
            total(&SERVE_COUNTS.rows_hits),
            total(&SERVE_COUNTS.rows_misses),
            total(&SERVE_COUNTS.lowerings),
            total(&SERVE_COUNTS.lowerer_ns) as f64 / 1e9,
            total(&SERVE_COUNTS.repeat_lowerer_ns) as f64 / 1e9,
        )
    });
}

/// Notify an opted-in caller only after a complete outcome has committed its
/// semantic budget. Incomplete artifacts are deliberately invisible to the
/// collector: retaining one would let a later coordinator mistake partial
/// provider state for a complete cache continuation.
#[doc(hidden)]
pub fn observe_complete_artifact(
    file: &ProjectFile,
    outcome: &Result<SemanticOutcome<Arc<SemanticArtifact>>, SemanticProviderError>,
    request: &SemanticRequest<'_>,
) {
    if let Ok(SemanticOutcome::Complete { value, .. }) = outcome {
        request.observe_complete_artifact(file, value);
    }
}

/// What one repeat cache hit actually performs: derive the artifact key, look
/// it up, and clone an `Arc`.
///
/// This is what makes semantic work accounting bounded rather than exact
/// across cache states. Within one cache state the charge is exact: a scope
/// pays one artifact's census once and one unit per later hit. Across states
/// the same touch may find the complete cache not ready and lower the file
/// again instead, which charges that whole physical materialization -- the
/// file's source bytes plus the lowering's transient control-flow work, which
/// the retained-row census does not represent. A consumer that compares work
/// across an eviction must therefore bound the difference by the repeated
/// physical materializations rather than require equality (#2926).
///
/// A repeat lookup increments cumulative work only. It admits no additional
/// resident rows, so it cannot exhaust the resident lane. Execution traversal
/// and solver budgets own work bounds; residency bounds allocation lifetime.
#[doc(hidden)]
pub fn publish_cached(
    #[cfg_attr(not(any(test, feature = "test-support")), allow(unused_variables))]
    cache: &CompleteSemanticArtifactCache,
    artifact: Arc<SemanticArtifact>,
    source_work: SemanticWork,
    mut staged_budget: crate::analyzer::semantic::SemanticBudget,
    request: &mut SemanticRequest<'_>,
) -> Result<SemanticOutcome<Arc<SemanticArtifact>>, SemanticProviderError> {
    note_serve(
        &SERVE_COUNTS.complete_hits,
        "complete_hit",
        artifact.key().path().as_str(),
    );
    #[cfg(any(test, feature = "test-support"))]
    cache.record_hit(
        artifact.key().path(),
        staged_budget.has_charged_artifact(artifact.key().fingerprint()),
    );
    if let Err(exceeded) = staged_budget.charge_complete_artifact(&artifact) {
        return Ok(SemanticOutcome::ExceededBudget {
            partial: None,
            exceeded,
            work: source_work.component_max(artifact.work()),
        });
    }
    let work = source_work.component_max(artifact.work());
    if request.cancellation.is_cancelled() {
        return Ok(SemanticOutcome::Cancelled {
            partial: None,
            work,
        });
    }
    *request.budget = staged_budget;
    Ok(SemanticOutcome::Complete {
        value: artifact,
        work,
    })
}

#[doc(hidden)]
pub fn semantic_artifact_key_for_prepared(
    file: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    content: ContentIdentity,
    identity: SemanticAdapterIdentity,
) -> Result<SemanticArtifactKey, SemanticProviderError> {
    semantic_artifact_key_from_content(file, prepared.dialect(), content, None, identity)
}

/// Bind a key to `content` and, when an artifact persisted before #16342 M2
/// names one, a legacy overlay source snapshot.
#[doc(hidden)]
pub fn semantic_artifact_key_from_content(
    file: &ProjectFile,
    dialect: LanguageDialect,
    content: ContentIdentity,
    overlay_snapshot: Option<OverlaySnapshotId>,
    identity: SemanticAdapterIdentity,
) -> Result<SemanticArtifactKey, SemanticProviderError> {
    let path = WorkspaceRelativePath::try_from_path(file.rel_path())
        .map_err(|error| SemanticProviderError::invalid_identity(error.to_string()))?;
    let revision = match overlay_snapshot {
        None => SourceRevision::Disk { content },
        Some(snapshot) => SourceRevision::Overlay { content, snapshot },
    };
    Ok(SemanticArtifactKey::new(
        WorkspaceMountId::from_root(file.root()),
        path,
        dialect,
        revision,
        identity.adapter,
        SemanticIrVersion::current(),
        identity.configuration,
        identity.dependencies,
    ))
}

#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn publish_lowered(
    retention_budget: &RetentionBudget,
    key: SemanticArtifactKey,
    capabilities: SemanticCapabilities,
    base_publication: Option<(crate::analyzer::semantic::StableDigest, Box<[u32]>)>,
    construction_peak: Option<u64>,
    lowered: SemanticOutcome<Vec<ProcedureSemanticsParts>>,
    source_work: SemanticWork,
    started_work: SemanticWork,
    mut staged_budget: crate::analyzer::semantic::SemanticBudget,
    request: &mut SemanticRequest<'_>,
) -> Result<SemanticOutcome<Arc<SemanticArtifact>>, SemanticProviderError> {
    staged_budget.share_construction_from(request.budget);
    let live_source_coverage = base_publication.is_none() && construction_peak.is_none();
    macro_rules! publish_parts {
        ($parts:expr, $work:expr, $live_source_coverage:expr) => {{
            let publication = match publish(
                retention_budget,
                key.clone(),
                capabilities.clone(),
                base_publication,
                construction_peak,
                $live_source_coverage,
                request.budget.lowering_memory().cloned(),
                $parts,
                &mut staged_budget,
                request.cancellation,
            ) {
                Ok(publication) => publication,
                Err(error) => {
                    *request.budget = staged_budget;
                    return Err(error);
                }
            };
            match publication {
                Publication::Artifact(artifact) => artifact,
                Publication::Cancelled => {
                    reconcile_observed_work(
                        &mut staged_budget,
                        started_work,
                        source_work.component_max($work),
                    );
                    *request.budget = staged_budget;
                    return Ok(SemanticOutcome::Cancelled {
                        partial: None,
                        work: source_work.component_max($work),
                    });
                }
                Publication::Exceeded(exceeded) => {
                    *request.budget = staged_budget;
                    return Ok(SemanticOutcome::ExceededBudget {
                        partial: None,
                        exceeded,
                        work: source_work.component_max($work),
                    });
                }
            }
        }};
    }

    macro_rules! reconcile_observed {
        ($work:expr) => {
            reconcile_observed_work(&mut staged_budget, started_work, $work);
        };
    }

    macro_rules! commit_non_cancelled {
        ($work:expr, $outcome:expr) => {{
            reconcile_observed!($work);
            if request.cancellation.is_cancelled() {
                *request.budget = staged_budget;
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work: $work,
                });
            }
            let outcome: Result<SemanticOutcome<Arc<SemanticArtifact>>, SemanticProviderError> =
                $outcome;
            *request.budget = staged_budget;
            outcome
        }};
    }

    match lowered {
        SemanticOutcome::Complete { value, work } => {
            let artifact = publish_parts!(value, work, live_source_coverage);
            let total_work = source_work
                .component_max(work)
                .component_max(artifact.work());
            reconcile_observed!(total_work);
            if request.cancellation.is_cancelled() {
                drop(artifact);
                *request.budget = staged_budget;
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work: total_work,
                });
            }
            // Only a complete lowering is retained by the artifact cache, so
            // only a complete lowering can be hit later in this scope. A
            // partial one is lowered and charged again on its next touch,
            // which is honest: that work really is performed again (#2295).
            staged_budget.record_charged_artifact(artifact.key().fingerprint());
            staged_budget.track_resident_artifact(&artifact);
            *request.budget = staged_budget;
            Ok(SemanticOutcome::Complete {
                work: total_work,
                value: artifact,
            })
        }
        SemanticOutcome::Ambiguous { candidates, work } => {
            let candidates = publish_parts!(candidates, work, false);
            let total_work = source_work
                .component_max(work)
                .component_max(candidates.work());
            commit_non_cancelled!(
                total_work,
                Ok(SemanticOutcome::Ambiguous {
                    candidates,
                    work: total_work,
                })
            )
        }
        SemanticOutcome::Unknown { partial, work } => {
            let partial = match partial {
                Some(partial) => Some(publish_parts!(partial, work, false)),
                None => None,
            };
            let artifact_work = partial
                .as_ref()
                .map_or(SemanticWork::default(), |artifact| artifact.work());
            let total_work = source_work.component_max(work).component_max(artifact_work);
            match partial {
                Some(partial) => commit_non_cancelled!(
                    total_work,
                    Ok(SemanticOutcome::Unknown {
                        partial: Some(partial),
                        work: total_work,
                    })
                ),
                None => commit_non_cancelled!(
                    total_work,
                    Ok(SemanticOutcome::Unknown {
                        partial: None,
                        work: total_work,
                    })
                ),
            }
        }
        SemanticOutcome::Unsupported {
            capability,
            partial,
            work,
        } => {
            let partial = match partial {
                Some(partial) => Some(publish_parts!(partial, work, false)),
                None => None,
            };
            let artifact_work = partial
                .as_ref()
                .map_or(SemanticWork::default(), |artifact| artifact.work());
            let total_work = source_work.component_max(work).component_max(artifact_work);
            match partial {
                Some(partial) => commit_non_cancelled!(
                    total_work,
                    Ok(SemanticOutcome::Unsupported {
                        capability,
                        partial: Some(partial),
                        work: total_work,
                    })
                ),
                None => commit_non_cancelled!(
                    total_work,
                    Ok(SemanticOutcome::Unsupported {
                        capability,
                        partial: None,
                        work: total_work,
                    })
                ),
            }
        }
        SemanticOutcome::Unproven { partial, work } => {
            let partial = publish_parts!(partial, work, false);
            let total_work = source_work
                .component_max(work)
                .component_max(partial.work());
            commit_non_cancelled!(
                total_work,
                Ok(SemanticOutcome::Unproven {
                    partial,
                    work: total_work,
                })
            )
        }
        SemanticOutcome::ExceededBudget {
            partial,
            exceeded,
            work,
        } => {
            let partial = match partial {
                Some(partial) => Some(publish_parts!(partial, work, false)),
                None => None,
            };
            let artifact_work = partial
                .as_ref()
                .map_or(SemanticWork::default(), |artifact| artifact.work());
            let total_work = source_work.component_max(work).component_max(artifact_work);
            match partial {
                Some(partial) => commit_non_cancelled!(
                    total_work,
                    Ok(SemanticOutcome::ExceededBudget {
                        partial: Some(partial),
                        exceeded,
                        work: total_work,
                    })
                ),
                None if request.cancellation.is_cancelled() => {
                    *request.budget = staged_budget;
                    Ok(SemanticOutcome::Cancelled {
                        partial: None,
                        work: total_work,
                    })
                }
                None => {
                    *request.budget = staged_budget;
                    Ok(SemanticOutcome::ExceededBudget {
                        partial: None,
                        exceeded,
                        work: total_work,
                    })
                }
            }
        }
        SemanticOutcome::Cancelled { partial, work } => {
            let partial = match partial {
                Some(partial) => Some(publish_parts!(partial, work, false)),
                None => None,
            };
            let artifact_work = partial
                .as_ref()
                .map_or(SemanticWork::default(), |artifact| artifact.work());
            let total_work = source_work.component_max(work).component_max(artifact_work);
            match partial {
                Some(partial) => {
                    reconcile_observed!(total_work);
                    *request.budget = staged_budget;
                    Ok(SemanticOutcome::Cancelled {
                        partial: Some(partial),
                        work: total_work,
                    })
                }
                None => {
                    *request.budget = staged_budget;
                    Ok(SemanticOutcome::Cancelled {
                        partial: None,
                        work: total_work,
                    })
                }
            }
        }
    }
}

fn reconcile_observed_work(
    staged_budget: &mut crate::analyzer::semantic::SemanticBudget,
    started_work: SemanticWork,
    observed_work: SemanticWork,
) {
    let charged_work = staged_budget.used().saturating_sub(started_work);
    let uncharged_work = observed_work.saturating_sub(charged_work);
    staged_budget.charge_work(uncharged_work);
}

enum Publication {
    Artifact(Arc<SemanticArtifact>),
    Exceeded(crate::analyzer::semantic::SemanticBudgetExceeded),
    Cancelled,
}

#[allow(clippy::too_many_arguments)]
fn publish(
    retention_budget: &RetentionBudget,
    key: SemanticArtifactKey,
    capabilities: SemanticCapabilities,
    base_publication: Option<(crate::analyzer::semantic::StableDigest, Box<[u32]>)>,
    construction_peak: Option<u64>,
    live_source_coverage: bool,
    lowering_memory: Option<Arc<Mutex<super::LoweringMemory>>>,
    parts: Vec<ProcedureSemanticsParts>,
    budget: &mut crate::analyzer::semantic::SemanticBudget,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> Result<Publication, SemanticProviderError> {
    let built = if construction_peak.is_some() {
        SemanticArtifact::try_new_with_prepaid_validation(
            key,
            capabilities,
            parts,
            budget,
            cancellation,
        )
    } else if live_source_coverage && base_publication.is_none() {
        SemanticArtifact::try_new_with_live_source_coverage_and_budget(
            key,
            capabilities,
            parts,
            budget,
            cancellation,
        )
    } else {
        SemanticArtifact::try_new_with_budget(key, capabilities, parts, budget, cancellation)
    };
    match built {
        Ok(mut artifact) => {
            let _weighing_scratch = if construction_peak.is_some() {
                let bytes = artifact_weighing_scratch_bytes(&artifact);
                budget
                    .ensure_decode_reservation(usize::try_from(bytes).unwrap_or(usize::MAX))
                    .map_err(SemanticProviderError::Memory)?;
                None
            } else {
                Some(
                    artifact
                        .reserve_publication_scratch(budget)
                        .map_err(SemanticProviderError::Memory)?,
                )
            };
            // SQLite hydration preserves its recorded peak. A fresh build
            // samples after validation and index construction, immediately
            // before retention takes ownership of the published artifact.
            let peak = construction_peak.unwrap_or_else(|| {
                lowering_memory.as_ref().map_or(0, |lowering| {
                    u64::try_from(lowering.lock().expect("lowering memory poisoned").peak())
                        .expect("construction peak fits u64")
                })
            });
            artifact.set_construction_peak(peak);
            if let Some((row_digest, exceeded_partial_flow_procedures)) = base_publication {
                artifact.bind_base_publication(row_digest, exceeded_partial_flow_procedures);
            }
            // H1/H3: take retention before releasing execution, or move the
            // resized execution reservation into the request-owned artifact.
            artifact.charge_published_root(retention_budget);
            if let Some(lowering) = lowering_memory {
                artifact.hand_over_construction(&lowering, 0)?;
            }
            let artifact = Arc::new(artifact);
            budget.track_resident_artifact(&artifact);
            Ok(Publication::Artifact(artifact))
        }
        Err(SemanticArtifactBuildError::Cancelled) => Ok(Publication::Cancelled),
        Err(SemanticArtifactBuildError::Invalid(error)) => {
            Err(SemanticProviderError::invalid_artifact(error))
        }
        Err(SemanticArtifactBuildError::IndexOverflow(error)) => {
            let failure = SemanticProviderError::IndexOverflow(error.to_string().into());
            // dual-write: failure
            brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
            Err(failure)
        }
        Err(SemanticArtifactBuildError::Memory(error)) => Err(SemanticProviderError::Memory(error)),
        Err(SemanticArtifactBuildError::ExceededBudget(exceeded)) => {
            Ok(Publication::Exceeded(exceeded))
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
const NO_SEMANTIC_INVALIDATION_WITNESS: u8 = 0;

#[cfg(any(test, feature = "test-support"))]
const SELECTOR_CONTINUATION_INVALIDATION_WITNESS: u8 = 1;

#[cfg(any(test, feature = "test-support"))]
const EVALUATION_ROOT_CONTINUATION_INVALIDATION_WITNESS: u8 = 2;

/// How one file's semantics were produced inside one analyzer, split by the
/// physical work each production actually performed.
///
/// This is the unit behind semantic work accounting across a cache eviction.
/// A lowering reads the source and builds the artifact again, and charges that
/// whole materialization. A complete-artifact cache hit performs none of that:
/// the first hit in a budget scope charges the artifact's retained-row census,
/// and every later hit in the same scope charges exactly one nested-entry
/// lookup unit. Which of the three a touch becomes is what the complete
/// cache's ready state decides.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SemanticMaterializationCensus {
    /// Touches that read the source and lowered the file again.
    pub lowerings: u64,
    /// Cache hits that paid the artifact's whole retained-row census.
    pub census_hits: u64,
    /// Cache hits that paid one `nested_entries` repeat-materialization unit.
    pub repeat_hits: u64,
}

/// Test-only account of semantic artifacts revived after an armed cache
/// invalidation.
///
/// One oversize artifact may be reinserted repeatedly while remaining the
/// same allocation. `operations` retains that cache-pressure diagnostic;
/// `distinct_artifacts` is the exact key/allocation identity contract.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SemanticCacheRevivalCensus {
    pub operations: u64,
    pub distinct_artifacts: u64,
}

#[cfg(any(test, feature = "test-support"))]
impl SemanticCacheRevivalCensus {
    fn from_region(census: brokk_bifrost_core::retention_budget::RevivalCensus) -> Self {
        Self {
            operations: census.operations,
            distinct_artifacts: census.distinct_values,
        }
    }

    fn component_max(self, other: Self) -> Self {
        Self {
            operations: self.operations.max(other.operations),
            distinct_artifacts: self.distinct_artifacts.max(other.distinct_artifacts),
        }
    }

    #[doc(hidden)]
    pub fn saturating_add(self, other: Self) -> Self {
        Self {
            operations: self.operations.saturating_add(other.operations),
            distinct_artifacts: self
                .distinct_artifacts
                .saturating_add(other.distinct_artifacts),
        }
    }
}

// Provisional owner decision for the current Python semantic path (#5113).
// Revisit when Python moves to the native engine. The prepared dispatch pool
// still uses this cap; the complete artifact cache uses the owner's budget.
#[doc(hidden)]
pub const SEMANTIC_MATERIALIZATION_CACHE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// One cache-owned artifact reference, excluded from a root's resident census.
/// The mutex serializes reference creation/destruction with census reads,
/// including delayed physical reclamation after logical eviction.
#[doc(hidden)]
pub struct CachedSemanticArtifact {
    artifact: Option<SharedAllocation<SemanticArtifact>>,
    failure: Option<Box<CachedLoweringFailure>>,
}

impl CachedSemanticArtifact {
    #[doc(hidden)]
    pub fn new(artifact: &Arc<SemanticArtifact>) -> Self {
        let mut pins = artifact.cache_pins.lock();
        *pins += 1;
        Self {
            artifact: Some(SharedAllocation::new(Arc::clone(artifact))),
            failure: None,
        }
    }

    pub fn arc(&self) -> &Arc<SemanticArtifact> {
        self.artifact
            .as_ref()
            .expect("cache entry holds an artifact")
            .arc()
    }

    #[doc(hidden)]
    pub fn is_failure(&self) -> bool {
        self.failure.is_some()
    }

    #[doc(hidden)]
    pub fn failure(&self) -> Option<(SemanticProviderError, SemanticWork)> {
        let failure = self.failure.as_ref()?;
        // A replayed error repeats the execution-dependence mark of its
        // construction.
        // dual-write: failure
        brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
        Some((failure.error.clone(), failure.work))
    }
}

impl RetainedBytes for CachedSemanticArtifact {
    fn retained_bytes(&self) -> usize {
        match (&self.artifact, &self.failure) {
            (Some(artifact), None) => artifact.retained_bytes().saturating_add(
                size_of::<Self>().saturating_sub(size_of::<SharedAllocation<SemanticArtifact>>()),
            ),
            (None, Some(failure)) => size_of::<Self>().saturating_add(failure.retained_bytes()),
            _ => unreachable!("cache entry has exactly one value"),
        }
    }

    fn eviction_bytes(&self) -> usize {
        match (&self.artifact, &self.failure) {
            (Some(artifact), None) => artifact.eviction_bytes().saturating_add(
                size_of::<Self>().saturating_sub(size_of::<SharedAllocation<SemanticArtifact>>()),
            ),
            (None, Some(failure)) => size_of::<Self>().saturating_add(failure.retained_bytes()),
            _ => unreachable!("cache entry has exactly one value"),
        }
    }

    fn reclaimable_bytes_as_resident(
        &self,
        entry_charge: u64,
        backing: u64,
        already_selected_shared: usize,
        owner_accounted: &Arc<std::sync::atomic::AtomicU64>,
    ) -> Option<(u64, bool)> {
        self.artifact.reclaimable_bytes_as_resident(
            entry_charge,
            backing,
            already_selected_shared,
            owner_accounted,
        )
    }

    fn residency_charge(&self) -> Option<&brokk_bifrost_core::retention_budget::AllocationCharge> {
        self.artifact.residency_charge()
    }
}

impl SharedValue for CachedSemanticArtifact {
    type Shared = SemanticArtifact;

    fn shared(&self) -> &Arc<SemanticArtifact> {
        self.arc()
    }

    fn rewrap(artifact: Arc<SemanticArtifact>) -> Self {
        Self::new(&artifact)
    }
}

impl std::ops::Deref for CachedSemanticArtifact {
    type Target = Arc<SemanticArtifact>;

    fn deref(&self) -> &Self::Target {
        self.arc()
    }
}

impl Drop for CachedSemanticArtifact {
    fn drop(&mut self) {
        let Some(artifact) = self.artifact.take() else {
            return;
        };
        let counter = Arc::clone(&artifact.arc().cache_pins);
        let mut pins = counter.lock();
        *pins -= 1;
        drop(artifact);
    }
}

pub use brokk_bifrost_semantic_api::analyzer::semantic::service::{
    RetentionCensusSink, retained_hash_table_bytes,
};

/// Exact boxed traversal storage, funded before allocation. The previous box
/// remains charged until the replacement has been populated and installed.
pub struct RetentionScratch<T> {
    slots: Box<[Option<T>]>,
    len: usize,
}
impl<T> Default for RetentionScratch<T> {
    fn default() -> Self {
        Self {
            slots: Box::default(),
            len: 0,
        }
    }
}
impl<T> RetentionScratch<T> {
    pub fn push(&mut self, value: T, sink: &mut (impl RetentionCensusSink + ?Sized)) {
        if sink.is_refused() {
            return;
        }
        if self.len == self.slots.len() {
            let Some(capacity) = self.slots.len().max(1).checked_mul(2) else {
                sink.refuse();
                return;
            };
            let Some(bytes) = capacity.checked_mul(size_of::<Option<T>>()) else {
                sink.refuse();
                return;
            };
            if !sink.reserve_scratch(bytes) {
                return;
            }
            let mut slots = Box::<[Option<T>]>::new_uninit_slice(capacity);
            for slot in &mut slots {
                slot.write(None);
            }
            // SAFETY: every slot contains an initialized None.
            let mut slots = unsafe { slots.assume_init() };
            for (next, previous) in slots.iter_mut().zip(self.slots.iter_mut()) {
                *next = previous.take();
            }
            let old = std::mem::replace(&mut self.slots, slots);
            let old_bytes = std::mem::size_of_val(old.as_ref());
            drop(old);
            sink.release_scratch(old_bytes);
        }
        self.slots[self.len] = Some(value);
        self.len += 1;
    }
    pub fn extend(
        &mut self,
        values: impl IntoIterator<Item = T>,
        sink: &mut (impl RetentionCensusSink + ?Sized),
    ) {
        for value in values {
            if sink.is_refused() {
                break;
            }
            self.push(value, sink);
        }
    }
    pub fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        self.slots[self.len].take()
    }
    pub fn release(self, sink: &mut (impl RetentionCensusSink + ?Sized)) {
        let bytes = std::mem::size_of_val(self.slots.as_ref());
        drop(self);
        sink.release_scratch(bytes);
    }
}

/// Existing semantic owner traversal, independent of the store's census type.
pub trait ArtifactRetentionVisitor: RetentionCensusSink {
    fn artifact(&mut self, artifact: &Arc<SemanticArtifact>);
    fn relation(&mut self, relation: &crate::analyzer::semantic::OracleRelationHandle);
    fn call_result(&mut self, _result: &crate::analyzer::semantic::CallResultHandle) {}
    fn shared_allocation(&mut self, identity: usize, bytes: impl FnOnce() -> usize) -> bool {
        if self.is_refused() {
            return false;
        }
        self.allocation(identity, bytes())
    }
    fn map<K, V, S>(&mut self, values: &std::collections::HashMap<K, V, S>) {
        self.exclusive(retained_hash_table_bytes::<(K, V)>(values.capacity()));
    }
    fn hash_set<T, S>(&mut self, values: &std::collections::HashSet<T, S>) {
        self.exclusive(retained_hash_table_bytes::<T>(values.capacity()));
    }
    fn arena(&mut self, identity: usize, bytes: impl FnOnce() -> usize) -> bool {
        self.shared_allocation(identity, bytes)
    }
    fn owned_box<T: ?Sized>(&mut self, value: &T) -> bool {
        let bytes = std::mem::size_of_val(value);
        bytes == 0 || self.allocation(std::ptr::from_ref(value).cast::<()>() as usize, bytes)
    }
    fn owned_slice<T>(&mut self, values: &[T]) -> bool {
        let bytes = std::mem::size_of_val(values);
        bytes != 0 && self.allocation(values.as_ptr().cast::<()>() as usize, bytes)
    }
    fn owned_vec<T>(&mut self, values: &Vec<T>) -> bool {
        let bytes = values.capacity().saturating_mul(size_of::<T>());
        bytes != 0 && self.allocation(values.as_ptr().cast::<()>() as usize, bytes)
    }
    fn owned_string(&mut self, value: &String) {
        if value.capacity() != 0 {
            self.allocation(value.as_ptr() as usize, value.capacity());
        }
    }
    fn locator(&mut self, locator: &crate::analyzer::semantic::SemanticLocator) {
        let (identity, bytes) = locator.retained_path_allocation();
        if self.allocation(identity, bytes) {
            let path = locator.path().as_str();
            self.allocation(
                path.as_ptr() as usize,
                crate::analyzer::semantic::ids::conservative_locator_allocation_bytes(path.len()),
            );
        }
        self.declaration(locator.declaration());
    }
    fn declaration(&mut self, declaration: &crate::analyzer::semantic::DeclarationLocator) {
        let (identity, bytes) = declaration.retained_allocation();
        if self.allocation(identity, bytes) {
            for segment in declaration.segments() {
                if let Some(name) = segment.name() {
                    self.allocation(
                        name.as_ptr() as usize,
                        crate::analyzer::semantic::ids::conservative_locator_allocation_bytes(
                            name.len(),
                        ),
                    );
                }
            }
        }
    }
    fn artifact_key(&mut self, key: &crate::analyzer::semantic::SemanticArtifactKey) {
        self.owned_slice(key.path().as_str().as_bytes());
        self.owned_slice(key.adapter().name().as_bytes());
    }
    fn project_file(&mut self, file: &brokk_bifrost_core::analyzer::model::ProjectFile) {
        let (owner, root, path_capacity) = file.retained_parts();
        if self.shared_allocation(Arc::as_ptr(owner).cast::<()>() as usize, || {
            std::mem::size_of_val(owner.as_ref()) + 2 * size_of::<usize>() + path_capacity
        }) {
            self.shared_allocation(Arc::as_ptr(root).cast::<()>() as usize, || {
                std::mem::size_of_val(root.as_ref()) + 2 * size_of::<usize>()
            });
        }
    }
    fn code_unit(&mut self, unit: &brokk_bifrost_core::analyzer::model::CodeUnit) {
        let (owner, source, bytes) = unit.retained_parts();
        if self.shared_allocation(Arc::as_ptr(owner).cast::<()>() as usize, || {
            std::mem::size_of_val(owner.as_ref()) + 2 * size_of::<usize>() + bytes
        }) {
            self.project_file(source);
        }
    }
    fn usage(&mut self, usage: &brokk_bifrost_core::analyzer::usages::model::UsageHit) {
        self.project_file(&usage.file);
        self.code_unit(&usage.enclosing);
        self.owned_string(&usage.snippet);
        if let Some(reason) = &usage.reason_kind {
            self.owned_string(reason);
        }
    }
    fn procedure(&mut self, procedure: &crate::analyzer::semantic::ProcedureHandle) {
        self.artifact(procedure.artifact());
    }
    fn context(&mut self, context: &crate::analyzer::semantic::OracleCallContext) {
        self.owned_slice(context.calls());
        for call in context.calls() {
            self.procedure(call.procedure());
        }
    }
}

enum RetainedArtifactTask {
    Artifact(Arc<SemanticArtifact>),
    Relation(crate::analyzer::semantic::OracleRelationHandle),
}

/// Uses the caller's ONE owner registry; allocates no separate visited tables.
/// All pending traversal slots are prepaid through that same sink.
pub struct RetainedArtifactWalker<'a, S: RetentionCensusSink> {
    sink: &'a mut S,
    owner: Option<&'a brokk_bifrost_core::retention_budget::RetentionBudget>,
    pending: RetentionScratch<RetainedArtifactTask>,
}
impl<'a, S: RetentionCensusSink> RetainedArtifactWalker<'a, S> {
    pub fn new(sink: &'a mut S) -> Self {
        Self {
            sink,
            owner: None,
            pending: RetentionScratch::default(),
        }
    }
    /// Exclude allocations already charged to this exact owner.
    pub fn excluding_owner(
        sink: &'a mut S,
        owner: &'a brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Self {
        Self {
            sink,
            owner: Some(owner),
            pending: RetentionScratch::default(),
        }
    }
    pub fn finish(mut self) {
        while !self.sink.is_refused() {
            let Some(task) = self.pending.pop() else {
                break;
            };
            match task {
                RetainedArtifactTask::Relation(relation) => {
                    relation.collect_retained_artifacts(&mut self)
                }
                RetainedArtifactTask::Artifact(artifact) => {
                    artifact.for_each_retained_candidate_arena(|arena| self.artifact(arena));
                }
            }
        }
        self.pending.release(self.sink);
    }
}
impl<S: RetentionCensusSink> RetentionCensusSink for RetainedArtifactWalker<'_, S> {
    fn allocation(&mut self, identity: usize, bytes: usize) -> bool {
        self.sink.allocation(identity, bytes)
    }
    fn visit_credited_allocation(&mut self, identity: usize) -> bool {
        self.sink.visit_credited_allocation(identity)
    }
    fn exclusive(&mut self, bytes: usize) {
        self.sink.exclusive(bytes);
    }
    fn reserve_scratch(&mut self, bytes: usize) -> bool {
        self.sink.reserve_scratch(bytes)
    }
    fn release_scratch(&mut self, bytes: usize) {
        self.sink.release_scratch(bytes);
    }
    fn is_refused(&self) -> bool {
        self.sink.is_refused()
    }
    fn refuse(&mut self) {
        self.sink.refuse();
    }
    fn weak_allocation(&mut self, identity: usize, bytes: usize) {
        self.sink.weak_allocation(identity, bytes);
    }
}
impl<S: RetentionCensusSink> ArtifactRetentionVisitor for RetainedArtifactWalker<'_, S> {
    fn artifact(&mut self, artifact: &Arc<SemanticArtifact>) {
        if self.is_refused() {
            return;
        }
        // Preserve the existing semantic artifact owner's byte model, but walk
        // retained candidate arenas independently so aliased arenas count once.
        // The shared base container is its own allocation, counted once by
        // identity however many artifacts reach it.
        if let Some(base) = artifact.base_allocation() {
            let credit = if self
                .owner
                .is_some_and(|owner| artifact.base_is_pinned_to(owner))
            {
                artifact.base_charged_bytes()
            } else {
                0
            };
            let bytes = artifact_base_retained_bytes(base).saturating_sub(credit);
            if bytes > 0 {
                self.allocation(
                    Arc::as_ptr(base) as usize,
                    usize::try_from(bytes).unwrap_or(usize::MAX),
                );
            }
            // The container's own charge has its own control allocation, which
            // the artifact's charge no longer covers.
            if let Some(pin) = base.pin() {
                let (identity, bytes) = pin.retained_control_allocation();
                self.allocation(identity, bytes);
            }
        }
        // This frozen credit never exceeds exclusive bytes in the same-owner
        // lease. The lease lives in the artifact, which every holder keeps alive.
        let credit = if self
            .owner
            .is_some_and(|owner| artifact.allocation_charge().exclusive_is_charged_to(owner))
        {
            artifact.exclusive_credit
        } else {
            0
        };
        let bytes = artifact_exclusive_retained_bytes(artifact).saturating_sub(credit);
        let identity = Arc::as_ptr(artifact) as usize;
        let expand = if bytes == 0 && self.owner.is_some() {
            self.visit_credited_allocation(identity)
        } else {
            self.allocation(identity, usize::try_from(bytes).unwrap_or(usize::MAX))
        };
        if expand {
            // The cache-pins allocation is part of the artifact's own weight.
            // This control allocation is not: other receipts can share it.
            if let Some((identity, bytes)) =
                artifact.allocation_charge().retained_control_allocation()
            {
                self.allocation(identity, bytes);
            }
            self.pending.push(
                RetainedArtifactTask::Artifact(Arc::clone(artifact)),
                self.sink,
            );
        }
    }
    fn relation(&mut self, relation: &crate::analyzer::semantic::OracleRelationHandle) {
        self.pending
            .push(RetainedArtifactTask::Relation(relation.clone()), self.sink);
    }
}

/// Temporary, allocation-deduplicated census for cache admission and timing.
/// Drop after one entry weight or one diagnostic sample.
#[doc(hidden)]
#[derive(Default)]
pub struct ArtifactRetentionCensus {
    artifacts: brokk_bifrost_core::hash::HashMap<usize, (Arc<SemanticArtifact>, u64)>,
    arenas: brokk_bifrost_core::hash::HashMap<usize, usize>,
    shared_allocations: brokk_bifrost_core::hash::HashMap<usize, usize>,
    /// The distinct base containers of the census artifacts, by address. Each
    /// is held by an artifact of this census, so its address cannot be reused
    /// while the census runs. They are artifact-budget allocations, reported
    /// with the artifact records, never with the shared ones.
    bases: brokk_bifrost_core::hash::HashMap<usize, u64>,
    base_bytes: u64,
    artifact_bytes: u64,
    arena_bytes: u64,
    shared_bytes: u64,
    pending_relations: Vec<crate::analyzer::semantic::OracleRelationHandle>,
}

impl ArtifactRetentionCensus {
    /// Count an immutable shared allocation once within this census. The
    /// caller must keep its owner alive while the census is being assembled.
    pub fn shared_allocation(&mut self, identity: usize, bytes: impl FnOnce() -> usize) -> bool {
        if self.shared_allocations.contains_key(&identity) {
            return false;
        }
        let bytes = bytes();
        self.shared_allocations.insert(identity, bytes);
        self.shared_bytes = self.shared_bytes.saturating_add(bytes as u64);
        true
    }

    pub(crate) fn owned_slice<T>(&mut self, values: &[T]) -> bool {
        if std::mem::size_of_val(values) == 0 {
            return false;
        }
        self.shared_allocation(values.as_ptr().cast::<()>() as usize, || {
            std::mem::size_of_val(values)
        })
    }

    pub fn artifact(&mut self, artifact: &Arc<SemanticArtifact>) {
        let identity = Arc::as_ptr(artifact) as usize;
        if let std::collections::hash_map::Entry::Vacant(entry) = self.artifacts.entry(identity) {
            // An artifact weighs the same whatever the census visited before it:
            // its own bytes and its retained arena child's, without the shared
            // base container. The container is its own allocation, recorded
            // once under its own address, so an artifact pointer keeps one
            // weight across overlapping censuses.
            let bytes = semantic_artifact_retained_bytes(artifact)
                .saturating_sub(artifact.base_retained_bytes());
            entry.insert((Arc::clone(artifact), bytes));
            self.artifact_bytes = self.artifact_bytes.saturating_add(bytes);
            if let Some(base) = artifact.base_allocation()
                && let std::collections::hash_map::Entry::Vacant(entry) =
                    self.bases.entry(Arc::as_ptr(base) as usize)
            {
                let base_bytes = artifact_base_retained_bytes(base);
                entry.insert(base_bytes);
                self.base_bytes = self.base_bytes.saturating_add(base_bytes);
            }
        }
    }

    pub fn procedure(&mut self, procedure: &crate::analyzer::semantic::ProcedureHandle) {
        self.artifact(procedure.artifact());
    }

    pub(crate) fn arena(&mut self, identity: usize, bytes: impl FnOnce() -> usize) -> bool {
        if self.arenas.contains_key(&identity) {
            return false;
        }
        let bytes = bytes();
        self.arenas.insert(identity, bytes);
        self.arena_bytes = self.arena_bytes.saturating_add(bytes as u64);
        true
    }

    /// Include an immutable owned allocation alongside its artifact pins.
    /// Identity is local to this short-lived, allocation-deduplicating census.
    #[doc(hidden)]
    pub fn allocation(&mut self, identity: usize, bytes: usize) {
        self.arena(identity, || bytes);
    }

    pub fn context(&mut self, context: &crate::analyzer::semantic::OracleCallContext) {
        self.owned_slice(context.calls());
        for call in context.calls() {
            self.procedure(call.procedure());
        }
    }

    pub(crate) fn relation(&mut self, relation: &crate::analyzer::semantic::OracleRelationHandle) {
        self.pending_relations.push(relation.clone());
    }

    fn drain_relations(&mut self) {
        while let Some(relation) = self.pending_relations.pop() {
            relation.collect_retained_artifacts(self);
        }
    }

    /// Borrow every actual artifact allocation found by the existing provenance
    /// traversal, including artifacts reached only through nested arenas.
    pub fn for_each_artifact(&mut self, mut visit: impl FnMut(&Arc<SemanticArtifact>)) {
        self.drain_relations();
        for (artifact, _) in self.artifacts.values() {
            visit(artifact);
        }
    }

    /// Reuse the first census's artifact weights without walking those artifacts again.
    ///
    /// An artifact keeps one weight in every census, whatever was visited before
    /// it. A base container shared by several artifacts is its own record under
    /// its own address, once, and belongs to the artifact budget with them.
    pub fn artifact_allocation_records(&mut self) -> impl Iterator<Item = (usize, u64)> + '_ {
        self.drain_relations();
        self.artifacts
            .iter()
            .map(|(identity, (_, bytes))| (*identity, *bytes))
            .chain(
                self.bases
                    .iter()
                    .map(|(identity, bytes)| (*identity, *bytes)),
            )
    }

    /// Non-artifact shared allocations. The caller must retain their owners
    /// until these pointer identities have been removed from its accounting.
    pub fn shared_allocation_records(&mut self) -> impl Iterator<Item = (usize, usize)> + '_ {
        self.drain_relations();
        self.shared_allocations
            .iter()
            .chain(&self.arenas)
            .map(|(identity, bytes)| (*identity, *bytes))
    }

    /// The artifacts' weight with each distinct base container once.
    pub fn artifact_bytes(&mut self) -> u64 {
        self.drain_relations();
        self.artifact_bytes.saturating_add(self.base_bytes)
    }
    pub fn retained_bytes(&mut self) -> u64 {
        self.drain_relations();
        self.artifact_bytes
            .saturating_add(self.base_bytes)
            .saturating_add(self.arena_bytes)
            .saturating_add(self.shared_bytes)
    }
}

impl RetentionCensusSink for ArtifactRetentionCensus {
    fn visit_credited_allocation(&mut self, identity: usize) -> bool {
        self.shared_allocation(identity, || 0)
    }
    fn exclusive(&mut self, bytes: usize) {
        self.shared_bytes = self.shared_bytes.saturating_add(bytes as u64);
    }
    fn allocation(&mut self, identity: usize, bytes: usize) -> bool {
        self.shared_allocation(identity, || bytes)
    }
    fn reserve_scratch(&mut self, _: usize) -> bool {
        true
    }
    fn release_scratch(&mut self, _: usize) {}
    fn is_refused(&self) -> bool {
        false
    }
    fn refuse(&mut self) {
        panic!("semantic census storage overflow");
    }
    fn weak_allocation(&mut self, identity: usize, bytes: usize) {
        if identity != usize::MAX {
            self.allocation(identity, bytes);
        }
    }
}
impl ArtifactRetentionVisitor for ArtifactRetentionCensus {
    fn artifact(&mut self, artifact: &Arc<SemanticArtifact>) {
        ArtifactRetentionCensus::artifact(self, artifact);
    }
    fn relation(&mut self, relation: &crate::analyzer::semantic::OracleRelationHandle) {
        ArtifactRetentionCensus::relation(self, relation);
    }
    fn arena(&mut self, identity: usize, bytes: impl FnOnce() -> usize) -> bool {
        ArtifactRetentionCensus::arena(self, identity, bytes)
    }
}

/// All-or-none selection returned by the language admission owner.
pub enum CandidateProcedureSelection<T> {
    Base(T),
    Alternate(T),
}

/// Query-local domain from which the selected partial-flow product was built.
/// This is not part of the persisted semantic representation.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PartialFlowOrigin {
    #[default]
    FileLocal,
    Workspace,
}

#[derive(Clone)]
pub struct SelectedCandidateProcedure<T> {
    pub side: CandidateProcedureSide,
    pub procedure: super::ProcedureHandle,
    pub flows: super::partial_flow::ProcedurePartialFlows,
    pub origin: PartialFlowOrigin,
    pub admissions: T,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateProcedureSide {
    Base,
    Alternate,
}

/// Stops never carry an executable, partially admitted alternate.
pub enum CandidateProcedureOutcome<T> {
    Selected(SelectedCandidateProcedure<T>),
    Cancelled,
    ExceededBudget(super::SemanticBudgetExceeded),
}

/// Preserve dispatch evidence while binding the selected callee's formal ports.
pub fn reseal_selected_candidate(
    candidate: &super::DispatchCandidate,
    call: &super::CallSiteHandle,
    selected: &super::ProcedureHandle,
    limits: super::OracleLimits,
) -> Result<super::DispatchCandidate, super::OracleContractError> {
    candidate.reseal_selected(call, selected, limits)
}

/// The sole query-time mint for executable guarded procedure handles.
/// The callback owns admission policy; this owner keeps semantics and flows paired.
/// `alternate_flows` supplies the selected alternate's partial flows, which
/// are solved on demand rather than stored; it returns `None` when cancelled.
pub fn select_candidate_procedure<T>(
    prepared: &super::StoredCandidateMacroArtifact,
    base: &super::ProcedureHandle,
    base_flows: Option<&super::partial_flow::ProcedurePartialFlows>,
    alternate_flows: impl FnOnce(
        &super::ProcedureHandle,
    ) -> Option<super::partial_flow::ProcedurePartialFlows>,
    select: impl FnOnce(
        &super::ProcedureSemantics,
        &[super::CandidateRecord],
    ) -> CandidateProcedureSelection<T>,
    request: &mut super::SemanticRequest<'_>,
) -> Result<CandidateProcedureOutcome<T>, super::SemanticProviderError> {
    use super::SemanticWork;
    use super::partial_flow::{
        file_local_procedure_relations, fixpoint::partial_flows_from_projection,
    };
    if request.cancellation.is_cancelled() {
        return Ok(CandidateProcedureOutcome::Cancelled);
    }
    assert_eq!(prepared.artifact.key(), base.artifact().key());
    let procedure = prepared
        .artifact
        .procedure(base.id())
        .expect("validated base procedure");
    let alternate = procedure.candidate_macro_alternate();
    let (semantics, candidates) = alternate.unwrap_or((procedure, &[]));
    // Charge candidate processing before invoking any language proof.
    if let Err(exceeded) = request.budget.admit(SemanticWork {
        call_sites: candidates.len(),
        ..Default::default()
    }) {
        return Ok(CandidateProcedureOutcome::ExceededBudget(exceeded));
    }
    let (mut side, admissions) = match select(semantics, candidates) {
        CandidateProcedureSelection::Base(answers) => (CandidateProcedureSide::Base, answers),
        CandidateProcedureSelection::Alternate(answers) => {
            (CandidateProcedureSide::Alternate, answers)
        }
    };
    if request.cancellation.is_cancelled() {
        return Ok(CandidateProcedureOutcome::Cancelled);
    }
    if alternate.is_none() {
        side = CandidateProcedureSide::Base;
    }
    let (handle, stored) = match side {
        CandidateProcedureSide::Base => (base.base_interpretation(), base_flows.cloned()),
        CandidateProcedureSide::Alternate => {
            let handle = prepared
                .artifact
                .candidate_alternate_handle(base.id())
                .expect("validated alternate");
            let Some(flows) = alternate_flows(&handle) else {
                return Ok(CandidateProcedureOutcome::Cancelled);
            };
            (handle, Some(flows))
        }
    };
    let flows = if let Some(stored) = stored {
        if let Err(exceeded) = request.budget.admit(stored.semantic_work()) {
            return Ok(CandidateProcedureOutcome::ExceededBudget(exceeded));
        }
        stored
    } else {
        let projected =
            file_local_procedure_relations(&handle, &super::OracleCallContext::empty(), request);
        let Some(flows) = partial_flows_from_projection(&handle, projected, request) else {
            return Ok(CandidateProcedureOutcome::Cancelled);
        };
        flows
    };
    if request.cancellation.is_cancelled() {
        return Ok(CandidateProcedureOutcome::Cancelled);
    }
    debug_assert!(side != CandidateProcedureSide::Base || !handle.is_candidate_alternate());
    // Selection is decided even when the paired flows retain a coarse budget stop.
    Ok(CandidateProcedureOutcome::Selected(
        SelectedCandidateProcedure {
            side,
            procedure: handle,
            flows,
            origin: PartialFlowOrigin::FileLocal,
            admissions,
        },
    ))
}

#[derive(Debug, Clone)]
pub enum CandidateMacroRefusal {
    /// `candidate_realization_incomplete`: guarded actuals do not match the proven layout.
    RealizationIncomplete,
    UnsupportedLanguage,
    UnavailableAnalyzer,
    Cancelled,
    Evidence(String),
    Route(String),
}

/// Lightweight executable selection with the refusal evidence from its admission receipt.
#[derive(Debug, Clone)]
pub struct SelectedProcedureHandle {
    pub handle: super::ProcedureHandle,
    pub side: CandidateProcedureSide,
    pub refusals: Vec<CandidateMacroRefusalEvidence>,
}

#[derive(Debug, Clone)]
pub struct CandidateMacroRefusalEvidence {
    pub anchor: super::SourceAnchor,
    pub reason: CandidateMacroRefusal,
}

/// Shared evidence rendering for query and policy coverage diagnostics.
pub fn candidate_macro_refusal_detail(refusals: &[CandidateMacroRefusalEvidence]) -> String {
    refusals
        .iter()
        .map(|evidence| format!("{:?}: {:?}", evidence.anchor, evidence.reason))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Allocation census for model activation evidence.
pub trait SemanticModelActivationEvidenceRetention {
    fn retained_allocations(&self, census: &mut impl ArtifactRetentionVisitor);
}

impl SemanticModelActivationEvidenceRetention for brokk_bifrost_semantic_api::analyzer::semantic_model::runtime::SemanticModelActivationEvidence {
    /// Visit owned children; the enclosing retained owner pays inline storage
    /// and calls this leaf only once for that owner.
    #[doc(hidden)]
    fn retained_allocations(
        &self,
        census: &mut impl crate::analyzer::semantic::service::ArtifactRetentionVisitor,
    ) {
        let Self {
            authored_block,
            language,
            ecosystem,
            package,
            module,
            toolchain,
            target,
            configuration,
            verified_raw_artifacts,
            production_input_digest,
        } = self;
        if let Some(brokk_bifrost_semantic_api::analyzer::semantic_model::runtime::AuthoredActivationBlock::AmbiguousLockedVersions { versions }) = authored_block {
            census.owned_vec(versions);
            for version in versions { census.owned_string(version); }
        }
        census.owned_vec(verified_raw_artifacts);
        for input in verified_raw_artifacts {
            if let Some(module) = &input.module {
                census.owned_string(module);
            }
        }
        census.owned_string(language);
        census.owned_string(ecosystem);
        for coordinate in [package, module, toolchain].into_iter().flatten() {
            let brokk_bifrost_semantic_api::analyzer::semantic_model::CatalogCoordinate { name, version } = coordinate;
            census.owned_string(name);
            if let Some(version) = version {
                // semver 1.0.28 src/identifier.rs:105-137 stores 0..=8 bytes
                // inline, otherwise len plus a base-128 length prefix. Its
                // allocation identity is opaque: conservatively charge both
                // nonempty components exclusively, including inline contents.
                // This upper bound must be rechecked if the dependency changes.
                for text in [version.pre.as_str(), version.build.as_str()] {
                    if !text.is_empty() {
                        census
                            .exclusive(text.len().saturating_add(usize::BITS.div_ceil(7) as usize));
                    }
                }
            }
        }
        for text in [target, configuration, production_input_digest]
            .into_iter()
            .flatten()
        {
            census.owned_string(text);
        }
    }
}

/// Allocation census for an admitted receiver adjustment.
pub trait ReceiverAdjustmentRetention {
    fn retained_allocations(&self, census: &mut impl ArtifactRetentionVisitor);
}
impl ReceiverAdjustmentRetention
    for brokk_bifrost_semantic_api::analyzer::semantic_model::runtime::ReceiverAdjustment
{
    fn retained_allocations(&self, census: &mut impl ArtifactRetentionVisitor) {
        let (member, path, symbol, model, content, _) = self.parts();
        for text in [member, path, symbol, model, content] {
            census.owned_slice(text.as_bytes());
        }
    }
}

pub trait TypeRefRetentionExt {
    fn retained_allocations(
        &self,
        census: &mut impl crate::analyzer::semantic::service::ArtifactRetentionVisitor,
    );
}

impl TypeRefRetentionExt for brokk_bifrost_semantic_api::analyzer::semantic_model::TypeRef {
    /// Deep owned type payload using only prepaid iterative traversal storage.
    /// The enclosing value or collection pays this type's inline storage.
    #[doc(hidden)]
    fn retained_allocations(
        &self,
        census: &mut impl crate::analyzer::semantic::service::ArtifactRetentionVisitor,
    ) {
        use crate::analyzer::semantic::service::RetentionScratch;
        let mut pending = RetentionScratch::default();
        pending.push(self, census);
        while !census.is_refused() {
            let Some(ty) = pending.pop() else {
                break;
            };
            match ty {
                Self::Unknown => {}
                Self::Projection {
                    owner,
                    trait_type,
                    name,
                    arguments,
                } => {
                    census.owned_string(name);
                    if census.owned_box(owner.as_ref()) {
                        pending.push(owner.as_ref(), census);
                    }
                    if let Some(trait_type) = trait_type
                        && census.owned_box(trait_type.as_ref())
                    {
                        pending.push(trait_type.as_ref(), census);
                    }
                    if census.owned_vec(arguments) {
                        pending.extend(arguments, census);
                    }
                }
                Self::Named {
                    name, arguments, ..
                } => {
                    census.owned_string(name);
                    if census.owned_vec(arguments) {
                        pending.extend(arguments, census);
                    }
                }
                Self::Declared { id, arguments, .. } => {
                    census.owned_string(id);
                    if census.owned_vec(arguments) {
                        pending.extend(arguments, census);
                    }
                }
                Self::TypeParameter { name } => census.owned_string(name),
                Self::Array { element }
                | Self::ByRef { element, .. }
                | Self::Pointer { element }
                | Self::Slice { element }
                | Self::Channel { element, .. } => {
                    if census.owned_box(element.as_ref()) {
                        pending.push(element.as_ref(), census);
                    }
                }
                Self::FixedArray { element, length } => {
                    census.owned_string(length);
                    if census.owned_box(element.as_ref()) {
                        pending.push(element.as_ref(), census);
                    }
                }
                Self::Map { key, value } => {
                    if census.owned_box(key.as_ref()) {
                        pending.push(key.as_ref(), census);
                    }
                    if census.owned_box(value.as_ref()) {
                        pending.push(value.as_ref(), census);
                    }
                }
                Self::Wildcard { bound, .. } => {
                    if let Some(bound) = bound
                        && census.owned_box(bound.as_ref())
                    {
                        pending.push(bound.as_ref(), census);
                    }
                }
                Self::Tuple { elements } => {
                    if census.owned_vec(elements) {
                        pending.extend(elements, census);
                    }
                }
                Self::Function { parameters, result } => {
                    if census.owned_vec(parameters) {
                        for parameter in parameters {
                            if let Some(name) = &parameter.name {
                                census.owned_string(name);
                            }
                            pending.push(&parameter.r#type, census);
                        }
                    }
                    if let Some(result) = result
                        && census.owned_box(result.as_ref())
                    {
                        pending.push(result.as_ref(), census);
                    }
                }
            }
        }
        pending.release(census);
    }
}
#[cfg(test)]
mod cached_semantic_artifact_reclaim_forwarding {
    use super::*;

    #[test]
    fn publication_transfers_or_rolls_back_precharged_parts() {
        use crate::analyzer::semantic::{
            AdapterSemanticsVersion, ConfigurationFingerprint, ContentIdentity,
            DependencyFingerprint, SemanticArtifactKey, SemanticBudget, SemanticIrVersion,
            SemanticLanguage, SourceRevision, StableDigest, WorkspaceMountId,
            WorkspaceRelativePath,
        };
        use brokk_bifrost_core::execution_memory_budget::{
            ExecutionMemoryBudget, MemoryReservation,
        };
        let key = SemanticArtifactKey::new(
            WorkspaceMountId::hash_bytes(b"handover"),
            WorkspaceRelativePath::new("root.rs").unwrap(),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"handover"),
            },
            AdapterSemanticsVersion::new("handover", StableDigest::sha256(b"handover")).unwrap(),
            SemanticIrVersion::from_digest(StableDigest::sha256(b"handover-schema")),
            ConfigurationFingerprint::hash_bytes(b"handover"),
            DependencyFingerprint::hash_bytes(b"handover"),
        );
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
        for retention in [true, false] {
            let memory = ExecutionMemoryBudget::new(8 * 1024 * 1024, None);
            let mut budget = SemanticBudget::producer().with_execution_memory(memory.clone());
            let mut parts = MemoryReservation::new(memory.clone());
            parts.reserve(4 * 1024 * 1024).unwrap();
            budget.adopt_decode_reservation(parts).unwrap();
            let lowering = budget.lowering_memory().cloned();
            let owner =
                RetentionBudget::for_test_capacity(if retention { 8 * 1024 * 1024 } else { 0 });
            let result = publish(
                &owner,
                key.clone(),
                Default::default(),
                None,
                None,
                false,
                lowering,
                vec![],
                &mut budget,
                &cancellation,
            )
            .unwrap();
            let Publication::Artifact(artifact) = result else {
                panic!("publication should complete")
            };
            if retention {
                assert!(artifact.charge.is_charged());
                assert_eq!(memory.local_live_bytes(), 0);
            } else {
                assert!(!artifact.charge.is_charged());
                assert_eq!(
                    memory.local_live_bytes() as u64,
                    semantic_artifact_retained_bytes(&artifact)
                );
            }
            drop(artifact);
            assert_eq!(memory.local_live_bytes(), 0);
        }
        // Unwind both before and after retention takes its charge. Until the
        // hand-over, the construction reservation must still be live.
        for charge_retention in [false, true] {
            let memory = ExecutionMemoryBudget::new(8 * 1024 * 1024, None);
            let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
            let scope = budget.construction_scope();
            let mut parts = MemoryReservation::new(memory.clone());
            parts.reserve(4 * 1024 * 1024).unwrap();
            budget.adopt_decode_reservation(parts).unwrap();
            let owner = RetentionBudget::for_test_capacity(8 * 1024 * 1024);
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut artifact =
                    SemanticArtifact::try_new(key.clone(), Default::default(), vec![]).unwrap();
                if charge_retention {
                    artifact.charge_published_root(&owner);
                    assert!(artifact.charge.is_charged());
                    assert!(owner.accounted_bytes() > 0);
                }
                assert_eq!(memory.local_live_bytes(), 4 * 1024 * 1024);
                panic!("injected handover failure");
            }));
            assert!(result.is_err());
            assert_eq!(owner.accounted_bytes(), 0);
            drop(scope);
            assert_eq!(memory.local_live_bytes(), 0);
        }

        // A direct producer can run inside another construction. Transferring
        // the child must not take or release the parent's already-held parts.
        let memory = ExecutionMemoryBudget::new(8 * 1024 * 1024, None);
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let parent = budget.construction_scope();
        let mut parent_parts = MemoryReservation::new(memory.clone());
        parent_parts.reserve(1024).unwrap();
        budget.adopt_decode_reservation(parent_parts).unwrap();
        let child = budget.construction_scope();
        let mut child_parts = super::super::construction_memory::ConstructionReservation::tracked(
            budget.execution_memory(),
            budget.lowering_memory().cloned(),
        );
        child_parts.reserve(4 * 1024 * 1024).unwrap();
        budget
            .lowering_memory()
            .unwrap()
            .lock()
            .unwrap()
            .hand_over_parts(child_parts);
        let mut artifact =
            SemanticArtifact::try_new(key.clone(), Default::default(), vec![]).unwrap();
        child.hand_over(&mut artifact).unwrap();
        let retained = semantic_artifact_retained_bytes(&artifact) as usize;
        assert_eq!(memory.local_live_bytes(), 1024 + retained);
        drop(child);
        drop(artifact);
        assert_eq!(memory.local_live_bytes(), 1024);
        drop(parent);
        assert_eq!(memory.local_live_bytes(), 0);

        // Validation refuses before allocating its immutable artifact index.
        let memory = ExecutionMemoryBudget::new(1, None);
        let mut budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let scope = budget.construction_scope();
        assert!(matches!(
            SemanticArtifact::try_new_with_budget(
                key.clone(),
                Default::default(),
                vec![],
                &mut budget,
                &cancellation,
            ),
            Err(SemanticArtifactBuildError::Memory(_))
        ));
        drop(scope);
        assert_eq!(memory.local_live_bytes(), 0);

        // SQLite already paid for its recorded construction peak. Validation
        // reuses that admission instead of stacking another reservation.
        let memory = ExecutionMemoryBudget::new(8192, None);
        let mut budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let mut decoded = MemoryReservation::new(memory.clone());
        decoded.reserve(8192).unwrap();
        budget.adopt_decode_reservation(decoded).unwrap();
        let lowered = budget.lowering_memory().cloned();
        let result = publish(
            &RetentionBudget::for_test_capacity(8 * 1024 * 1024),
            key.clone(),
            Default::default(),
            None,
            Some(123),
            false,
            lowered,
            vec![],
            &mut budget,
            &cancellation,
        )
        .unwrap();
        assert!(matches!(result, Publication::Artifact(_)));
        assert_eq!(memory.local_live_bytes(), 0);

        let memory = ExecutionMemoryBudget::new(1, None);
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let scope = budget.construction_scope();
        let mut parts = MemoryReservation::new(memory.clone());
        parts.reserve(1).unwrap();
        budget.adopt_decode_reservation(parts).unwrap();
        let mut artifact =
            SemanticArtifact::try_new(key.clone(), Default::default(), vec![]).unwrap();
        assert!(matches!(
            scope.hand_over(&mut artifact),
            Err(SemanticProviderError::Memory(_))
        ));
        drop(scope);
        assert_eq!(memory.local_live_bytes(), 0);

        let memory = ExecutionMemoryBudget::new(1, None);
        let mut budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let mut parts = MemoryReservation::new(memory.clone());
        parts.reserve(1).unwrap();
        budget.adopt_decode_reservation(parts).unwrap();
        let lowering = budget.lowering_memory().cloned();
        let failure = publish(
            &RetentionBudget::for_test_capacity(0),
            key,
            Default::default(),
            None,
            None,
            false,
            lowering,
            vec![],
            &mut budget,
            &cancellation,
        );
        assert!(matches!(failure, Err(SemanticProviderError::Memory(_))));
        budget.release_decode_reservation();
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18175: held artifacts retain owner charges after cache eviction"
    )]
    fn credited_artifact_outlives_eviction() {
        use crate::analyzer::semantic::{
            AdapterSemanticsVersion, ConfigurationFingerprint, ContentIdentity,
            DependencyFingerprint, SemanticArtifactKey, SemanticIrVersion, SemanticLanguage,
            SourceRevision, StableDigest, WorkspaceMountId, WorkspaceRelativePath,
        };
        let key = SemanticArtifactKey::new(
            WorkspaceMountId::hash_bytes(b"18175"),
            WorkspaceRelativePath::try_from_path(std::path::Path::new("root.rs")).unwrap(),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"18175"),
            },
            AdapterSemanticsVersion::new("root", StableDigest::sha256(b"18175")).unwrap(),
            SemanticIrVersion::from_digest(StableDigest::sha256(b"schema")),
            ConfigurationFingerprint::hash_bytes(b"18175"),
            DependencyFingerprint::hash_bytes(b"18175"),
        );
        for holder_first in [false, true] {
            let owner = RetentionBudget::for_test_capacity(1024 * 1024);
            let mut artifact =
                SemanticArtifact::try_new(key.clone(), Default::default(), vec![]).unwrap();
            artifact.charge_published_root(&owner);
            let charged = owner.accounted_bytes();
            assert!(charged > 0);
            let artifact = Arc::new(artifact);
            let region = owner.region::<u64, CachedSemanticArtifact>("18175-held", None);
            drop(region.insert(1, CachedSemanticArtifact::new(&artifact)));
            if holder_first {
                drop(artifact);
                assert!(owner.accounted_bytes() >= charged);
                region.invalidate_all();
            } else {
                region.invalidate_all();
                owner.run_pending_tasks();
                assert_eq!(owner.accounted_bytes(), charged);
                drop(artifact);
            }
            owner.run_pending_tasks();
            assert_eq!(owner.accounted_bytes(), 0);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18175: guarded standalone lease can include a base pinned later"
    )]
    fn guarded_lease_does_not_credit_exclusive_after_base_pin() {
        use crate::analyzer::semantic::{
            AdapterSemanticsVersion, ConfigurationFingerprint, ContentIdentity,
            DependencyFingerprint, SemanticArtifactKey, SemanticIrVersion, SemanticLanguage,
            SourceRevision, StableDigest, WorkspaceMountId, WorkspaceRelativePath,
        };
        let key = SemanticArtifactKey::new(
            WorkspaceMountId::hash_bytes(b"18175-guard"),
            WorkspaceRelativePath::try_from_path(std::path::Path::new("guard.rs")).unwrap(),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"guard"),
            },
            AdapterSemanticsVersion::new("guard", StableDigest::sha256(b"guard")).unwrap(),
            SemanticIrVersion::from_digest(StableDigest::sha256(b"schema")),
            ConfigurationFingerprint::hash_bytes(b"guard"),
            DependencyFingerprint::hash_bytes(b"guard"),
        );
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let foreign = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut guarded =
            SemanticArtifact::try_new(key.clone(), Default::default(), vec![]).unwrap();
        guarded.charge_guarded_arena(&owner);
        assert!(guarded.allocation_charge().is_charged());
        assert_eq!(guarded.base_charged_bytes(), 0);
        let guarded = Arc::new(guarded);
        let identity = Arc::as_ptr(&guarded) as usize;
        let expected = artifact_exclusive_retained_bytes(&guarded) as usize;
        let census = |budget: &RetentionBudget| {
            let mut sink = ArtifactRetentionCensus::default();
            let mut walker = RetainedArtifactWalker::excluding_owner(&mut sink, budget);
            walker.artifact(&guarded);
            walker.artifact(&guarded);
            walker.finish();
            sink.shared_allocations[&identity]
        };
        assert_eq!(census(&owner), expected);
        assert_eq!(census(&foreign), expected);
        let (charge, pin) = AllocationCharge::acquire_over_shared(
            &owner,
            guarded.base_retained_bytes() as usize,
            0,
        );
        guarded.pin_base(pin.unwrap());
        assert!(guarded.base_is_pinned_to(&owner));
        assert_eq!(census(&owner), expected);
        drop(charge);

        let mut early = SemanticArtifact::try_new(key, Default::default(), vec![]).unwrap();
        let (pin_charge, pin) =
            AllocationCharge::acquire_over_shared(&owner, early.base_retained_bytes() as usize, 0);
        early.pin_base(pin.unwrap());
        early.charge_guarded_arena(&owner);
        assert!(early.exclusive_credit > 0);
        let before = artifact_exclusive_retained_bytes(&early);
        early.attach_candidate_evidence(Arc::new(vec![0u8; 4096]), 4096, 4096);
        let early = Arc::new(early);
        let measure = |budget: &RetentionBudget| {
            let mut sink = ArtifactRetentionCensus::default();
            let mut walker = RetainedArtifactWalker::excluding_owner(&mut sink, budget);
            walker.artifact(&early);
            walker.finish();
            sink.shared_allocations[&(Arc::as_ptr(&early) as usize)] as u64
        };
        let now = artifact_exclusive_retained_bytes(&early);
        assert_eq!(measure(&owner), now - before);
        assert!(measure(&owner) >= 4096);
        assert_eq!(measure(&foreign), now);
        drop(pin_charge);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18175: credited roots still descend into retained arenas and charge later storage"
    )]
    fn credited_roots_visit_children_and_later_storage_once() {
        use crate::analyzer::semantic::{
            AdapterSemanticsVersion, ConfigurationFingerprint, ContentIdentity,
            DependencyFingerprint, SemanticArtifactKey, SemanticIrVersion, SemanticLanguage,
            SourceRevision, StableDigest, WorkspaceMountId, WorkspaceRelativePath,
        };
        let key = SemanticArtifactKey::new(
            WorkspaceMountId::hash_bytes(b"18175-child"),
            WorkspaceRelativePath::try_from_path(std::path::Path::new("child.rs")).unwrap(),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"child"),
            },
            AdapterSemanticsVersion::new("child", StableDigest::sha256(b"child")).unwrap(),
            SemanticIrVersion::from_digest(StableDigest::sha256(b"schema")),
            ConfigurationFingerprint::hash_bytes(b"child"),
            DependencyFingerprint::hash_bytes(b"child"),
        );
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let foreign = RetentionBudget::for_test_capacity(1024 * 1024);
        let make = || SemanticArtifact::try_new(key.clone(), Default::default(), vec![]).unwrap();
        let mut root = make();
        root.charge_published_root(&owner);
        let mut child = make();
        child.charge_published_root(&foreign);
        let child = Arc::new(child);
        let root = Arc::new(root);
        root.canonical_candidate_arena(Arc::clone(&child));
        let root_id = Arc::as_ptr(&root) as usize;
        let child_id = Arc::as_ptr(&child) as usize;
        for _ in 0..3 {
            let mut sink = ArtifactRetentionCensus::default();
            let mut walker = RetainedArtifactWalker::excluding_owner(&mut sink, &owner);
            walker.artifact(&root);
            walker.artifact(&root);
            walker.finish();
            assert_eq!(sink.shared_allocations[&root_id], 0);
            assert_eq!(
                sink.shared_allocations[&child_id],
                artifact_exclusive_retained_bytes(&child) as usize
            );
            assert!(
                sink.shared_allocations.len() >= 4,
                "child base and control allocations are counted"
            );
        }
        let mut shared_root = make();
        shared_root.charge_published_root(&owner);
        let mut shared_child = SemanticArtifact::try_new_over_shared_base(
            &shared_root,
            [],
            &mut crate::analyzer::semantic::SemanticBudget::producer(),
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        )
        .unwrap();
        assert!(shared_child.shares_base_with(&shared_root));
        shared_child.charge_guarded_arena(&owner);
        let shared_root = Arc::new(shared_root);
        let shared_child = Arc::new(shared_child);
        shared_root.canonical_candidate_arena(Arc::clone(&shared_child));
        let base_id = Arc::as_ptr(shared_root.base_allocation().unwrap()) as usize;
        let mut sink = ArtifactRetentionCensus::default();
        let mut walker = RetainedArtifactWalker::excluding_owner(&mut sink, &foreign);
        walker.artifact(&shared_root);
        walker.artifact(&shared_root);
        walker.finish();
        assert_eq!(
            sink.shared_allocations[&base_id] as u64,
            shared_root.base_retained_bytes()
        );
        assert_eq!(
            sink.shared_allocations[&(Arc::as_ptr(&shared_child) as usize)] as u64,
            artifact_exclusive_retained_bytes(&shared_child)
        );

        let mut later = make();
        later.charge_published_root(&owner);
        later.attach_candidate_evidence(Arc::new(vec![0u8; 4096]), 4096, 4096);
        let later = Arc::new(later);
        let mut sink = ArtifactRetentionCensus::default();
        let mut walker = RetainedArtifactWalker::excluding_owner(&mut sink, &owner);
        walker.artifact(&later);
        walker.finish();
        assert!(sink.shared_allocations[&(Arc::as_ptr(&later) as usize)] >= 4096);
    }

    #[test]
    fn cached_semantic_artifact_forwards_reclaim_hooks() {
        use crate::analyzer::semantic::{
            AdapterSemanticsVersion, ConfigurationFingerprint, ContentIdentity,
            DependencyFingerprint, SemanticArtifactKey, SemanticIrVersion, SemanticLanguage,
            SourceRevision, StableDigest, WorkspaceMountId, WorkspaceRelativePath,
        };
        use brokk_bifrost_core::retention_budget::{
            AllocationCharge, RetentionBudget, assert_wrapper_reclaim_forwarding,
        };
        let budget = RetentionBudget::for_test_capacity(64 * 1024);
        let key = SemanticArtifactKey::new(
            WorkspaceMountId::hash_bytes(b"forward"),
            WorkspaceRelativePath::try_from_path(std::path::Path::new("forward.rs")).unwrap(),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"forward"),
            },
            AdapterSemanticsVersion::new("forward", StableDigest::sha256(b"forward")).unwrap(),
            SemanticIrVersion::from_digest(StableDigest::sha256(b"forward-schema")),
            ConfigurationFingerprint::hash_bytes(b"forward"),
            DependencyFingerprint::hash_bytes(b"forward"),
        );
        let mut artifact = SemanticArtifact::try_new(key, Default::default(), vec![]).unwrap();
        artifact.charge = AllocationCharge::acquire(&budget, 4_096);
        let artifact = Arc::new(artifact);
        let wrapped = CachedSemanticArtifact::new(&artifact);
        assert_wrapper_reclaim_forwarding(&budget, wrapped, Some(artifact), 4_096);
    }

    #[test]
    fn published_semantic_artifact_credits_base_pin_only_when_unshared() {
        use crate::analyzer::semantic::{
            AdapterSemanticsVersion, ConfigurationFingerprint, ContentIdentity,
            DependencyFingerprint, SemanticArtifactKey, SemanticIrVersion, SemanticLanguage,
            SourceRevision, StableDigest, WorkspaceMountId, WorkspaceRelativePath,
        };
        use brokk_bifrost_core::retention_budget::{
            BudgetedValue, ENTRY_OVERHEAD_BYTES, RefusalCause, RetainedBytes, RetentionBudget,
        };
        let key = SemanticArtifactKey::new(
            WorkspaceMountId::hash_bytes(b"published-base-pin"),
            WorkspaceRelativePath::try_from_path(std::path::Path::new("root.rs")).unwrap(),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"root"),
            },
            AdapterSemanticsVersion::new("root", StableDigest::sha256(b"root")).unwrap(),
            SemanticIrVersion::from_digest(StableDigest::sha256(b"root-schema")),
            ConfigurationFingerprint::hash_bytes(b"root"),
            DependencyFingerprint::hash_bytes(b"root"),
        );
        let mut artifact = SemanticArtifact::try_new(key, Default::default(), vec![]).unwrap();
        let base_bytes = artifact.base_retained_bytes();
        assert!(base_bytes > 0, "artifact base must have nonzero weight");
        let budget = RetentionBudget::for_test_capacity(64 * 1024);
        artifact.charge_published_root(&budget);
        assert_eq!(artifact.base_charged_bytes(), base_bytes);
        let exclusive_bytes = artifact.charge.bytes();
        let child_base = artifact
            .clone_base_for_test()
            .expect("published root has a base container");
        let artifact = Arc::new(artifact);
        let wrapped = CachedSemanticArtifact::new(&artifact);
        let entry_charge =
            (std::mem::size_of::<u64>() + wrapped.retained_bytes() + ENTRY_OVERHEAD_BYTES) as u64;
        let region = budget.region::<u64, CachedSemanticArtifact>("semantic-root-base-pin", None);
        drop(region.insert(1, wrapped));
        drop(artifact);
        budget.run_pending_tasks();

        // A candidate whose deficit exceeds entry_charge + exclusive_bytes
        // requires freeing the base container too.
        struct Blob(usize);
        impl RetainedBytes for Blob {
            fn retained_bytes(&self) -> usize {
                self.0
            }
        }
        let free_room = budget
            .capacity_bytes()
            .saturating_sub(budget.occupied_bytes());
        let need_base_bytes = (free_room + entry_charge + exclusive_bytes + (base_bytes / 2).max(1))
            .saturating_sub((std::mem::size_of::<u64>() + ENTRY_OVERHEAD_BYTES) as u64)
            as usize;
        let blobs = budget.region::<u64, Blob>("blobs", None);

        // While a guarded child shares the base container, the root cannot free
        // `base_bytes`, so the admission refuses atomically with zero evictions.
        let refused = blobs.insert(1, Blob(need_base_bytes));
        assert!(matches!(
            refused,
            BudgetedValue::RequestOwned {
                cause: RefusalCause::NoCapacity,
                ..
            }
        ));
        assert_eq!(budget.eviction_count(), 0);
        assert!(region.get(&1).is_some());

        // Once the guarded child drops, the resident root is the sole owner of
        // its base container, so reclaim credits `base_bytes` and admits.
        drop(child_base);
        let admitted = blobs.insert(1, Blob(need_base_bytes));
        assert!(matches!(admitted, BudgetedValue::Retained(_)));
        assert!(region.get(&1).is_none());
        assert_eq!(budget.eviction_count(), 1);
    }
}
