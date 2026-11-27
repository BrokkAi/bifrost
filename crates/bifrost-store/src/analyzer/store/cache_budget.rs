//! The store's cross-request relation caches, as regions of the owner's retention budget.

use super::python_binding_rows::PythonBindingRows;
use super::resolution_operation::PreparedMacroIncludeOverlay;
use super::resolution_operation::go_named::{
    GoPreparedContextCacheKey, GoPreparedImportContextSnapshot,
};
use super::schema_lease::{LastTemp, LastTempKey};
use super::semantic_composition::{
    ComposedGroup, ComposedGroupCacheKey, ComposedSearchInputs, CompositionDiscoveryCacheKey,
    CompositionGroupKey, RequestSourceAnchorsKey, SearchCandidateKey, SearchCandidateStream,
    SourceAnchors,
};
use crate::analyzer::resolution::SharedNameId;
use crate::analyzer::semantic::partial_flow::fixpoint::ParseTimePartialFlowCache;
use brokk_bifrost_core::retention_budget::{
    BudgetRegion, BudgetedValue, RegionStats, Retained, RetentionBudget,
};
use std::sync::Arc;

pub use brokk_bifrost_core::retention_budget::{ENTRY_OVERHEAD_BYTES, RetainedBytes};

#[derive(Clone, Copy, Eq, PartialEq, Hash)]
struct PythonBindingRowsKey {
    blob_oid: [u8; 20],
    format: i64,
}
impl RetainedBytes for PythonBindingRowsKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

use super::rust_crates::derivation::foreign_capture::ForeignEvidenceArena;
use super::rust_crates::derivation::{SummaryDigest, TopologyDigest};
use brokk_bifrost_core::retention_budget::RefusalCause;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct RustEvidenceKey {
    consumer: [u8; 32],
    content: TopologyDigest,
    evidence: [u8; 32],
}
impl RetainedBytes for RustEvidenceKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}
#[derive(Clone, Debug)]
pub(super) struct RustForeignWitness {
    pub(super) keys: Vec<super::rust_crates::derivation::foreign_capture::LookupKey>,
    pub(super) key_digests: Vec<[u8; 32]>,
    pub(super) digest: [u8; 32],
}
impl RetainedBytes for RustForeignWitness {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.keys.retained_bytes() - std::mem::size_of_val(&self.keys)
            + self.key_digests.retained_bytes()
            - std::mem::size_of_val(&self.key_digests)
    }
}
pub(super) struct RustFrontierEvidence<'a> {
    pub(super) raw_input: [u8; 32],
    pub(super) content_key: TopologyDigest,
    pub(super) reads: &'a [super::rust_crates::derivation::TopologyRead],
    pub(super) witnesses: &'a [super::rust_crates::derivation::foreign_capture::WitnessEvidence],
    pub(super) identities: Vec<([u8; 32], Option<SummaryDigest>)>,
}

#[derive(Clone, Debug)]
pub(super) struct RustContentFrontier {
    pub(super) workspace: super::WorkspaceId,
    pub(super) generation: super::GenerationId,
    pub(super) raw_input: [u8; 32],
    pub(super) content_key: TopologyDigest,
    pub(super) publication_context: Option<[u8; 32]>,
    // Immutable content identities, never a retained owner-to-dense-id map.
    pub(super) identities: Vec<([u8; 32], Option<SummaryDigest>)>,
    // Selection IDs are attempt-local. Only logical units and availability
    // survive requests, so a probe must select and validate them anew.
    pub(super) availability: Vec<(
        [u8; 32],
        super::rust_crates::derivation::TopologyAvailability,
        super::unit_summaries::ReadKind,
    )>,
    evidence: RustEvidenceKey,
    // Member descriptors are small; all key and footprint backing lives in
    // the one consumer arena bound by `evidence`.
    pub(super) readers: Vec<(
        [u8; 32],
        super::rust_crates::derivation::foreign_capture::Reader,
        [u8; 32],
    )>,
}
impl RetainedBytes for RustContentFrontier {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        std::mem::size_of::<Self>()
            + allocation_size(self.workspace.0.capacity())
            + allocation_size(
                self.identities.capacity()
                    * std::mem::size_of::<([u8; 32], Option<SummaryDigest>)>(),
            )
            + allocation_size(
                self.availability.capacity()
                    * std::mem::size_of::<(
                        [u8; 32],
                        super::rust_crates::derivation::TopologyAvailability,
                        super::unit_summaries::ReadKind,
                    )>(),
            )
            + self.readers.retained_bytes()
            - std::mem::size_of_val(&self.readers)
    }
}

/// Acquiring the exact arena is mandatory even for a disjointness shortcut.
/// Retained handles keep evicted backing charged until the caller drops it.
pub(super) struct RustRetainedFrontier {
    header: Retained<RustContentFrontier>,
    pub(super) evidence: Retained<ForeignEvidenceArena>,
}
impl std::ops::Deref for RustRetainedFrontier {
    type Target = RustContentFrontier;
    fn deref(&self) -> &Self::Target {
        &self.header
    }
}

/// The store's cross-request relation caches, one region of the owner's
/// retention budget per kind, so they trade space with each other and with
/// every other cache of the same owner. Every clone shares the same regions;
/// a request's name table carries a handle so interning participates in the
/// same eviction order.
#[derive(Clone)]
pub struct StoreCacheBudget {
    pub(super) owner: RetentionBudget,
    pub(super) rust_staged_memory: Arc<super::rust_unit_summaries::staged::StagedMemory>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) rust_staged_measurements:
        Arc<std::sync::Mutex<Vec<super::rust_unit_summaries::staged::StagedMeasurement>>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) rust_staged_requests:
        Arc<std::sync::Mutex<Vec<super::rust_unit_summaries::staged::RequestPressureMeasurement>>>,
    #[doc(hidden)]
    pub parse_time_partial_flows: ParseTimePartialFlowCache,
    pub pinned_readers: BudgetRegion<u64, super::model_catalog::PreparedPinnedReader>,
    pub composed_search_inputs: brokk_bifrost_core::budgeted_value_cache::BudgetedValueCache<
        [u8; 32],
        ComposedSearchInputs,
    >,
    search_candidates: BudgetRegion<SearchCandidateKey, SearchCandidateStream>,
    composed_groups: BudgetRegion<ComposedGroupCacheKey, ComposedGroup>,
    composition_discovery: BudgetRegion<CompositionDiscoveryCacheKey, Vec<CompositionGroupKey>>,
    request_source_anchors: BudgetRegion<RequestSourceAnchorsKey, SourceAnchors>,
    shared_names: BudgetRegion<[u8; 32], SharedNameId>,
    go_prepared_contexts: BudgetRegion<GoPreparedContextCacheKey, GoPreparedImportContextSnapshot>,
    rust_macro_include_overlays: BudgetRegion<[u8; 32], PreparedMacroIncludeOverlay>,
    python_binding_rows: BudgetRegion<PythonBindingRowsKey, PythonBindingRows>,
    last_temp_schemas: BudgetRegion<LastTempKey, LastTemp>,
    rust_foreign_witnesses: BudgetRegion<RustEvidenceKey, ForeignEvidenceArena>,
    rust_content_frontiers: BudgetRegion<[u8; 32], RustContentFrontier>,
    pub(super) rust_verification:
        Option<Arc<super::rust_crates::derivation::ForeignVerificationMemo>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) rust_verification_events:
        Arc<std::sync::Mutex<Vec<super::rust_crates::derivation::ForeignVerificationEvent>>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) rust_publication_events:
        Arc<std::sync::Mutex<Vec<super::rust_crates::derivation::SelectedPublicationEvent>>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) rust_content_consumer_query_observation: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) rust_content_consumer_query_events:
        Arc<std::sync::Mutex<Vec<super::rust_crates::RustContentConsumerQueryEvent>>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) rust_derive_events:
        Arc<std::sync::Mutex<Vec<super::rust_crates::derivation::DeriveEvent>>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) rust_s1_events: Arc<std::sync::Mutex<Vec<super::rust_crates::S1Event>>>,
    pub(super) rust_seed_statements: Arc<super::rust_crates::derivation::SeedStatements>,
    // Iterations and VM steps of the carried-reuse batch statement.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) rust_carried_reuse_stats: Arc<[std::sync::atomic::AtomicU64; 2]>,
    // Reloads, verified hits, live acquisitions, peak live acquisitions.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) rust_frontier_counts: Arc<[std::sync::atomic::AtomicU64; 4]>,
    // Target rows read to build each pass's scheduled-unit set.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) rust_scheduled_unit_rows: Arc<std::sync::atomic::AtomicU64>,
    composition_stats: Arc<CompositionCacheCounters>,
    #[cfg(any(test, feature = "test-support"))]
    allocated: Arc<std::sync::atomic::AtomicI64>,
    #[cfg(any(test, feature = "test-support"))]
    overlay_hits: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(any(test, feature = "test-support"))]
    overlay_inserts: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(any(test, feature = "test-support"))]
    go_prepared_context_hits: Arc<std::sync::atomic::AtomicUsize>,
}

impl std::fmt::Debug for StoreCacheBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreCacheBudget")
            .field("regions", &self.region_stats())
            .finish_non_exhaustive()
    }
}
impl StoreCacheBudget {
    pub fn new(budget: &RetentionBudget) -> Self {
        Self {
            owner: budget.clone(),
            rust_staged_memory: Arc::default(),
            #[cfg(any(test, feature = "test-support"))]
            rust_staged_measurements: Arc::default(),
            #[cfg(any(test, feature = "test-support"))]
            rust_staged_requests: Arc::default(),
            parse_time_partial_flows: ParseTimePartialFlowCache::new(budget),
            pinned_readers: budget.region("store.pinned-readers", Some(8)),
            composed_search_inputs:
                brokk_bifrost_core::budgeted_value_cache::BudgetedValueCache::new(
                    budget.region("store.composed-search-inputs", None),
                ),
            search_candidates: budget.region("store.search-candidates", None),
            composed_groups: budget.region("store.composed-groups", None),
            composition_discovery: budget.region("store.composition-discovery", None),
            request_source_anchors: budget.region("store.request-source-anchors", None),
            shared_names: budget.region("store.shared-names", None),
            go_prepared_contexts: budget.region("store.go-prepared-contexts", None),
            rust_macro_include_overlays: budget.region("store.rust-macro-include-overlays", None),
            python_binding_rows: budget.region("store.python-binding-rows", None),
            last_temp_schemas: budget.region("store.last-temp-schemas", None),
            rust_foreign_witnesses: budget.region("store.rust-frontier-evidence", None),
            rust_content_frontiers: budget.region("store.rust-content-frontiers", None),
            rust_verification: None,
            #[cfg(any(test, feature = "test-support"))]
            rust_verification_events: Arc::default(),
            #[cfg(any(test, feature = "test-support"))]
            rust_publication_events: Arc::default(),
            #[cfg(any(test, feature = "test-support"))]
            rust_content_consumer_query_observation: Arc::default(),
            #[cfg(any(test, feature = "test-support"))]
            rust_content_consumer_query_events: Arc::default(),
            #[cfg(any(test, feature = "test-support"))]
            rust_derive_events: Arc::default(),
            rust_seed_statements: Arc::default(),
            #[cfg(any(test, feature = "test-support"))]
            rust_carried_reuse_stats: Arc::default(),
            #[cfg(any(test, feature = "test-support"))]
            rust_s1_events: Arc::default(),
            #[cfg(any(test, feature = "test-support"))]
            rust_frontier_counts: Arc::default(),
            #[cfg(any(test, feature = "test-support"))]
            rust_scheduled_unit_rows: Arc::default(),
            composition_stats: Arc::default(),
            #[cfg(any(test, feature = "test-support"))]
            allocated: Arc::default(),
            #[cfg(any(test, feature = "test-support"))]
            overlay_hits: Arc::default(),
            #[cfg(any(test, feature = "test-support"))]
            overlay_inserts: Arc::default(),
            #[cfg(any(test, feature = "test-support"))]
            go_prepared_context_hits: Arc::default(),
        }
    }

    pub(super) fn owner(&self) -> &RetentionBudget {
        &self.owner
    }

    /// Every region's statistics, in a fixed order.
    pub fn region_stats(&self) -> Vec<(&'static str, RegionStats)> {
        vec![
            self.parse_time_partial_flows.stats(),
            (self.pinned_readers.name(), self.pinned_readers.stats()),
            (
                self.rust_foreign_witnesses.name(),
                self.rust_foreign_witnesses.stats(),
            ),
            (
                self.rust_content_frontiers.name(),
                self.rust_content_frontiers.stats(),
            ),
            (
                self.composed_search_inputs.region().name(),
                self.composed_search_inputs.region().stats(),
            ),
            (
                self.search_candidates.name(),
                self.search_candidates.stats(),
            ),
            (self.composed_groups.name(), self.composed_groups.stats()),
            (
                self.request_source_anchors.name(),
                self.request_source_anchors.stats(),
            ),
            (
                self.composition_discovery.name(),
                self.composition_discovery.stats(),
            ),
            (self.shared_names.name(), self.shared_names.stats()),
            (
                self.go_prepared_contexts.name(),
                self.go_prepared_contexts.stats(),
            ),
            (
                self.rust_macro_include_overlays.name(),
                self.rust_macro_include_overlays.stats(),
            ),
            (
                self.python_binding_rows.name(),
                self.python_binding_rows.stats(),
            ),
            (
                self.last_temp_schemas.name(),
                self.last_temp_schemas.stats(),
            ),
        ]
    }

    pub fn search_candidates(
        &self,
        key: SearchCandidateKey,
    ) -> Option<Retained<SearchCandidateStream>> {
        let result = self.search_candidates.get(&key);
        self.composition_stats.search[result.is_some() as usize]
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        result
    }

    pub fn request_source_anchors(
        &self,
        key: &RequestSourceAnchorsKey,
    ) -> Option<Retained<SourceAnchors>> {
        self.request_source_anchors.get(key)
    }

    pub fn insert_request_source_anchors(
        &self,
        key: RequestSourceAnchorsKey,
        value: SourceAnchors,
    ) -> BudgetedValue<SourceAnchors> {
        self.request_source_anchors.insert(key, value)
    }
    pub fn insert_search_candidates(
        &self,
        key: SearchCandidateKey,
        value: SearchCandidateStream,
    ) -> BudgetedValue<SearchCandidateStream> {
        self.search_candidates.insert(key, value)
    }
    pub fn composed_group(&self, key: &ComposedGroupCacheKey) -> Option<Retained<ComposedGroup>> {
        let result = self.composed_groups.get(key);
        self.composition_stats.group[result.is_some() as usize]
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        result
    }
    pub fn insert_composed_group(
        &self,
        key: ComposedGroupCacheKey,
        value: ComposedGroup,
    ) -> BudgetedValue<ComposedGroup> {
        self.composed_groups.insert(key, value)
    }
    pub fn composition_discovery(
        &self,
        key: &CompositionDiscoveryCacheKey,
    ) -> Option<Retained<Vec<CompositionGroupKey>>> {
        let result = self.composition_discovery.get(key);
        self.composition_stats.discovery[result.is_some() as usize]
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        result
    }
    pub fn insert_composition_discovery(
        &self,
        key: CompositionDiscoveryCacheKey,
        value: Vec<CompositionGroupKey>,
    ) -> BudgetedValue<Vec<CompositionGroupKey>> {
        self.composition_discovery.insert(key, value)
    }
    #[doc(hidden)]
    pub fn composition_cache_stats(&self) -> CompositionCacheStats {
        use std::sync::atomic::Ordering::Relaxed;
        let resident = |stats: RegionStats| stats.accounted_bytes - stats.deferred_bytes;
        CompositionCacheStats {
            group_hits: self.composition_stats.group[1].load(Relaxed),
            group_misses: self.composition_stats.group[0].load(Relaxed),
            discovery_hits: self.composition_stats.discovery[1].load(Relaxed),
            discovery_misses: self.composition_stats.discovery[0].load(Relaxed),
            search_hits: self.composition_stats.search[1].load(Relaxed),
            search_misses: self.composition_stats.search[0].load(Relaxed),
            search_retained_bytes: resident(self.search_candidates.stats()),
            retained_bytes: self
                .region_stats()
                .into_iter()
                .map(|(_, stats)| resident(stats))
                .sum(),
        }
    }

    pub(crate) fn python_binding_rows(
        &self,
        blob_oid: [u8; 20],
        format: i64,
    ) -> Option<Retained<PythonBindingRows>> {
        self.python_binding_rows
            .get(&PythonBindingRowsKey { blob_oid, format })
    }
    pub(crate) fn insert_python_binding_rows(
        &self,
        blob_oid: [u8; 20],
        format: i64,
        value: PythonBindingRows,
    ) -> BudgetedValue<PythonBindingRows> {
        self.python_binding_rows
            .insert(PythonBindingRowsKey { blob_oid, format }, value)
    }

    pub(super) fn last_temp_schema(&self, key: &LastTempKey) -> Option<Retained<LastTemp>> {
        self.last_temp_schemas.get(key)
    }
    pub(super) fn insert_last_temp_schema(&self, key: LastTempKey, value: LastTemp) {
        drop(self.last_temp_schemas.insert(key, value));
    }

    /// Evict the TEMP schema region, as memory pressure would.
    #[cfg(test)]
    pub(super) fn evict_classifier_regions_for_test(&self) {
        self.last_temp_schemas.evict_all_for_test();
    }

    pub(crate) fn shared_name(&self, digest: [u8; 32]) -> Option<SharedNameId> {
        self.charged(|| self.shared_names.get(&digest).map(|id| *id))
    }
    pub(crate) fn insert_shared_name(&self, digest: [u8; 32], value: SharedNameId) {
        self.charged(|| drop(self.shared_names.insert(digest, value)));
    }
    pub(crate) fn go_prepared_context(
        &self,
        key: &GoPreparedContextCacheKey,
    ) -> Option<Retained<GoPreparedImportContextSnapshot>> {
        let value = self.go_prepared_contexts.get(key);
        #[cfg(any(test, feature = "test-support"))]
        if value.is_some() {
            self.go_prepared_context_hits
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        value
    }
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_prepared_context_hits_for_test(&self) -> usize {
        self.go_prepared_context_hits
            .load(std::sync::atomic::Ordering::Relaxed)
    }
    pub(crate) fn insert_go_prepared_context(
        &self,
        key: GoPreparedContextCacheKey,
        value: GoPreparedImportContextSnapshot,
    ) {
        drop(self.go_prepared_contexts.insert(key, value));
    }
    pub(super) fn rust_macro_include_overlay(
        &self,
        key: &[u8; 32],
    ) -> Option<Retained<PreparedMacroIncludeOverlay>> {
        let result = self.rust_macro_include_overlays.get(key);
        #[cfg(any(test, feature = "test-support"))]
        if result.is_some() {
            self.overlay_hits
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        result
    }
    pub(super) fn insert_rust_macro_include_overlay(
        &self,
        key: [u8; 32],
        value: PreparedMacroIncludeOverlay,
    ) {
        drop(self.rust_macro_include_overlays.insert(key, value));
        #[cfg(any(test, feature = "test-support"))]
        self.overlay_inserts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    /// The resident bytes of every region, excluding evicted values that a
    /// caller still holds.
    #[cfg(any(test, feature = "test-support"))]
    pub fn weighted_bytes(&self) -> u64 {
        self.region_stats()
            .into_iter()
            .map(|(_, stats)| stats.accounted_bytes - stats.deferred_bytes)
            .sum()
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn allocated_bytes(&self) -> i64 {
        self.allocated.load(std::sync::atomic::Ordering::Relaxed)
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn hit_count_for_test(&self) -> usize {
        self.overlay_hits.load(std::sync::atomic::Ordering::Relaxed)
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn insert_count_for_test(&self) -> usize {
        self.overlay_inserts
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn charged<T>(&self, operation: impl FnOnce() -> T) -> T {
        #[cfg(any(test, feature = "test-support"))]
        let before = super::resolution_operation::heap_pin_bytes();
        let result = operation();
        #[cfg(any(test, feature = "test-support"))]
        self.allocated.fetch_add(
            super::resolution_operation::heap_pin_bytes() - before,
            std::sync::atomic::Ordering::Relaxed,
        );
        result
    }
}

pub use brokk_bifrost_store_api::cache_budget::RetainedHeap;

pub use brokk_bifrost_store_api::cache_budget::{retained_lookup_question, retained_read_key};

#[derive(Default)]
struct CompositionCacheCounters {
    search: [std::sync::atomic::AtomicU64; 2],
    group: [std::sync::atomic::AtomicU64; 2],
    discovery: [std::sync::atomic::AtomicU64; 2],
}
#[doc(hidden)]
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct CompositionCacheStats {
    pub group_hits: u64,
    pub group_misses: u64,
    pub discovery_hits: u64,
    pub discovery_misses: u64,
    pub search_hits: u64,
    pub search_misses: u64,
    pub search_retained_bytes: u64,
    pub retained_bytes: u64,
}

impl StoreCacheBudget {
    #[cfg(test)]
    pub(super) fn for_rust_request(&self, owner: &RetentionBudget) -> Self {
        self.for_rust_request_with_memory(owner, Arc::default())
    }

    pub(super) fn for_rust_request_with_memory(
        &self,
        owner: &RetentionBudget,
        memory: Arc<super::rust_unit_summaries::staged::StagedMemory>,
    ) -> Self {
        let mut request = self.clone();
        request.rust_staged_memory = memory;
        request.rust_verification = Some(Arc::new(
            super::rust_crates::derivation::ForeignVerificationMemo::new(owner),
        ));
        request
    }

    pub(super) fn advance_rust_frontier_identities(
        &self,
        snapshot: &super::WorkspaceSnapshotId,
        consumer: [u8; 32],
        expected: &RustContentFrontier,
        identities: Vec<([u8; 32], Option<SummaryDigest>)>,
    ) {
        let Some(current) = self.rust_content_frontier(snapshot, &consumer) else {
            return;
        };
        if current.raw_input != expected.raw_input
            || current.content_key != expected.content_key
            || current.header.evidence != expected.evidence
            || current.readers != expected.readers
            || current.availability != expected.availability
        {
            return;
        }
        let mut next = (*current.header).clone();
        next.identities = identities;
        drop(self.rust_content_frontiers.insert(consumer, next));
    }

    pub(super) fn rust_content_frontier(
        &self,
        snapshot: &super::WorkspaceSnapshotId,
        consumer: &[u8; 32],
    ) -> Option<RustRetainedFrontier> {
        let frontier = self.rust_content_frontiers.get(consumer)?;
        if frontier.workspace != snapshot.workspace_id || frontier.generation != snapshot.generation
        {
            self.rust_content_frontiers.invalidate(consumer);
            return None;
        }
        if frontier.evidence.consumer != *consumer
            || frontier.evidence.content != frontier.content_key
        {
            return None;
        }
        let evidence = self.rust_foreign_witnesses.get(&frontier.evidence)?;
        if !evidence.matches_members(&frontier.readers) {
            return None;
        }
        Some(RustRetainedFrontier {
            header: frontier,
            evidence,
        })
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn rust_foreign_witness(
        &self,
        consumer: [u8; 32],
        unit: [u8; 32],
        reader: super::rust_crates::derivation::foreign_capture::Reader,
        expected_digest: &[u8; 32],
    ) -> Option<RustForeignWitness> {
        let header = self.rust_content_frontiers.get(&consumer)?;
        self.rust_foreign_witnesses.get(&header.evidence)?.witness(
            unit,
            reader,
            expected_digest,
            None,
        )
    }
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn rust_scheduled_unit_rows_for_test(&self) -> u64 {
        self.rust_scheduled_unit_rows
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn rust_frontier_counts_for_test(&self) -> [u64; 2] {
        std::array::from_fn(|index| {
            self.rust_frontier_counts[index].load(std::sync::atomic::Ordering::Relaxed)
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn reset_rust_frontier_acquisition_peak_for_test(&self) {
        use std::sync::atomic::Ordering;
        assert_eq!(self.rust_frontier_counts[2].load(Ordering::SeqCst), 0);
        self.rust_frontier_counts[3].store(0, Ordering::SeqCst);
    }
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn rust_frontier_acquisition_peak_for_test(&self) -> u64 {
        self.rust_frontier_counts[3].load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(super) fn build_rust_frontier(
        snapshot: &super::WorkspaceSnapshotId,
        consumer: [u8; 32],
        evidence: RustFrontierEvidence<'_>,
    ) -> std::result::Result<(RustContentFrontier, ForeignEvidenceArena), RefusalCause> {
        let RustFrontierEvidence {
            raw_input,
            content_key,
            reads,
            witnesses,
            identities,
        } = evidence;
        let identity_units: std::collections::BTreeSet<_> =
            identities.iter().map(|(unit, _)| *unit).collect();
        let read_units: std::collections::BTreeSet<_> =
            reads.iter().map(|read| read.unit_key).collect();
        assert_eq!(
            identity_units.len(),
            identities.len(),
            "one captured identity per read unit"
        );
        assert_eq!(
            identity_units, read_units,
            "captured identities cover the recorded frontier"
        );
        let (arena, digest) = ForeignEvidenceArena::build(witnesses)?;
        let evidence = RustEvidenceKey {
            consumer,
            content: content_key,
            evidence: digest,
        };
        let mut readers: Vec<_> = witnesses
            .iter()
            .map(|w| (w.unit_key, w.reader, w.digest))
            .collect();
        readers.sort_unstable();
        assert!(
            readers
                .windows(2)
                .all(|pair| (pair[0].0, pair[0].1) != (pair[1].0, pair[1].1))
        );
        let mut availability: Vec<_> = reads
            .iter()
            .map(|read| (read.unit_key, read.availability, read.kind))
            .collect();
        availability.sort_unstable_by_key(|read| read.0);
        Ok((
            RustContentFrontier {
                workspace: snapshot.workspace_id.clone(),
                generation: snapshot.generation,
                raw_input,
                content_key,
                publication_context: None,
                identities,
                availability,
                readers,
                evidence,
            },
            arena,
        ))
    }

    pub(super) fn acquire_rust_frontier(
        &self,
        snapshot: &super::WorkspaceSnapshotId,
        consumer: &[u8; 32],
        content: &TopologyDigest,
    ) -> Option<super::rust_frontier_evidence::AcquiredFrontier> {
        let retained = self.rust_content_frontier(snapshot, consumer)?;
        if &retained.content_key != content {
            return None;
        }
        Some(super::rust_frontier_evidence::AcquiredFrontier::new(
            self,
            *consumer,
            BudgetedValue::Retained(retained.header),
            BudgetedValue::Retained(retained.evidence),
        ))
    }

    pub(super) fn admit_rust_frontier(
        &self,
        consumer: [u8; 32],
        frontier: RustContentFrontier,
        arena: ForeignEvidenceArena,
    ) -> super::rust_frontier_evidence::AcquiredFrontier {
        assert_eq!(frontier.evidence.consumer, consumer);
        assert!(arena.matches_members(&frontier.readers));
        let evidence = self.rust_foreign_witnesses.insert(frontier.evidence, arena);
        let frontier = match &evidence {
            BudgetedValue::Retained(_) => self.rust_content_frontiers.insert(consumer, frontier),
            BudgetedValue::RequestOwned { cause, .. } => BudgetedValue::RequestOwned {
                value: brokk_bifrost_core::retention_budget::RequestOwned::new(frontier),
                cause: *cause,
            },
        };
        super::rust_frontier_evidence::AcquiredFrontier::new(self, consumer, frontier, evidence)
    }

    pub(super) fn remember_rust_content_frontier(
        &self,
        snapshot: &super::WorkspaceSnapshotId,
        consumer: [u8; 32],
        evidence: RustFrontierEvidence<'_>,
    ) -> std::result::Result<(), RefusalCause> {
        let (frontier, arena) = Self::build_rust_frontier(snapshot, consumer, evidence)?;
        let admitted = self.admit_rust_frontier(consumer, frontier, arena);
        match (&admitted.frontier, &admitted.evidence) {
            (BudgetedValue::Retained(_), BudgetedValue::Retained(_)) => Ok(()),
            (BudgetedValue::RequestOwned { cause, .. }, _)
            | (_, BudgetedValue::RequestOwned { cause, .. }) => Err(*cause),
        }
    }

    pub(super) fn forget_rust_content_frontier(
        &self,
        snapshot: &super::WorkspaceSnapshotId,
        consumer: &[u8; 32],
        content: &TopologyDigest,
    ) {
        if let Some(frontier) = self.rust_content_frontiers.get(consumer)
            && frontier.workspace == snapshot.workspace_id
            && frontier.generation == snapshot.generation
            && &frontier.content_key == content
        {
            self.rust_content_frontiers.invalidate(consumer);
        }
    }

    pub(super) fn note_rust_content_frontier_context(
        &self,
        snapshot: &super::WorkspaceSnapshotId,
        consumer: &[u8; 32],
        content_key: &TopologyDigest,
        context: [u8; 32],
    ) {
        let Some(frontier) = self.rust_content_frontier(snapshot, consumer) else {
            return;
        };
        if &frontier.content_key != content_key {
            return;
        }
        let mut updated = (*frontier.header).clone();
        updated.publication_context = Some(context);
        self.rust_content_frontiers.insert(*consumer, updated);
    }
    #[cfg(test)]
    pub(super) fn rust_content_frontier_context_matches(
        &self,
        snapshot: &super::WorkspaceSnapshotId,
        consumer: &[u8; 32],
        content_key: &TopologyDigest,
        context: &[u8; 32],
    ) -> bool {
        self.rust_content_frontier(snapshot, consumer)
            .is_some_and(|frontier| {
                &frontier.content_key == content_key
                    && frontier.publication_context.as_ref() == Some(context)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::{SummaryDigest, TopologyDigest};

    #[test]
    fn empty_frontier_evidence_is_budgeted_scoped_and_not_revived_after_eviction() {
        use super::{RustFrontierEvidence, StoreCacheBudget};
        use crate::analyzer::store::{GenerationId, WorkspaceId, WorkspaceSnapshotId};
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let cache = StoreCacheBudget::new(&budget);
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: GenerationId::from_persisted(0),
            revision: 1,
        };
        let consumer = [1; 32];
        let remember = |cache: &StoreCacheBudget| {
            cache.remember_rust_content_frontier(
                &snapshot,
                consumer,
                RustFrontierEvidence {
                    raw_input: [2; 32],
                    content_key: TopologyDigest([3; 32]),
                    reads: &[],
                    witnesses: &[],
                    identities: Vec::new(),
                },
            )
        };
        remember(&cache).unwrap();
        cache.rust_content_frontiers.run_pending_tasks();
        assert!(cache.rust_content_frontiers.stats().accounted_bytes > 0);
        let proof = cache.rust_content_frontier(&snapshot, &consumer).unwrap();
        assert_eq!(proof.raw_input, [2; 32]);
        assert!(proof.availability.is_empty() && proof.readers.is_empty());
        drop(proof);
        assert!(!cache.rust_content_frontier_context_matches(
            &snapshot,
            &consumer,
            &TopologyDigest([3; 32]),
            &[4; 32]
        ));
        cache.note_rust_content_frontier_context(
            &snapshot,
            &consumer,
            &TopologyDigest([3; 32]),
            [4; 32],
        );
        assert!(cache.rust_content_frontier_context_matches(
            &snapshot,
            &consumer,
            &TopologyDigest([3; 32]),
            &[4; 32]
        ));
        let reopened = StoreCacheBudget::new(&budget);
        assert!(
            reopened
                .rust_content_frontier(&snapshot, &consumer)
                .is_none()
        );
        cache.rust_content_frontiers.evict_all_for_test();
        assert!(cache.rust_content_frontier(&snapshot, &consumer).is_none());
        remember(&cache).unwrap();
        let mut changed = snapshot.clone();
        changed.generation = GenerationId::from_persisted(1);
        assert!(cache.rust_content_frontier(&changed, &consumer).is_none());
        assert!(cache.rust_content_frontier(&snapshot, &consumer).is_none());
        let refused = StoreCacheBudget::new(&RetentionBudget::retain_nothing());
        assert!(remember(&refused).is_err());
        assert!(
            refused
                .rust_content_frontier(&snapshot, &consumer)
                .is_none()
        );
    }

    fn foreign_witness_fixture() -> (
        super::StoreCacheBudget,
        crate::analyzer::store::WorkspaceSnapshotId,
    ) {
        use crate::analyzer::store::rust_crates::derivation::{
            TopologyAvailability, TopologyRead,
            foreign_capture::{LookupKey, Reader, WitnessEvidence},
        };
        use crate::analyzer::store::unit_summaries::ReadKind;
        use crate::analyzer::store::{GenerationId, WorkspaceId, WorkspaceSnapshotId};
        let budget =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let cache = super::StoreCacheBudget::new(&budget);
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: GenerationId::from_persisted(0),
            revision: 1,
        };
        cache
            .remember_rust_content_frontier(
                &snapshot,
                [1; 32],
                super::RustFrontierEvidence {
                    raw_input: [5; 32],
                    content_key: TopologyDigest([4; 32]),
                    identities: vec![([2; 32], Some(SummaryDigest([8; 32])))],
                    reads: &[TopologyRead {
                        unit_key: [2; 32],
                        selected: Some(7),
                        availability: TopologyAvailability::Present,
                        kind: ReadKind::ClosureBindings,
                    }],
                    witnesses: &[WitnessEvidence {
                        reader: Reader::CrateName,
                        unit_key: [2; 32],
                        keys: vec![LookupKey::Unit { unit_key: [2; 32] }],
                        key_digests: Vec::new(),
                        digest: [3; 32],
                    }],
                },
            )
            .unwrap();
        (cache, snapshot)
    }

    #[test]
    fn frontier_arena_binding_eviction_and_caller_held_charge() {
        let (cache, snapshot) = foreign_witness_fixture();
        let old = cache.rust_content_frontier(&snapshot, &[1; 32]).unwrap();
        let key = old.header.evidence;
        let (unit, reader, digest) = old.readers[0];
        assert!(old.evidence.witness(unit, reader, &digest, None).is_some());
        let mut replacement = (*old.header).clone();
        replacement.evidence.evidence = [9; 32];
        cache.rust_content_frontiers.insert([1; 32], replacement);
        assert!(
            cache.rust_content_frontier(&snapshot, &[1; 32]).is_none(),
            "a header cannot vouch for absent or older backing"
        );
        let mut mismatched = (*old.header).clone();
        mismatched.readers[0].2 = [88; 32];
        cache.rust_content_frontiers.insert([1; 32], mismatched);
        assert!(
            cache.rust_content_frontier(&snapshot, &[1; 32]).is_none(),
            "a header cannot omit or replace an arena member"
        );
        cache
            .rust_content_frontiers
            .insert([1; 32], (*old.header).clone());
        assert!(cache.rust_content_frontier(&snapshot, &[1; 32]).is_some());
        cache.rust_foreign_witnesses.evict_all_for_test();
        assert!(cache.rust_content_frontier(&snapshot, &[1; 32]).is_none());
        assert!(cache.rust_foreign_witnesses.get(&key).is_none());
        let held = cache.rust_foreign_witnesses.stats();
        assert!(
            held.deferred_bytes > 0,
            "an evicted arena remains charged to its caller"
        );
        assert!(old.evidence.witness(unit, reader, &digest, None).is_some());
        drop(old);
        cache.rust_foreign_witnesses.run_pending_tasks();
        assert_eq!(cache.rust_foreign_witnesses.stats().accounted_bytes, 0);
    }

    #[test]
    fn frontier_header_refusal_does_not_authorize_orphaned_payload() {
        let (cache, snapshot) = foreign_witness_fixture();
        let frontier = cache.rust_content_frontier(&snapshot, &[1; 32]).unwrap();
        let mut replacement = cache.clone();
        replacement.rust_content_frontiers =
            brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing()
                .region("refused-headers", None);
        let refused = replacement
            .rust_content_frontiers
            .insert([1; 32], (*frontier.header).clone());
        assert!(matches!(
            refused,
            brokk_bifrost_core::retention_budget::BudgetedValue::RequestOwned { .. }
        ));
        assert!(
            replacement
                .rust_foreign_witnesses
                .get(&frontier.header.evidence)
                .is_some()
        );
        assert!(
            replacement
                .rust_content_frontier(&snapshot, &[1; 32])
                .is_none()
        );
    }

    #[test]
    fn composed_search_inputs_single_flight_failure_and_budget_lifecycle() {
        use super::super::semantic_composition::*;
        use super::{RetainedBytes, StoreCacheBudget};
        use brokk_bifrost_core::budgeted_value_cache::BudgetedValueAcquisition;
        use brokk_bifrost_core::cancellation::CancellationToken;
        struct Receipt;
        impl RetainedBytes for Receipt {
            fn retained_bytes(&self) -> usize {
                0
            }
        }
        impl SearchInputReceipt for Receipt {
            fn as_any(&self) -> &dyn std::any::Any {
                self
            }
        }
        let value = || ComposedSearchInputs {
            anchors: Default::default(),
            stream: SearchCandidateStream {
                candidates: Vec::new(),
                groups: Vec::new(),
                seeds_by_group: Vec::new(),
                single_contributors: Vec::new(),
                owner_qualifications: Default::default(),
                orphans: Vec::new(),
            },
            records: Vec::new(),
            groups: Vec::new(),
            receipt: Box::new(Receipt),
            index: Default::default(),
        };
        let key = [1; 32];
        let token = CancellationToken::new();
        // A private process-required account: the global one carries other
        // tests' interner charges, which would crowd these entries out (#14755).
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(4096);
        let owner = StoreCacheBudget::new(&budget);
        let cache = &owner.composed_search_inputs;
        // Failed fills abandon their permit; the next request can lead again.
        let BudgetedValueAcquisition::Leader { permit } = cache.acquire(&key, &token).0 else {
            panic!("leader")
        };
        drop(permit);
        assert!(cache.get_ready(&key, &token).is_none());
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(matches!(
            cache.acquire(&key, &cancelled).0,
            BudgetedValueAcquisition::Cancelled
        ));
        assert!(cache.get_ready(&key, &token).is_none());
        let BudgetedValueAcquisition::Leader { permit } = cache.acquire(&key, &token).0 else {
            panic!("retry leader")
        };
        std::thread::scope(|scope| {
            let follower = scope.spawn(|| cache.acquire(&key, &token).0);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while cache.waiters_for_test(&key) == 0 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "follower did not join the fill"
                );
                std::thread::yield_now();
            }
            let filled = permit.publish_complete(value());
            let BudgetedValueAcquisition::Cached { value: followed } = follower.join().unwrap()
            else {
                panic!("shared fill")
            };
            assert!(std::ptr::eq(&*filled, &*followed));
        });
        let changed = [3; 32];
        assert!(matches!(
            cache.acquire(&changed, &token).0,
            BudgetedValueAcquisition::Leader { .. }
        ));
        // Two individually admissible entries exceed this small budget together,
        // counting allocated sizes (about 2 KiB each for this payload).
        let first_large = [4; 32];
        let second_large = [5; 32];
        for large in [&first_large, &second_large] {
            let BudgetedValueAcquisition::Leader { permit } = cache.acquire(large, &token).0 else {
                panic!("large leader")
            };
            let mut large_value = value();
            large_value
                .stream
                .orphans
                .push((("x".repeat(2000), String::new()), Vec::new()));
            drop(permit.publish_complete(large_value));
            assert!(cache.get_ready(large, &token).is_some());
        }
        assert!(cache.get_ready(&first_large, &token).is_none());
        assert!(cache.region().stats().evictions > 0);
        // A small budget cannot retain an oversized fill across requests.
        let tiny = StoreCacheBudget::new(
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1),
        );
        let BudgetedValueAcquisition::Leader { permit } =
            tiny.composed_search_inputs.acquire(&key, &token).0
        else {
            panic!("tiny leader")
        };
        drop(permit.publish_complete(value()));
        assert!(
            tiny.composed_search_inputs
                .get_ready(&key, &token)
                .is_none()
        );
    }
}

#[cfg(all(feature = "test-support", target_os = "linux"))]
#[doc(hidden)]
pub mod allocation_tests;
