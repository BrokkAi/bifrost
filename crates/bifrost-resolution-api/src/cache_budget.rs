//! Shared semantic composition caches, charged to the analysis retention budget.
use crate::semantic_composition::*;
use brokk_bifrost_core::retention_budget::{
    BudgetRegion, BudgetedValue, RegionStats, Retained, RetentionBudget,
};
use std::sync::{Arc, OnceLock};
#[doc(hidden)]
pub trait OpaqueBudgetRegionSlot: std::any::Any + Send + Sync {
    fn into_any_arc(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync>;
    fn region_stats(&self) -> (&'static str, RegionStats);
}
#[derive(Clone)]
pub struct SemanticCompositionCacheBudget {
    owner: Arc<RetentionBudget>,
    pinned_readers_slot: Arc<OnceLock<Arc<dyn OpaqueBudgetRegionSlot>>>,
    composition_stats: Arc<CompositionCacheCounters>,
    pub composed_search_inputs:
        brokk_bifrost_core::budgeted_value_cache::GenerationScopedValueCache<
            [u8; 32],
            ComposedSearchInputs,
        >,
    search_candidates: BudgetRegion<SearchCandidateKey, SearchCandidateStream>,
    composed_groups: BudgetRegion<ComposedGroupCacheKey, ComposedGroup>,
    composition_discovery: BudgetRegion<CompositionDiscoveryCacheKey, Vec<CompositionGroupKey>>,
    request_source_anchors: BudgetRegion<RequestSourceAnchorsKey, SourceAnchors>,
}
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

impl SemanticCompositionCacheBudget {
    pub fn new(budget: &RetentionBudget) -> Self {
        Self {
            owner: Arc::new(budget.clone()),
            pinned_readers_slot: Arc::default(),
            composition_stats: Arc::default(),
            composed_search_inputs:
                brokk_bifrost_core::budgeted_value_cache::GenerationScopedValueCache::new(
                    budget.region("store.composed-search-inputs", None),
                ),
            search_candidates: budget.region("store.search-candidates", None),
            composed_groups: budget.region("store.composed-groups", None),
            composition_discovery: budget.region("store.composition-discovery", None),
            request_source_anchors: budget.region("store.request-source-anchors", None),
        }
    }
    pub fn owner(&self) -> &RetentionBudget {
        &self.owner
    }
    pub fn get_or_init_pinned_readers<S: OpaqueBudgetRegionSlot>(
        &self,
        init: impl FnOnce() -> S,
    ) -> Option<Arc<S>> {
        self.pinned_readers_slot
            .get_or_init(|| Arc::new(init()))
            .clone()
            .into_any_arc()
            .downcast()
            .ok()
    }
    pub fn region_stats(&self) -> Vec<(&'static str, RegionStats)> {
        let mut stats = vec![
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
        ];
        if let Some(slot) = self.pinned_readers_slot.get() {
            stats.push(("store.pinned-readers", slot.region_stats().1));
        } else {
            stats.push(("store.pinned-readers", RegionStats::default()));
        }
        stats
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
        self.composition_cache_stats_with_regions(&self.region_stats())
    }
    #[doc(hidden)]
    pub fn composition_cache_stats_with_regions(
        &self,
        regions: &[(&'static str, RegionStats)],
    ) -> CompositionCacheStats {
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
            retained_bytes: regions.iter().map(|(_, stats)| resident(*stats)).sum(),
        }
    }
}

impl std::fmt::Debug for SemanticCompositionCacheBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SemanticCompositionCacheBudget")
            .field("regions", &self.region_stats())
            .finish_non_exhaustive()
    }
}
