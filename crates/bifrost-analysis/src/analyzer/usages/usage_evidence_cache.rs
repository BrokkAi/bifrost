//! Snapshot-owned complete usage evidence.
//!
//! One value is the uncapped semantic scan for one source file of one language
//! and one exact target set. Request-level file, source-byte, and usage limits deliberately
//! do not appear here: callers project the complete evidence after acquiring
//! it. The cache key therefore binds every semantic identity that can change
//! the scan while keeping request policy out of the reusable value.

use super::model::UsageHit;
use crate::analyzer::common::{ReplayableQueryCacheValue, capture_replayable_query_cache_value};
use crate::analyzer::complete_value_cache::CompleteValueWait;
use crate::analyzer::content_identity::WorkspaceContentIdentity;
use crate::analyzer::semantic::ids::StableDigest;
use crate::analyzer::{CodeUnit, DeclarationId, Language, ProjectFile};
use crate::cancellation::CancellationToken;
use brokk_bifrost_core::budgeted_value_cache::{BudgetedValueAcquisition, BudgetedValueCache};
use brokk_bifrost_core::retention_budget::{
    Accounted, BudgetedValue, RetainedBytes, RetentionBudget, SelfCharged, SharedAllocation,
};
use std::collections::BTreeSet;
use std::mem::size_of;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// A bump here invalidates every retained value, including values carried
/// through an analyzer update.
pub(crate) const USAGE_EVIDENCE_REPRESENTATION_VERSION: u32 = 1;

/// The semantic family named by [`UsageEvidenceCacheKey`]. Keeping the
/// family in the key prevents an accidentally shared cache from treating a
/// different representation as the same value.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum UsageEvidenceDomain {
    ExactSemanticScan,
}

/// Identity of the active semantic-model publication visible to a file scan.
///
/// `None` is intentionally distinct from an active model-set hash. A caller
/// that has an active publication must pass its exact
/// `active_model_set_hash()` (including the producer identity folded into the
/// hash by the model runtime); a caller with no publication passes `None`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[doc(hidden)]
pub enum UsageEvidenceSemanticModelIdentity {
    None,
    ActiveModelSet(StableDigest),
}

/// Canonical identity of the exact target specification used by one file
/// scan.
///
/// `target_ids` retain every declaration in the target group in sorted order.
/// `structured_target_fingerprint` must be derived by the resolver owner from
/// all remaining structured `TargetSpec` fields (kind, owner, member name,
/// receiver-owner set, callable arities, and any equivalent options). It is
/// intentionally required rather than inferred from rendered names: a
/// rendered spelling is not an exact target identity.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[doc(hidden)]
pub struct UsageEvidenceTargetKey {
    target_ids: Box<[DeclarationId]>,
    structured_target_fingerprint: StableDigest,
}

impl UsageEvidenceTargetKey {
    #[doc(hidden)]
    /// Build a canonical target key from the exact declarations in a target
    /// group. Duplicate declarations are removed because `TargetSpec` stores
    /// its target group as a set.
    pub fn from_targets(targets: &[CodeUnit], structured_target_fingerprint: StableDigest) -> Self {
        Self::from_target_ids(
            targets.iter().map(CodeUnit::declaration_id),
            structured_target_fingerprint,
        )
    }

    fn from_target_ids(
        target_ids: impl IntoIterator<Item = DeclarationId>,
        structured_target_fingerprint: StableDigest,
    ) -> Self {
        let mut target_ids = target_ids.into_iter().collect::<Vec<_>>();
        assert!(!target_ids.is_empty(), "target key must not be empty");
        target_ids.sort_unstable();
        target_ids.dedup();
        Self {
            target_ids: target_ids.into_boxed_slice(),
            structured_target_fingerprint,
        }
    }

    /// Build a target key when the caller has already computed declaration
    /// identities. This is useful at integration boundaries that retain only
    /// canonical IDs after resolver preparation.
    #[cfg(test)]
    pub(crate) fn from_declaration_ids(
        target_ids: impl IntoIterator<Item = DeclarationId>,
        structured_target_fingerprint: StableDigest,
    ) -> Self {
        Self::from_target_ids(target_ids, structured_target_fingerprint)
    }

    fn estimated_retained_bytes(&self) -> u64 {
        size_of::<Self>() as u64
            + brokk_bifrost_core::allocation_size::allocation_size(std::mem::size_of_val(
                self.target_ids.as_ref(),
            )) as u64
            + self
                .target_ids
                .iter()
                .map(|id| {
                    brokk_bifrost_core::allocation_size::allocation_size(id.as_str().len()) as u64
                })
                .sum::<u64>()
    }
}

/// The complete validity identity for one immutable file scan.
///
/// `resolution_policy_fingerprint` is mandatory. The caller must include the
/// exact active model/semantic-pack producer identity and any resolver policy
/// that can affect the language's answer. If it cannot attest that identity, it must
/// bypass this cache rather than inventing a weaker key.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[doc(hidden)]
pub struct UsageEvidenceCacheKey {
    representation_version: u32,
    domain: UsageEvidenceDomain,
    language: Language,
    workspace_content: WorkspaceContentIdentity,
    file: ProjectFile,
    target: UsageEvidenceTargetKey,
    semantic_model_identity: UsageEvidenceSemanticModelIdentity,
    resolution_policy_fingerprint: StableDigest,
}

impl UsageEvidenceCacheKey {
    #[doc(hidden)]
    pub fn new(
        language: Language,
        workspace_content: WorkspaceContentIdentity,
        file: ProjectFile,
        target: UsageEvidenceTargetKey,
        semantic_model_identity: UsageEvidenceSemanticModelIdentity,
        resolution_policy_fingerprint: StableDigest,
    ) -> Self {
        assert_eq!(
            file.language(),
            language,
            "usage evidence keys must name a source file of their language"
        );
        Self {
            representation_version: USAGE_EVIDENCE_REPRESENTATION_VERSION,
            domain: UsageEvidenceDomain::ExactSemanticScan,
            language,
            workspace_content,
            file,
            target,
            semantic_model_identity,
            resolution_policy_fingerprint,
        }
    }

    fn estimated_retained_bytes(&self) -> u64 {
        (size_of::<Self>() as u64)
            .saturating_add(self.file.retained_bytes() as u64)
            .saturating_add(self.target.estimated_retained_bytes())
    }
}

impl RetainedBytes for UsageEvidenceCacheKey {
    fn retained_bytes(&self) -> usize {
        self.estimated_retained_bytes().min(usize::MAX as u64) as usize
    }
}

/// Immutable, uncapped semantic evidence for one file and target set.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct FileUsageEvidence {
    #[doc(hidden)]
    pub hits: BTreeSet<UsageHit>,
    #[doc(hidden)]
    pub unproven_hits: BTreeSet<UsageHit>,
    #[doc(hidden)]
    pub raw_match_count: usize,
}

impl FileUsageEvidence {
    #[doc(hidden)]
    pub fn new(
        hits: BTreeSet<UsageHit>,
        unproven_hits: BTreeSet<UsageHit>,
        raw_match_count: usize,
    ) -> Self {
        Self {
            hits,
            unproven_hits,
            raw_match_count,
        }
    }

    fn estimated_retained_bytes(&self) -> u64 {
        (size_of::<Self>() as u64)
            .saturating_add(retained_hit_set_bytes(&self.hits))
            .saturating_add(retained_hit_set_bytes(&self.unproven_hits))
    }
}

impl RetainedBytes for FileUsageEvidence {
    fn retained_bytes(&self) -> usize {
        self.estimated_retained_bytes().min(usize::MAX as u64) as usize
    }
}

fn retained_hit_set_bytes(hits: &BTreeSet<UsageHit>) -> u64 {
    use brokk_bifrost_core::allocation_size::allocation_size;
    use brokk_bifrost_store_api::cache_budget::RetainedHeap;
    let mut heap = RetainedHeap::allocated();
    heap.add(size_of::<BTreeSet<UsageHit>>());
    heap.btree_set(hits);
    for hit in hits {
        heap.add(hit.file.allocated_heap_bytes());
        heap.add(retained_code_unit_bytes(&hit.enclosing) as usize - size_of::<CodeUnit>());
        heap.add(allocation_size(hit.snippet.capacity()));
        heap.add(
            hit.reason_kind
                .as_ref()
                .map_or(0, |s| allocation_size(s.capacity())),
        );
    }
    heap.total() as u64
}

fn retained_code_unit_bytes(unit: &CodeUnit) -> u64 {
    unit.allocated_bytes() as u64
}

/// Typed reason a file could not produce complete exact evidence.
///
/// These values are intentionally not retained. A failed, cancelled, or
/// incomplete leader must leave no ready value for followers to mistake for a
/// complete zero-hit scan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub enum UsageEvidenceOmission {
    SourceRead,
    Parse,
    StoreProvider,
    /// The query observed a store failure while this file was built. The
    /// failure belongs to the query, not to this file's source.
    QueryStoreError,
    ClassRange,
    RelationalFrontier,
    UnavailableCapability,
    Failed,
}

#[doc(hidden)]
pub enum UsageEvidenceBuildOutcome {
    Complete(FileUsageEvidence),
    Omitted(UsageEvidenceOmission),
    Cancelled,
}

#[doc(hidden)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UsageEvidenceCacheLifecycle {
    Hit,
    Built,
    UncachedOverBudget,
}

#[doc(hidden)]
pub enum UsageEvidenceCacheAcquisition {
    Ready {
        evidence: Arc<Accounted<ReplayableQueryCacheValue<FileUsageEvidence>>>,
        lifecycle: UsageEvidenceCacheLifecycle,
        wait: CompleteValueWait,
    },
    Omitted(UsageEvidenceOmission),
    Cancelled,
    Stale,
}

#[doc(hidden)]
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UsageEvidenceCacheStats {
    pub hits: u64,
    pub builds: u64,
    pub uncached_over_budget: u64,
    pub omitted: u64,
    pub cancelled: u64,
    pub stale: u64,
}

#[derive(Default)]
struct AtomicUsageEvidenceCacheStats {
    hits: AtomicU64,
    builds: AtomicU64,
    uncached_over_budget: AtomicU64,
    omitted: AtomicU64,
    cancelled: AtomicU64,
    stale: AtomicU64,
}

#[cfg(any(test, feature = "test-support"))]
impl AtomicUsageEvidenceCacheStats {
    fn snapshot(&self) -> UsageEvidenceCacheStats {
        UsageEvidenceCacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            builds: self.builds.load(Ordering::Relaxed),
            uncached_over_budget: self.uncached_over_budget.load(Ordering::Relaxed),
            omitted: self.omitted.load(Ordering::Relaxed),
            cancelled: self.cancelled.load(Ordering::Relaxed),
            stale: self.stale.load(Ordering::Relaxed),
        }
    }

    fn reset(&self) {
        self.hits.store(0, Ordering::Relaxed);
        self.builds.store(0, Ordering::Relaxed);
        self.uncached_over_budget.store(0, Ordering::Relaxed);
        self.omitted.store(0, Ordering::Relaxed);
        self.cancelled.store(0, Ordering::Relaxed);
        self.stale.store(0, Ordering::Relaxed);
    }
}

type UsageEvidenceValues = BudgetedValueCache<
    UsageEvidenceCacheKey,
    SharedAllocation<Accounted<ReplayableQueryCacheValue<FileUsageEvidence>>>,
>;

impl RetainedBytes for ReplayableQueryCacheValue<FileUsageEvidence> {
    fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            + self
                .value()
                .retained_bytes()
                .saturating_sub(size_of::<FileUsageEvidence>())
            + self.allocated_receipt_bytes()
    }
}

#[doc(hidden)]
/// Snapshot-owned complete usage evidence with cancellation-aware single-flight.
pub struct SnapshotUsageEvidenceCache {
    budget: RetentionBudget,
    values: crate::analyzer::workspace_authority::WorkspaceAuthorityMemo<UsageEvidenceValues>,
    stats: AtomicUsageEvidenceCacheStats,
}

impl SnapshotUsageEvidenceCache {
    pub(crate) fn new(budget: &RetentionBudget) -> Self {
        Self {
            budget: budget.clone(),
            values: crate::analyzer::workspace_authority::WorkspaceAuthorityMemo::new(
                crate::analyzer::WorkspaceFactFamily::JavaUsageEvidence,
                BudgetedValueCache::new(budget.region("analysis.java_usage_evidence", None)),
            ),
            stats: AtomicUsageEvidenceCacheStats::default(),
        }
    }

    #[doc(hidden)]
    /// Acquire exact evidence or build it once for all same-key followers.
    ///
    /// `content_is_current` must compare the captured whole-JVM content
    /// identity with the live analyzer immediately before publication. The
    /// closure must return `Complete` only after all semantic work is complete;
    /// omitted and cancelled outcomes are deliberately uncached.
    pub fn acquire(
        &self,
        analyzer: &dyn crate::analyzer::IAnalyzer,
        key: UsageEvidenceCacheKey,
        cancellation: &CancellationToken,
        build: impl FnOnce() -> UsageEvidenceBuildOutcome,
        content_is_current: impl Fn() -> bool,
    ) -> UsageEvidenceCacheAcquisition {
        let languages = analyzer.languages().into_iter().collect::<Vec<_>>();
        let (result, stopped) =
            crate::analyzer::i_analyzer::capture_provider_stop_during(analyzer, || {
                self.values.read(
                    &crate::analyzer::workspace_authority::memo_attribution(analyzer),
                    |values| {
                        self.acquire_value(
                            values,
                            analyzer,
                            key,
                            cancellation,
                            build,
                            content_is_current,
                        )
                    },
                    |_| crate::analyzer::workspace_authority::AuthorityInputs::SourceOf(&languages),
                )
            });
        if stopped {
            UsageEvidenceCacheAcquisition::Omitted(UsageEvidenceOmission::Failed)
        } else {
            result
        }
    }

    fn acquire_value(
        &self,
        values: &UsageEvidenceValues,
        analyzer: &dyn crate::analyzer::IAnalyzer,
        key: UsageEvidenceCacheKey,
        cancellation: &CancellationToken,
        build: impl FnOnce() -> UsageEvidenceBuildOutcome,
        content_is_current: impl Fn() -> bool,
    ) -> UsageEvidenceCacheAcquisition {
        let (acquisition, wait) = values.acquire(&key, cancellation);
        match acquisition {
            BudgetedValueAcquisition::Cached { value } => {
                if !content_is_current() {
                    self.stats.stale.fetch_add(1, Ordering::Relaxed);
                    UsageEvidenceCacheAcquisition::Stale
                } else {
                    self.stats.hits.fetch_add(1, Ordering::Relaxed);
                    UsageEvidenceCacheAcquisition::Ready {
                        evidence: {
                            value.arc().replay();
                            Arc::clone(value.arc())
                        },
                        lifecycle: UsageEvidenceCacheLifecycle::Hit,
                        wait,
                    }
                }
            }
            BudgetedValueAcquisition::Leader { permit } => {
                self.stats.builds.fetch_add(1, Ordering::Relaxed);
                let (attempt, stopped) =
                    crate::analyzer::i_analyzer::capture_provider_stop_during(analyzer, || {
                        capture_replayable_query_cache_value(analyzer, || Ok(build()))
                    });
                if stopped {
                    self.stats.omitted.fetch_add(1, Ordering::Relaxed);
                    return UsageEvidenceCacheAcquisition::Omitted(UsageEvidenceOmission::Failed);
                }
                let admitted = attempt.is_ok();
                let entry = attempt.unwrap_or_else(std::convert::identity);
                match entry.replay() {
                    UsageEvidenceBuildOutcome::Complete(_) => {
                        let entry = entry.map(|outcome| match outcome {
                            UsageEvidenceBuildOutcome::Complete(evidence) => evidence,
                            _ => unreachable!("complete outcome was checked"),
                        });
                        if cancellation.is_cancelled() {
                            self.stats.cancelled.fetch_add(1, Ordering::Relaxed);
                            return UsageEvidenceCacheAcquisition::Cancelled;
                        }
                        if !content_is_current() {
                            self.stats.stale.fetch_add(1, Ordering::Relaxed);
                            return UsageEvidenceCacheAcquisition::Stale;
                        }
                        let entry = Arc::new(Accounted::charged(&self.budget, entry));
                        let charged = entry.allocation_charge().is_charged();
                        let evidence = Arc::clone(&entry);
                        let retained = if admitted && charged {
                            matches!(
                                permit.publish_complete(SharedAllocation::new(Arc::clone(&entry))),
                                BudgetedValue::Retained(_)
                            )
                        } else {
                            permit.publish_request_owned(SharedAllocation::new(Arc::clone(&entry)));
                            false
                        };
                        if !retained {
                            self.stats
                                .uncached_over_budget
                                .fetch_add(1, Ordering::Relaxed);
                        }

                        if !content_is_current() {
                            self.stats.stale.fetch_add(1, Ordering::Relaxed);
                            return UsageEvidenceCacheAcquisition::Stale;
                        }
                        UsageEvidenceCacheAcquisition::Ready {
                            evidence,
                            lifecycle: if retained {
                                UsageEvidenceCacheLifecycle::Built
                            } else {
                                UsageEvidenceCacheLifecycle::UncachedOverBudget
                            },
                            wait,
                        }
                    }
                    UsageEvidenceBuildOutcome::Omitted(reason) => {
                        self.stats.omitted.fetch_add(1, Ordering::Relaxed);
                        UsageEvidenceCacheAcquisition::Omitted(*reason)
                    }
                    UsageEvidenceBuildOutcome::Cancelled => {
                        self.stats.cancelled.fetch_add(1, Ordering::Relaxed);
                        UsageEvidenceCacheAcquisition::Cancelled
                    }
                }
            }
            BudgetedValueAcquisition::Rejected => {
                self.stats.omitted.fetch_add(1, Ordering::Relaxed);
                UsageEvidenceCacheAcquisition::Omitted(UsageEvidenceOmission::Failed)
            }
            BudgetedValueAcquisition::Cancelled => {
                self.stats.cancelled.fetch_add(1, Ordering::Relaxed);
                UsageEvidenceCacheAcquisition::Cancelled
            }
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn stats_for_test(&self) -> UsageEvidenceCacheStats {
        self.stats.snapshot()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn reset_stats_for_test(&self) {
        self.stats.reset();
    }

    #[cfg(test)]
    pub(crate) fn len_for_test(&self) -> u64 {
        self.values.read(
            &crate::analyzer::workspace_authority::memo_attribution(
                &crate::analyzer::MultiAnalyzer::default(),
            ),
            |values| values.region().stats().entries as u64,
            |_| crate::analyzer::workspace_authority::AuthorityInputs::SourceOf(&[]),
        )
    }

    #[cfg(test)]
    pub(crate) fn waiting_count_for_test(&self, key: &UsageEvidenceCacheKey) -> usize {
        self.values.read(
            &crate::analyzer::workspace_authority::memo_attribution(
                &crate::analyzer::MultiAnalyzer::default(),
            ),
            |values| values.waiters_for_test(key),
            |_| crate::analyzer::workspace_authority::AuthorityInputs::SourceOf(&[]),
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Default for SnapshotUsageEvidenceCache {
    fn default() -> Self {
        Self::new(&RetentionBudget::for_tests())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::model::CodeUnitType;
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::thread;

    fn digest(seed: u64) -> StableDigest {
        StableDigest::sha256(seed.to_be_bytes())
    }

    fn key(seed: u64) -> UsageEvidenceCacheKey {
        let file = ProjectFile::new(std::env::temp_dir(), "src/Target.java");
        let target = CodeUnit::new(file.clone(), CodeUnitType::Function, "example", "target");
        UsageEvidenceCacheKey::new(
            Language::Java,
            WorkspaceContentIdentity::for_test(seed),
            file,
            UsageEvidenceTargetKey::from_targets(&[target], digest(101)),
            UsageEvidenceSemanticModelIdentity::None,
            digest(102),
        )
    }

    fn evidence(seed: u64) -> FileUsageEvidence {
        let file = ProjectFile::new(std::env::temp_dir(), format!("Evidence{seed}.java"));
        let enclosing = CodeUnit::new(file.clone(), CodeUnitType::Function, "example", "caller");
        let hit = UsageHit::new(
            file,
            1,
            seed as usize,
            seed as usize + 1,
            enclosing,
            1.0,
            "hit",
        );
        FileUsageEvidence::new(BTreeSet::from([hit]), BTreeSet::new(), 1)
    }

    fn wait_for_follower(cache: &SnapshotUsageEvidenceCache, key: &UsageEvidenceCacheKey) {
        brokk_bifrost_core::test_support::wait_for_nonzero_count(
            || cache.waiting_count_for_test(key),
            "follower did not enter single-flight wait",
        );
    }

    fn ready(
        acquisition: UsageEvidenceCacheAcquisition,
    ) -> (
        Arc<Accounted<ReplayableQueryCacheValue<FileUsageEvidence>>>,
        UsageEvidenceCacheLifecycle,
    ) {
        match acquisition {
            UsageEvidenceCacheAcquisition::Ready {
                evidence,
                lifecycle,
                ..
            } => (evidence, lifecycle),
            UsageEvidenceCacheAcquisition::Omitted(reason) => {
                panic!("unexpected omission: {reason:?}")
            }
            UsageEvidenceCacheAcquisition::Cancelled => panic!("unexpected cancellation"),
            UsageEvidenceCacheAcquisition::Stale => panic!("unexpected stale value"),
        }
    }

    #[test]
    fn provider_stopped_fill_is_never_returned_ready_or_published() {
        use crate::analyzer::{AnalyzerQueryScope, IAnalyzer, QueryReadIncomplete};
        let analyzer = crate::analyzer::MultiAnalyzer::default();
        let _scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let cache = SnapshotUsageEvidenceCache::new(&RetentionBudget::for_tests());
        let values = BudgetedValueCache::new(
            cache
                .budget
                .region("analysis.java_usage_evidence.test", None),
        );
        let cancellation = CancellationToken::default();
        let key = key(90);
        let stopped = cache.acquire_value(
            &values,
            &analyzer,
            key.clone(),
            &cancellation,
            || {
                analyzer.record_query_incomplete(QueryReadIncomplete::ProviderNotPrepared);
                UsageEvidenceBuildOutcome::Complete(evidence(1))
            },
            || true,
        );
        assert!(matches!(stopped, UsageEvidenceCacheAcquisition::Omitted(_)));
        assert_eq!(values.region().stats().entries, 0);
        let recovered = cache.acquire_value(
            &values,
            &analyzer,
            key,
            &cancellation,
            || UsageEvidenceBuildOutcome::Complete(evidence(2)),
            || true,
        );
        assert!(matches!(
            recovered,
            UsageEvidenceCacheAcquisition::Ready { .. }
        ));
    }

    #[test]
    #[hardwon("#9546: refused Java usage reads were published as reusable evidence")]
    fn refused_producer_recomputes_and_bounded_hit_replays_receipt() {
        let analyzer = crate::analyzer::MultiAnalyzer::default();
        let cache = SnapshotUsageEvidenceCache::new(&RetentionBudget::for_tests());
        let values = BudgetedValueCache::new(
            cache
                .budget
                .region("analysis.java_usage_evidence.test", None),
        );
        let cancellation = CancellationToken::default();
        let key = key(42);
        let refused = cache.acquire_value(
            &values,
            &analyzer,
            key.clone(),
            &cancellation,
            || {
                crate::analyzer::i_analyzer::record_reuse_refusal(|| true, Vec::new);
                UsageEvidenceBuildOutcome::Complete(evidence(1))
            },
            || true,
        );
        assert_eq!(
            UsageEvidenceCacheLifecycle::UncachedOverBudget,
            ready(refused).1
        );
        assert_eq!(0, values.region().stats().entries);

        let (_, built_reads) = crate::analyzer::capture_query_reads(&analyzer, || {
            ready(cache.acquire_value(
                &values,
                &analyzer,
                key.clone(),
                &cancellation,
                || {
                    crate::analyzer::i_analyzer::record_unattributed_reads(1, || true, Vec::new);
                    UsageEvidenceBuildOutcome::Complete(evidence(2))
                },
                || true,
            ))
        });
        assert!(built_reads.channels().unattributed_reads > 0);
        assert_eq!(1, values.region().stats().entries);
        assert_eq!(2, cache.stats_for_test().builds);

        let (_, hit_reads) = crate::analyzer::capture_query_reads(&analyzer, || {
            let (_, lifecycle) = ready(cache.acquire_value(
                &values,
                &analyzer,
                key,
                &cancellation,
                || panic!("bounded receipt must hit"),
                || true,
            ));
            assert_eq!(UsageEvidenceCacheLifecycle::Hit, lifecycle);
        });
        assert!(hit_reads.channels().unattributed_reads > 0);
    }

    #[test]
    #[hardwon(
        "#9546: review found retained Java usage evidence with receipts pinned against eviction"
    )]
    fn receipt_carrying_evidence_is_evicted_to_admit_new_evidence() {
        let analyzer = crate::analyzer::MultiAnalyzer::default();
        let sample = capture_replayable_query_cache_value(&analyzer, || {
            crate::analyzer::i_analyzer::record_unattributed_reads(1, || true, Vec::new);
            Ok::<_, FileUsageEvidence>(evidence(1))
        })
        .expect("bounded receipt");
        assert!(sample.retained_receipt_bytes() > 0);
        let key_bytes = key(1).retained_bytes() as u64;
        let allocation_bytes = sample.retained_bytes() as u64;
        let budget = RetentionBudget::for_test_capacity(
            allocation_bytes
                + 2 * (key_bytes
                    + brokk_bifrost_core::retention_budget::ENTRY_OVERHEAD_BYTES as u64)
                + 128,
        );
        let cache = SnapshotUsageEvidenceCache::new(&budget);
        let values =
            BudgetedValueCache::new(budget.region("analysis.java_usage_evidence.evict_test", None));
        let cancellation = CancellationToken::default();
        let build = |seed| {
            crate::analyzer::i_analyzer::record_unattributed_reads(1, || true, Vec::new);
            UsageEvidenceBuildOutcome::Complete(evidence(seed))
        };
        let first = ready(cache.acquire_value(
            &values,
            &analyzer,
            key(1),
            &cancellation,
            || build(1),
            || true,
        ));
        assert_eq!(UsageEvidenceCacheLifecycle::Built, first.1);
        drop(first);
        let second = ready(cache.acquire_value(
            &values,
            &analyzer,
            key(2),
            &cancellation,
            || build(2),
            || true,
        ));
        assert_eq!(UsageEvidenceCacheLifecycle::Built, second.1);
        drop(second);
        budget.run_pending_tasks();
        assert_eq!(1, values.region().stats().entries);
        assert_eq!(1, values.region().stats().evictions);
        assert_eq!(
            UsageEvidenceCacheLifecycle::Hit,
            ready(cache.acquire_value(
                &values,
                &analyzer,
                key(2),
                &cancellation,
                || panic!("new evidence must be retained"),
                || true,
            ))
            .1
        );
    }

    #[test]
    fn same_key_coalesces_and_hands_followers_the_same_evidence_arc() {
        let cache = Arc::new(SnapshotUsageEvidenceCache::new(
            &RetentionBudget::for_tests(),
        ));
        let cancellation = CancellationToken::default();
        let key = key(1);
        let (leader, _) = cache.values.read(
            &crate::analyzer::workspace_authority::memo_attribution(
                &crate::analyzer::MultiAnalyzer::default(),
            ),
            |values| values.acquire(&key, &cancellation),
            |_| crate::analyzer::workspace_authority::AuthorityInputs::SourceOf(&[]),
        );
        let BudgetedValueAcquisition::Leader { permit } = leader else {
            panic!("first exact key must lead")
        };

        let follower_cache = Arc::clone(&cache);
        let follower_key = key.clone();
        let follower = thread::spawn(move || {
            follower_cache.acquire(
                &crate::analyzer::MultiAnalyzer::default(),
                follower_key,
                &CancellationToken::default(),
                || panic!("follower must not build"),
                || true,
            )
        });
        wait_for_follower(&cache, &key);

        let entry = capture_replayable_query_cache_value(
            &crate::analyzer::MultiAnalyzer::default(),
            || Ok(evidence(1)),
        )
        .expect("test receipt is bounded");
        let entry = Arc::new(Accounted::charged(&cache.budget, entry));
        let built = Arc::clone(&entry);
        permit.publish_complete(SharedAllocation::new(entry));
        let (received, lifecycle) = ready(follower.join().expect("follower thread"));
        assert!(Arc::ptr_eq(&built, &received));
        assert_eq!(UsageEvidenceCacheLifecycle::Hit, lifecycle);
        assert_eq!(1, received.raw_match_count);
    }

    #[test]
    fn target_content_file_and_policy_dimensions_isolate_entries() {
        let cache = SnapshotUsageEvidenceCache::new(&RetentionBudget::for_tests());
        let cancellation = CancellationToken::default();
        let builds = AtomicUsize::new(0);
        let base = key(1);
        let keys = [
            base.clone(),
            key(2),
            UsageEvidenceCacheKey::new(
                Language::Java,
                base.workspace_content,
                ProjectFile::new(std::env::temp_dir(), "src/Other.java"),
                base.target.clone(),
                base.semantic_model_identity,
                base.resolution_policy_fingerprint,
            ),
            UsageEvidenceCacheKey::new(
                Language::Java,
                base.workspace_content,
                base.file.clone(),
                UsageEvidenceTargetKey::from_declaration_ids(
                    base.target.target_ids.iter().cloned(),
                    digest(103),
                ),
                base.semantic_model_identity,
                base.resolution_policy_fingerprint,
            ),
            UsageEvidenceCacheKey::new(
                Language::Java,
                base.workspace_content,
                base.file.clone(),
                base.target.clone(),
                UsageEvidenceSemanticModelIdentity::ActiveModelSet(digest(105)),
                digest(104),
            ),
        ];
        for (index, key) in keys.into_iter().enumerate() {
            let (_, lifecycle) = ready(cache.acquire(
                &crate::analyzer::MultiAnalyzer::default(),
                key,
                &cancellation,
                || {
                    builds.fetch_add(1, Ordering::SeqCst);
                    UsageEvidenceBuildOutcome::Complete(evidence(index as u64))
                },
                || true,
            ));
            assert_eq!(UsageEvidenceCacheLifecycle::Built, lifecycle);
        }
        assert_eq!(5, builds.load(Ordering::SeqCst));
        assert_eq!(5, cache.len_for_test());
    }

    #[test]
    fn cancelled_leader_and_omitted_value_are_never_published() {
        let cache = SnapshotUsageEvidenceCache::new(&RetentionBudget::for_tests());
        let cancellation = CancellationToken::default();
        let cancelled = cache.acquire(
            &crate::analyzer::MultiAnalyzer::default(),
            key(1),
            &cancellation,
            || UsageEvidenceBuildOutcome::Cancelled,
            || true,
        );
        assert!(matches!(
            cancelled,
            UsageEvidenceCacheAcquisition::Cancelled
        ));
        assert_eq!(0, cache.len_for_test());

        let omissions = [
            UsageEvidenceOmission::SourceRead,
            UsageEvidenceOmission::Parse,
            UsageEvidenceOmission::StoreProvider,
            UsageEvidenceOmission::QueryStoreError,
            UsageEvidenceOmission::ClassRange,
            UsageEvidenceOmission::RelationalFrontier,
            UsageEvidenceOmission::UnavailableCapability,
            UsageEvidenceOmission::Failed,
        ];
        for (index, reason) in omissions.into_iter().enumerate() {
            let omitted = cache.acquire(
                &crate::analyzer::MultiAnalyzer::default(),
                key(index as u64 + 2),
                &cancellation,
                || UsageEvidenceBuildOutcome::Omitted(reason),
                || true,
            );
            let UsageEvidenceCacheAcquisition::Omitted(actual) = omitted else {
                panic!("omission {reason:?} was not preserved")
            };
            assert_eq!(reason, actual);
            assert_eq!(0, cache.len_for_test());
        }
    }

    #[test]
    fn stale_content_does_not_publish_and_can_retry_when_current() {
        let cache = SnapshotUsageEvidenceCache::new(&RetentionBudget::for_tests());
        let cancellation = CancellationToken::default();
        let current = AtomicBool::new(false);
        let stale = cache.acquire(
            &crate::analyzer::MultiAnalyzer::default(),
            key(1),
            &cancellation,
            || UsageEvidenceBuildOutcome::Complete(evidence(1)),
            || current.load(Ordering::SeqCst),
        );
        assert!(matches!(stale, UsageEvidenceCacheAcquisition::Stale));
        assert_eq!(0, cache.len_for_test());

        current.store(true, Ordering::SeqCst);
        let (_, lifecycle) = ready(cache.acquire(
            &crate::analyzer::MultiAnalyzer::default(),
            key(1),
            &cancellation,
            || UsageEvidenceBuildOutcome::Complete(evidence(2)),
            || current.load(Ordering::SeqCst),
        ));
        assert_eq!(UsageEvidenceCacheLifecycle::Built, lifecycle);
        assert_eq!(1, cache.len_for_test());
    }

    #[test]
    fn oversized_complete_evidence_is_returned_but_not_retained() {
        let cache = SnapshotUsageEvidenceCache::new(&RetentionBudget::for_test_capacity(1));
        let cancellation = CancellationToken::default();
        let first = ready(cache.acquire(
            &crate::analyzer::MultiAnalyzer::default(),
            key(1),
            &cancellation,
            || UsageEvidenceBuildOutcome::Complete(evidence(1)),
            || true,
        ));
        assert_eq!(UsageEvidenceCacheLifecycle::UncachedOverBudget, first.1);
        assert_eq!(0, cache.len_for_test());

        let second = ready(cache.acquire(
            &crate::analyzer::MultiAnalyzer::default(),
            key(1),
            &cancellation,
            || UsageEvidenceBuildOutcome::Complete(evidence(2)),
            || true,
        ));
        assert_eq!(UsageEvidenceCacheLifecycle::UncachedOverBudget, second.1);
        assert_eq!(2, cache.stats_for_test().builds);
    }

    #[test]
    fn cancelled_follower_does_not_cancel_a_valid_leader() {
        let cache = Arc::new(SnapshotUsageEvidenceCache::new(
            &RetentionBudget::for_tests(),
        ));
        let cancellation = CancellationToken::default();
        let key = key(1);
        let (acquisition, _) = cache.values.read(
            &crate::analyzer::workspace_authority::memo_attribution(
                &crate::analyzer::MultiAnalyzer::default(),
            ),
            |values| values.acquire(&key, &cancellation),
            |_| crate::analyzer::workspace_authority::AuthorityInputs::SourceOf(&[]),
        );
        let BudgetedValueAcquisition::Leader { permit } = acquisition else {
            panic!("first exact key must lead")
        };

        let follower_cancellation = CancellationToken::default();
        let follower_cancel = follower_cancellation.clone();
        let follower_cache = Arc::clone(&cache);
        let follower_key = key.clone();
        let follower = thread::spawn(move || {
            follower_cache.acquire(
                &crate::analyzer::MultiAnalyzer::default(),
                follower_key,
                &follower_cancel,
                || panic!("cancelled follower must not build"),
                || true,
            )
        });
        wait_for_follower(&cache, &key);
        follower_cancellation.cancel();
        assert!(matches!(
            follower.join().expect("cancelled follower thread"),
            UsageEvidenceCacheAcquisition::Cancelled
        ));

        let entry = capture_replayable_query_cache_value(
            &crate::analyzer::MultiAnalyzer::default(),
            || Ok(evidence(1)),
        )
        .expect("test receipt is bounded");
        let entry = Arc::new(Accounted::charged(&cache.budget, entry));
        let built = Arc::clone(&entry);
        permit.publish_complete(SharedAllocation::new(entry));
        let (received, lifecycle) = ready(cache.acquire(
            &crate::analyzer::MultiAnalyzer::default(),
            key,
            &cancellation,
            || panic!("published leader must be ready"),
            || true,
        ));
        assert!(Arc::ptr_eq(&built, &received));
        assert_eq!(UsageEvidenceCacheLifecycle::Hit, lifecycle);
    }

    #[test]
    fn carried_snapshot_cache_reuses_content_keyed_evidence() {
        let caches = crate::analyzer::AnalyzerSnapshotCaches::new(1024 * 1024);
        let key = key(1);
        let cancellation = CancellationToken::default();
        let (_, lifecycle) = ready(caches.usage_evidence().acquire(
            &crate::analyzer::MultiAnalyzer::default(),
            key.clone(),
            &cancellation,
            || UsageEvidenceBuildOutcome::Complete(evidence(1)),
            || true,
        ));
        assert_eq!(UsageEvidenceCacheLifecycle::Built, lifecycle);

        let carried = caches.carry_content_keyed_values_forward();
        let (reused, lifecycle) = ready(carried.usage_evidence().acquire(
            &crate::analyzer::MultiAnalyzer::default(),
            key,
            &cancellation,
            || panic!("carried cache must hit"),
            || true,
        ));
        assert_eq!(UsageEvidenceCacheLifecycle::Hit, lifecycle);
        assert_eq!(1, reused.raw_match_count);
    }
}
