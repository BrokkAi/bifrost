//! Snapshot-owned complete usage-ranking graphs.

use super::workspace_graph::{UsageEcosystem, WorkspaceUsageRankingGraph};
use crate::analyzer::complete_value_cache::CompleteValueWait;
use crate::analyzer::content_identity::WorkspaceContentIdentity;
use crate::analyzer::invalidation::{
    ArtifactVerdict, ArtifactVerdictLog, DerivedArtifactId, DerivedArtifactKind,
    InvalidationReason, RetentionReason,
};
use crate::analyzer::semantic::ids::StableDigest;
use crate::cancellation::CancellationToken;
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::budgeted_value_cache::{BudgetedValueAcquisition, BudgetedValueCache};
use brokk_bifrost_core::retention_budget::{
    Accounted, BudgetedValue, RetainedBytes, RetentionBudget, SelfCharged, SharedAllocation,
};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub enum WorkspaceUsageGraphKind {
    File,
    Exact,
}

/// The implementation that produced an exact graph.
///
/// Producer identity is part of the cache key even when two implementations
/// target the same semantics. This prevents a selected-canonical comparison
/// from accidentally measuring a production cache hit, and prevents the
/// production path from consuming an experimental graph before cutover.
///
/// `Production` is whatever the language registry routes today, which is a
/// mixture: Rust answers from the native engine and the other ten families
/// from their legacy passes. The variant used to be spelled `Incumbent`, which
/// stopped being true of the graph it labels at the Rust flip. What separates
/// two production generations is not this label but the graph-authority digest
/// the key folds, so the label only has to separate production from the
/// comparison harness.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub enum WorkspaceUsageGraphProducer {
    Production,
    #[cfg(any(test, feature = "test-support"))]
    SelectedCanonical,
}

/// The identity of one complete usage-ranking graph.
///
/// `ecosystems` names what the graph spans and `workspace_content` is the
/// content identity of exactly the languages in those ecosystems (#2449). The
/// pairing is the point: a JVM graph is keyed by JVM content, so editing a
/// Python file cannot retire it. Before this the last field was the process's
/// whole source-generation vector, which moved for every language at once.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct WorkspaceUsageGraphCacheKey {
    /// Which implementation the registry routes each language's graph to.
    ///
    /// A derived-artifact id reaches persistence as a recorded read key, so a
    /// unit that depended on a pre-flip graph must not verify against a
    /// post-flip one built from identical bytes. Folding the live authority is
    /// what says so, and it needs no bump when the next language flips.
    graph_authority: StableDigest,
    producer: WorkspaceUsageGraphProducer,
    kind: WorkspaceUsageGraphKind,
    ecosystems: Box<[UsageEcosystem]>,
    workspace_content: WorkspaceContentIdentity,
    /// The process's analyzer input epoch when the key was made. It splits
    /// the in-memory cache after an in-place input change (#14817): a lookup
    /// made after the change uses a new key and cannot hit an older graph. A
    /// request that began before the change may still finish with the graph
    /// its key named, as any in-flight operation does; the epoch is
    /// process-wide, so failing that request would let one workspace's
    /// publication cancel another's work. It is left out of
    /// [`Self::artifact`]: the artifact id reaches persisted read keys, and a
    /// process-local value there would make every reopen miss.
    input_epoch: u64,
}

impl WorkspaceUsageGraphCacheKey {
    const ARTIFACT_DOMAIN: &[u8] = b"bifrost-workspace-usage-graph-key:v1";

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn new(
        kind: WorkspaceUsageGraphKind,
        ecosystems: impl IntoIterator<Item = UsageEcosystem>,
        workspace_content: WorkspaceContentIdentity,
    ) -> Self {
        Self::new_with_producer(
            WorkspaceUsageGraphProducer::Production,
            kind,
            ecosystems,
            workspace_content,
        )
    }

    #[doc(hidden)]
    pub fn new_with_producer(
        producer: WorkspaceUsageGraphProducer,
        kind: WorkspaceUsageGraphKind,
        ecosystems: impl IntoIterator<Item = UsageEcosystem>,
        workspace_content: WorkspaceContentIdentity,
    ) -> Self {
        Self {
            graph_authority: crate::analyzer::languages::graph_authority_digest(),
            producer,
            kind,
            ecosystems: ecosystems.into_iter().collect(),
            workspace_content,
            input_epoch: brokk_bifrost_core::analyzer::project::analyzer_input_epoch(),
        }
    }

    fn artifact(&self) -> DerivedArtifactId {
        let mut hasher = CanonicalHasher::new(Self::ARTIFACT_DOMAIN);
        hasher.field("graph_authority", self.graph_authority.as_bytes());
        hasher.field(
            "producer",
            match self.producer {
                WorkspaceUsageGraphProducer::Production => b"production".as_slice(),
                #[cfg(any(test, feature = "test-support"))]
                WorkspaceUsageGraphProducer::SelectedCanonical => {
                    b"selected-java-canonical".as_slice()
                }
            },
        );
        hasher.field(
            "kind",
            match self.kind {
                WorkspaceUsageGraphKind::File => b"file".as_slice(),
                WorkspaceUsageGraphKind::Exact => b"exact".as_slice(),
            },
        );
        hasher.sequence("ecosystems", &self.ecosystems, |hasher, ecosystem| {
            hasher.value(ecosystem.as_str().as_bytes());
        });
        hasher.field("content", self.workspace_content.digest().as_bytes());
        DerivedArtifactId::new(
            DerivedArtifactKind::WorkspaceUsageGraph,
            StableDigest::from_array(hasher.finish()),
        )
    }

    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>().saturating_add(
            brokk_bifrost_core::allocation_size::allocation_size(
                self.ecosystems
                    .len()
                    .saturating_mul(std::mem::size_of::<UsageEcosystem>()),
            ),
        )
    }
}

impl RetainedBytes for WorkspaceUsageGraphCacheKey {
    fn retained_bytes(&self) -> usize {
        WorkspaceUsageGraphCacheKey::retained_bytes(self)
    }
}

impl RetainedBytes for WorkspaceUsageRankingGraph {
    fn retained_bytes(&self) -> usize {
        WorkspaceUsageRankingGraph::retained_bytes(self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum WorkspaceUsageGraphCacheLifecycle {
    Hit,
    Built,
    UncachedOverBudget,
    Uncached,
}

#[doc(hidden)]
pub enum WorkspaceUsageGraphCacheBuildOutcome {
    Complete(WorkspaceUsageRankingGraph),
    Incomplete(WorkspaceUsageRankingGraph),
    Cancelled,
    // Analysis and its consumers can enable test-support independently. Keep
    // the shared outcome shape stable across those feature combinations.
    Stale,
}

#[doc(hidden)]
pub enum WorkspaceUsageGraphCacheAcquisition {
    Ready {
        graph: Arc<Accounted<WorkspaceUsageRankingGraph>>,
        lifecycle: WorkspaceUsageGraphCacheLifecycle,
        wait: CompleteValueWait,
    },
    /// Useful partial evidence that is deliberately not published to the
    /// complete-value cache.
    Incomplete(Arc<Accounted<WorkspaceUsageRankingGraph>>),
    Cancelled,
    Stale,
}

fn finish_graph(
    graph: Arc<Accounted<WorkspaceUsageRankingGraph>>,
    lifecycle: Option<WorkspaceUsageGraphCacheLifecycle>,
    wait: CompleteValueWait,
    cancellation: &CancellationToken,
    content_is_current: &impl Fn() -> bool,
) -> WorkspaceUsageGraphCacheAcquisition {
    if !content_is_current() {
        return WorkspaceUsageGraphCacheAcquisition::Stale;
    }
    if cancellation.is_cancelled() {
        return WorkspaceUsageGraphCacheAcquisition::Cancelled;
    }
    if let Some(completion) = &graph.completion {
        completion.replay_stable();
    }
    match lifecycle {
        Some(lifecycle) => WorkspaceUsageGraphCacheAcquisition::Ready {
            graph,
            lifecycle,
            wait,
        },
        None => WorkspaceUsageGraphCacheAcquisition::Incomplete(graph),
    }
}

fn capture_graph_attempt<E>(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    build: impl FnOnce() -> Result<WorkspaceUsageGraphCacheBuildOutcome, E>,
) -> (
    Result<WorkspaceUsageGraphCacheBuildOutcome, E>,
    crate::analyzer::common::QueryCacheBuildReceipt,
) {
    let boundary =
        crate::analyzer::AnalyzerQueryScope::capturing_candidate_classification(analyzer);
    crate::analyzer::common::capture_query_cache_build(analyzer, || {
        // Include stable effects produced while registering the outer boundary.
        for cause in boundary.captured_causes() {
            if !cause.reason().is_execution_dependent() {
                crate::analyzer::i_analyzer::replay_captured_cause(&cause);
            }
        }
        let result = build();
        if let Ok(
            WorkspaceUsageGraphCacheBuildOutcome::Complete(graph)
            | WorkspaceUsageGraphCacheBuildOutcome::Incomplete(graph),
        ) = &result
            && let Some(reason) = graph
                .completeness
                .partial_files
                .iter()
                .map(crate::analyzer::i_analyzer::declaration_inventory_gap)
                .min_by_key(|reason| reason.answer_order_key())
            && !boundary.captured_read_incompleteness().contains(&reason)
        {
            analyzer.record_query_incomplete(reason);
        }
        result
    })
}

/// Build one uncached graph with the same completion staging as cache fills.
#[doc(hidden)]
pub fn acquire_uncached_graph_fallible<E>(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    kind: WorkspaceUsageGraphKind,
    cancellation: &CancellationToken,
    build: impl FnOnce() -> Result<WorkspaceUsageGraphCacheBuildOutcome, E>,
    content_is_current: impl Fn() -> bool,
) -> Result<WorkspaceUsageGraphCacheAcquisition, E> {
    let (result, receipt) = if kind == WorkspaceUsageGraphKind::Exact {
        capture_graph_attempt(analyzer, build)
    } else {
        crate::analyzer::common::capture_query_cache_build(analyzer, build)
    };
    if cancellation.is_cancelled() {
        return Ok(WorkspaceUsageGraphCacheAcquisition::Cancelled);
    }
    let (mut graph, lifecycle) = match result? {
        WorkspaceUsageGraphCacheBuildOutcome::Complete(graph) => {
            (graph, Some(WorkspaceUsageGraphCacheLifecycle::Uncached))
        }
        WorkspaceUsageGraphCacheBuildOutcome::Incomplete(graph) => (graph, None),
        WorkspaceUsageGraphCacheBuildOutcome::Cancelled => {
            return Ok(WorkspaceUsageGraphCacheAcquisition::Cancelled);
        }
        WorkspaceUsageGraphCacheBuildOutcome::Stale => {
            return Ok(WorkspaceUsageGraphCacheAcquisition::Stale);
        }
    };
    if kind == WorkspaceUsageGraphKind::Exact {
        graph.completion = Some(receipt.into_completion_receipt());
    }
    Ok(finish_graph(
        Arc::new(Accounted::uncharged(graph)),
        lifecycle,
        CompleteValueWait::default(),
        cancellation,
        &content_is_current,
    ))
}

/// Snapshot-owned complete usage graphs, keyed by the content they were built
/// from.
///
/// The cache survives an analyzer update: an update carries it forward and an
/// ecosystem whose content did not move still answers from it.
#[doc(hidden)]
pub struct SnapshotWorkspaceUsageGraphCache {
    budget: RetentionBudget,
    values: crate::analyzer::workspace_authority::WorkspaceAuthorityMemo<
        BudgetedValueCache<
            WorkspaceUsageGraphCacheKey,
            SharedAllocation<Accounted<WorkspaceUsageRankingGraph>>,
        >,
    >,
    #[doc(hidden)]
    pub verdicts: ArtifactVerdictLog,
}

impl SnapshotWorkspaceUsageGraphCache {
    pub(crate) fn new(budget: &RetentionBudget) -> Self {
        Self {
            budget: budget.clone(),
            values: crate::analyzer::workspace_authority::WorkspaceAuthorityMemo::new(
                crate::analyzer::WorkspaceFactFamily::WorkspaceUsageGraph,
                BudgetedValueCache::new(budget.region("analysis.workspace_usage_graph", None)),
            ),
            verdicts: ArtifactVerdictLog::default(),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn with_test_capacity(capacity: u64) -> Self {
        Self::new(&RetentionBudget::for_test_capacity(capacity))
    }

    #[doc(hidden)]
    pub fn verdicts(&self) -> &ArtifactVerdictLog {
        &self.verdicts
    }

    #[doc(hidden)]
    pub fn record_missing_content_identity_with_producer(
        &self,
        producer: WorkspaceUsageGraphProducer,
        kind: WorkspaceUsageGraphKind,
        ecosystems: impl IntoIterator<Item = UsageEcosystem>,
    ) {
        let key = WorkspaceUsageGraphCacheKey::new_with_producer(
            producer,
            kind,
            ecosystems,
            WorkspaceContentIdentity::unattested(),
        );
        self.verdicts.record(ArtifactVerdict::Invalidated(
            InvalidationReason::ContentIdentityEvidenceMissing {
                artifact: key.artifact(),
            },
        ));
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn acquire(
        &self,
        analyzer: &dyn crate::analyzer::IAnalyzer,
        key: WorkspaceUsageGraphCacheKey,
        cancellation: &CancellationToken,
        build: impl FnOnce() -> WorkspaceUsageGraphCacheBuildOutcome,
        content_is_current: impl Fn() -> bool,
    ) -> WorkspaceUsageGraphCacheAcquisition {
        match self.acquire_fallible(
            analyzer,
            key,
            cancellation,
            || Ok::<_, std::convert::Infallible>(build()),
            content_is_current,
        ) {
            Ok(acquisition) => acquisition,
            Err(unreachable) => match unreachable {},
        }
    }

    #[doc(hidden)]
    pub fn acquire_fallible<E>(
        &self,
        analyzer: &dyn crate::analyzer::IAnalyzer,
        key: WorkspaceUsageGraphCacheKey,
        cancellation: &CancellationToken,
        build: impl FnOnce() -> Result<WorkspaceUsageGraphCacheBuildOutcome, E>,
        content_is_current: impl Fn() -> bool,
    ) -> Result<WorkspaceUsageGraphCacheAcquisition, E> {
        let languages = analyzer
            .languages()
            .into_iter()
            .filter(|language| key.ecosystems.contains(&UsageEcosystem::of(*language)))
            .collect::<Vec<_>>();
        self.values.read(
            &crate::analyzer::workspace_authority::memo_attribution(analyzer),
            |values| {
                self.acquire_value(
                    analyzer,
                    values,
                    key,
                    cancellation,
                    build,
                    content_is_current,
                )
            },
            |_| crate::analyzer::workspace_authority::AuthorityInputs::SourceOf(&languages),
        )
    }

    fn acquire_value<E>(
        &self,
        analyzer: &dyn crate::analyzer::IAnalyzer,
        values: &BudgetedValueCache<
            WorkspaceUsageGraphCacheKey,
            SharedAllocation<Accounted<WorkspaceUsageRankingGraph>>,
        >,
        key: WorkspaceUsageGraphCacheKey,
        cancellation: &CancellationToken,
        build: impl FnOnce() -> Result<WorkspaceUsageGraphCacheBuildOutcome, E>,
        content_is_current: impl Fn() -> bool,
    ) -> Result<WorkspaceUsageGraphCacheAcquisition, E> {
        if cancellation.is_cancelled() {
            return Ok(WorkspaceUsageGraphCacheAcquisition::Cancelled);
        }
        let (acquisition, wait) = values.acquire(&key, cancellation);
        Ok(match acquisition {
            BudgetedValueAcquisition::Cached { value } => {
                if content_is_current() {
                    if cancellation.is_cancelled() {
                        return Ok(WorkspaceUsageGraphCacheAcquisition::Cancelled);
                    }
                    self.verdicts.record(ArtifactVerdict::Retained(
                        RetentionReason::InputsUnchanged {
                            artifact: key.artifact(),
                        },
                    ));
                    finish_graph(
                        Arc::clone(value.arc()),
                        Some(WorkspaceUsageGraphCacheLifecycle::Hit),
                        wait,
                        cancellation,
                        &content_is_current,
                    )
                } else {
                    WorkspaceUsageGraphCacheAcquisition::Stale
                }
            }
            BudgetedValueAcquisition::Leader { permit } => {
                self.verdicts.record(ArtifactVerdict::Invalidated(
                    InvalidationReason::NoRetainedArtifact {
                        artifact: key.artifact(),
                    },
                ));
                let (build_result, receipt) = if key.kind == WorkspaceUsageGraphKind::Exact {
                    capture_graph_attempt(analyzer, build)
                } else {
                    crate::analyzer::common::capture_query_cache_build(analyzer, build)
                };
                if cancellation.is_cancelled() {
                    return Ok(WorkspaceUsageGraphCacheAcquisition::Cancelled);
                }
                let build_outcome = build_result?;
                match build_outcome {
                    WorkspaceUsageGraphCacheBuildOutcome::Complete(mut graph) => {
                        if cancellation.is_cancelled() {
                            return Ok(WorkspaceUsageGraphCacheAcquisition::Cancelled);
                        }
                        if !content_is_current() {
                            return Ok(WorkspaceUsageGraphCacheAcquisition::Stale);
                        }
                        if key.kind == WorkspaceUsageGraphKind::Exact
                            && !receipt.admits_workspace_graph(&graph.completeness)
                        {
                            if cancellation.is_cancelled() {
                                return Ok(WorkspaceUsageGraphCacheAcquisition::Cancelled);
                            }
                            graph.completion = Some(receipt.into_completion_receipt());
                            let graph = Arc::new(Accounted::uncharged(graph));
                            drop(permit);
                            return Ok(finish_graph(
                                graph,
                                Some(WorkspaceUsageGraphCacheLifecycle::Uncached),
                                wait,
                                cancellation,
                                &content_is_current,
                            ));
                        }
                        if key.kind == WorkspaceUsageGraphKind::Exact {
                            graph.completion = Some(receipt.into_completion_receipt());
                        }
                        let graph = Arc::new(Accounted::charged(&self.budget, graph));
                        let charged = graph.allocation_charge().is_charged();
                        let retained = if charged {
                            matches!(
                                permit.publish_complete(SharedAllocation::new(Arc::clone(&graph))),
                                BudgetedValue::Retained(_)
                            )
                        } else {
                            permit.publish_request_owned(SharedAllocation::new(Arc::clone(&graph)));
                            false
                        };
                        finish_graph(
                            graph,
                            Some(if retained {
                                WorkspaceUsageGraphCacheLifecycle::Built
                            } else {
                                WorkspaceUsageGraphCacheLifecycle::UncachedOverBudget
                            }),
                            wait,
                            cancellation,
                            &content_is_current,
                        )
                    }
                    WorkspaceUsageGraphCacheBuildOutcome::Incomplete(mut graph) => {
                        if key.kind == WorkspaceUsageGraphKind::Exact {
                            graph.completion = Some(receipt.into_completion_receipt());
                        }
                        drop(permit);
                        finish_graph(
                            Arc::new(Accounted::uncharged(graph)),
                            None,
                            wait,
                            cancellation,
                            &content_is_current,
                        )
                    }
                    WorkspaceUsageGraphCacheBuildOutcome::Cancelled => {
                        WorkspaceUsageGraphCacheAcquisition::Cancelled
                    }
                    WorkspaceUsageGraphCacheBuildOutcome::Stale => {
                        WorkspaceUsageGraphCacheAcquisition::Stale
                    }
                }
            }
            BudgetedValueAcquisition::Cancelled => WorkspaceUsageGraphCacheAcquisition::Cancelled,
            BudgetedValueAcquisition::Rejected => WorkspaceUsageGraphCacheAcquisition::Stale,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn len_for_test(&self) -> u64 {
        self.values.read(
            &crate::analyzer::workspace_authority::memo_attribution(
                &crate::analyzer::MultiAnalyzer::default(),
            ),
            |values| values.region().stats().entries as u64,
            |_| crate::analyzer::workspace_authority::AuthorityInputs::SourceOf(&[]),
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn waiting_count_for_test(&self, key: &WorkspaceUsageGraphCacheKey) -> usize {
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
impl Default for SnapshotWorkspaceUsageGraphCache {
    fn default() -> Self {
        Self::new(&RetentionBudget::for_tests())
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn ready_graph(
    acquisition: WorkspaceUsageGraphCacheAcquisition,
) -> (
    Arc<Accounted<WorkspaceUsageRankingGraph>>,
    WorkspaceUsageGraphCacheLifecycle,
) {
    match acquisition {
        WorkspaceUsageGraphCacheAcquisition::Ready {
            graph, lifecycle, ..
        } => (graph, lifecycle),
        WorkspaceUsageGraphCacheAcquisition::Incomplete(_) => {
            panic!("complete test graph unexpectedly incomplete")
        }
        WorkspaceUsageGraphCacheAcquisition::Cancelled => panic!("unexpected cancellation"),
        WorkspaceUsageGraphCacheAcquisition::Stale => panic!("unexpected stale result"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::{AnalyzerQueryScope, MultiAnalyzer};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21964: graph completion staging must forward registration failures"
    )]
    fn graph_attempt_forwards_registration_store_failure() {
        let parent = MultiAnalyzer::default();
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&parent);
        let mut failing = MultiAnalyzer::default();
        failing.set_update_failure(crate::analyzer::store::StoreError::new(
            "registration failure",
        ));
        let (outcome, receipt) = capture_graph_attempt(&failing, || {
            Ok::<_, std::convert::Infallible>(WorkspaceUsageGraphCacheBuildOutcome::Stale)
        });
        assert!(matches!(
            outcome.unwrap(),
            WorkspaceUsageGraphCacheBuildOutcome::Stale
        ));
        assert!(receipt.store_failed());
        assert!(scope.store_error().is_some());
    }
}
