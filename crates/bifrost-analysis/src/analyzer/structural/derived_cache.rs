use serde::{Serialize, Serializer};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::mem::size_of;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::analyzer::complete_value_cache::CompleteValueWait;
use brokk_bifrost_core::budgeted_value_cache::{BudgetedValueAcquisition, BudgetedValueCache};
use brokk_bifrost_core::retention_budget::{RetainedBytes, RetentionBudget, SharedAllocation};

use crate::analyzer::content_identity::WorkspaceContentIdentity;
use crate::analyzer::invalidation::{
    ArtifactVerdict, ArtifactVerdictLog, DerivedArtifactId, DerivedArtifactKind,
    InvalidationReason, RetentionReason,
};

use crate::analyzer::read_ledger::ReadKey;
use crate::analyzer::reuse_verdict::{CarriesReuseVerdict, ExecutionCause, ReuseVerdict};
use crate::analyzer::semantic::ids::StableDigest;
use crate::analyzer::workspace_authority::{ReplayingMemo, ReplayingMemoEntry, memo_attribution};
use crate::analyzer::{IAnalyzer, Language, ProjectFile};
use brokk_bifrost_core::analyzer::memo_attribution::ReplayedMemoValue;
use brokk_bifrost_store_api::cache_budget::RetainedHeap;
use brokk_bifrost_store_api::cache_budget::retained_read_key;

type DerivedLayerEntry = ReplayingMemoEntry<Arc<DerivedLayer>, ReadKey>;
pub type DerivedLayerHandle = ReplayedMemoValue<Arc<DerivedLayer>, ReadKey>;

use crate::cancellation::CancellationToken;
use crate::compact_graph::CompactDirectedGraph;
use crate::hash::{HashMap, HashSet};
use crate::path_utils::rel_path_string;
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::analyzer::capabilities::ImportEdgeFactsVisit;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::util::elapsed_ns;

/// The semantic family of one reusable, immutable query-execution layer.
///
/// A runtime layer owner must define its complete validity key next to its
/// materializer. See `CompleteValueCache` for the required key dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DerivedLayerKind {
    DirectImportTopology,
}

/// The plan-known shape of a reusable value requested by one physical query
/// operator.
///
/// This is deliberately not a bound cache key: physical selection has no
/// analyzer snapshot or runtime resolver configuration. The snapshot owner
/// rotates the backing complete-value cache when the live source generation
/// changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct DerivedLayerRequest {
    kind: DerivedLayerKind,
    #[serde(serialize_with = "serialize_stable_digest")]
    projection_filter_fingerprint: StableDigest,
    representation_version: u32,
}

impl DerivedLayerRequest {
    const DIRECT_IMPORT_TOPOLOGY_REPRESENTATION_VERSION: u32 = 1;
    const COMPLETE_DIRECT_IMPORT_TOPOLOGY_REQUEST: &[u8] =
        b"bifrost-derived-layer:direct-import-topology:complete:no-filter";

    /// Request the complete project-local direct import topology.
    ///
    /// Reverse import traversal needs this complete relation. Forward import
    /// traversal is frontier-dependent and therefore does not force a build,
    /// but may reuse a topology already acquired by another step or request.
    pub fn complete_direct_import_topology() -> Self {
        Self {
            kind: DerivedLayerKind::DirectImportTopology,
            projection_filter_fingerprint: StableDigest::sha256(
                Self::COMPLETE_DIRECT_IMPORT_TOPOLOGY_REQUEST,
            ),
            representation_version: Self::DIRECT_IMPORT_TOPOLOGY_REPRESENTATION_VERSION,
        }
    }
}

fn serialize_stable_digest<S>(digest: &StableDigest, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(&digest.to_string())
}

/// One complete immutable derived representation retained by an analyzer
/// snapshot. Variants must retain enough support metadata to avoid turning an
/// unsupported or partial relation into exact-looking edges.
#[derive(Debug)]
pub enum DerivedLayer {
    DirectImportTopology(DirectImportTopology),
}

impl DerivedLayer {
    pub fn direct_import_topology(&self) -> &DirectImportTopology {
        match self {
            Self::DirectImportTopology(topology) => topology,
        }
    }

    /// Raw: compared with `construction_limit_bytes`, unchanged until the R follow-up.
    fn retained_bytes(&self) -> u64 {
        match self {
            Self::DirectImportTopology(topology) => topology.retained_bytes(),
        }
    }

    /// Allocated: the region charge.
    fn allocated_bytes(&self) -> u64 {
        match self {
            Self::DirectImportTopology(topology) => topology.allocated_bytes(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DerivedLayerBuildMetrics {
    pub resolved_files: u64,
    pub resolved_edges: u64,
    pub elapsed_ns: u64,
    pub retained_bytes: u64,
}

pub enum DerivedLayerBuildOutcome {
    Complete {
        layer: DerivedLayer,
        metrics: DerivedLayerBuildMetrics,
    },
    Cancelled {
        metrics: DerivedLayerBuildMetrics,
    },
    Unavailable {
        reason: String,
        over_budget: bool,
        rejection_scope: Option<DerivedLayerRejectionScope>,
        metrics: DerivedLayerBuildMetrics,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DerivedLayerRejectionScope {
    RequestBudget,
    SnapshotBudget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DerivedLayerLifecycle {
    Hit,
    Built,
}

pub enum DerivedLayerAcquisition {
    Ready {
        layer: DerivedLayerHandle,
        lifecycle: DerivedLayerLifecycle,
        wait: CompleteValueWait,
        build: DerivedLayerBuildMetrics,
    },
    Cancelled {
        wait: CompleteValueWait,
        build: DerivedLayerBuildMetrics,
    },
    Unavailable {
        reason: String,
        over_budget: bool,
        rejection_scope: Option<DerivedLayerRejectionScope>,
        wait: CompleteValueWait,
        build: DerivedLayerBuildMetrics,
    },
}

/// One bound derived-layer cache key: what was asked for, and the workspace
/// content it must have been derived from (#2449).
///
/// Before this the backing cache was keyed by the request alone and the whole
/// cache was rotated whenever the process's source-generation vector moved,
/// which discarded every relation on every edit anywhere in the workspace and
/// made cross-branch reuse impossible. Binding the content into the key instead
/// means a value is never wrong and never needs rotating: a key nothing asks
/// for again is retired by the byte budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct DerivedLayerKey {
    request: DerivedLayerRequest,
    workspace_content: WorkspaceContentIdentity,
}

impl RetainedBytes for DerivedLayerKey {
    fn retained_bytes(&self) -> usize {
        size_of::<Self>()
    }
}

impl DerivedLayerKey {
    const ARTIFACT_DOMAIN: &[u8] = b"bifrost-derived-layer-key:v1";

    fn artifact(self) -> DerivedArtifactId {
        let mut hasher = CanonicalHasher::new(Self::ARTIFACT_DOMAIN);
        hasher.field(
            "kind",
            match self.request.kind {
                DerivedLayerKind::DirectImportTopology => b"direct_import_topology",
            },
        );
        hasher.field(
            "projection_filter",
            self.request.projection_filter_fingerprint.as_bytes(),
        );
        hasher.field(
            "representation_version",
            &self.request.representation_version.to_be_bytes(),
        );
        hasher.field("content", self.workspace_content.digest().as_bytes());
        DerivedArtifactId::new(
            DerivedArtifactKind::DerivedQueryLayer,
            StableDigest::from_array(hasher.finish()),
        )
    }
}

/// The Auto-admission observations one workspace content identity accumulated.
///
/// These are request-budget bookkeeping rather than derived values, so they are
/// held beside the values in a small bounded map: an observation for content
/// nobody asks about again is dropped once
/// [`SnapshotDerivedLayerCache::MAX_OBSERVED_CONTENTS`] newer identities have
/// been seen, and losing one costs at most one extra fallback.
#[derive(Default)]
struct DerivedLayerObservations {
    auto_reuse_requests: HashSet<DerivedLayerRequest>,
    auto_rejections: HashMap<DerivedLayerRequest, Vec<(usize, usize)>>,
    snapshot_rejections: HashSet<DerivedLayerRequest>,
}

/// Snapshot-owned complete derived values with content-keyed single-flight.
///
/// The authored request stays representation-neutral; the workspace content
/// identity binds it to the exact analyzed content a value was derived from.
/// A mutable overlay can advance without replacing the analyzer object, so the
/// caller still supplies a `content_is_current` predicate and a late build
/// against content that has moved is refused rather than published.
pub struct SnapshotDerivedLayerCache {
    construction_limit_bytes: u64,
    budget: RetentionBudget,
    values: ReplayingMemo<BudgetedValueCache<DerivedLayerKey, SharedAllocation<DerivedLayerEntry>>>,
    observations: Mutex<Vec<(WorkspaceContentIdentity, DerivedLayerObservations)>>,
    verdicts: ArtifactVerdictLog,
}

impl SnapshotDerivedLayerCache {
    pub const DEFAULT_CONSTRUCTION_LIMIT_BYTES: u64 = 32 * 1024 * 1024;
    /// How many workspace content identities keep their Auto observations.
    /// Small: an analyzer answers about one content at a time, and the previous
    /// one only matters while an in-flight request still holds it.
    const MAX_OBSERVED_CONTENTS: usize = 4;

    pub fn new(construction_limit_bytes: u64, budget: &RetentionBudget) -> Self {
        Self {
            construction_limit_bytes,
            budget: budget.clone(),
            values: ReplayingMemo::new(BudgetedValueCache::new(
                budget.region("analysis.derived_layers", None),
            )),
            observations: Mutex::new(Vec::new()),
            verdicts: ArtifactVerdictLog::default(),
        }
    }

    pub fn verdicts(&self) -> &ArtifactVerdictLog {
        &self.verdicts
    }

    /// Record that a caller could not state a workspace content identity, so
    /// this cache was not consulted at all.
    pub fn record_missing_content_identity(&self, request: DerivedLayerRequest) {
        self.verdicts.record(ArtifactVerdict::Invalidated(
            InvalidationReason::ContentIdentityEvidenceMissing {
                artifact: DerivedLayerKey {
                    request,
                    workspace_content: WorkspaceContentIdentity::unattested(),
                }
                .artifact(),
            },
        ));
    }

    fn with_observations<T>(
        &self,
        workspace_content: WorkspaceContentIdentity,
        use_observations: impl FnOnce(&mut DerivedLayerObservations) -> T,
    ) -> T {
        let mut observations = self
            .observations
            .lock()
            .expect("snapshot derived-layer observation mutex poisoned");
        if let Some(position) = observations
            .iter()
            .position(|(content, _)| *content == workspace_content)
        {
            // Most-recently-used last, so the truncation below drops the
            // identity nothing has asked about for longest.
            let entry = observations.remove(position);
            observations.push(entry);
        } else {
            observations.push((workspace_content, DerivedLayerObservations::default()));
            while observations.len() > Self::MAX_OBSERVED_CONTENTS {
                observations.remove(0);
            }
        }
        let (_, entry) = observations
            .last_mut()
            .expect("an observation entry was just installed");
        use_observations(entry)
    }

    pub fn get_ready(
        &self,
        analyzer: &dyn IAnalyzer,
        request: DerivedLayerRequest,
        workspace_content: WorkspaceContentIdentity,
        cancellation: &CancellationToken,
    ) -> Option<DerivedLayerHandle> {
        let key = DerivedLayerKey {
            request,
            workspace_content,
        };
        let ready = self
            .values
            .read(&memo_attribution(analyzer), |values, _| {
                values
                    .get_ready(&key, cancellation)
                    .map(|value| Arc::clone(value.arc()))
                    .ok_or(())
            })
            .ok();
        self.verdicts.record(match ready {
            Some(_) => ArtifactVerdict::Retained(RetentionReason::InputsUnchanged {
                artifact: key.artifact(),
            }),
            None => ArtifactVerdict::Invalidated(InvalidationReason::NoRetainedArtifact {
                artifact: key.artifact(),
            }),
        });
        ready
    }

    pub fn construction_limit_bytes(&self) -> u64 {
        self.construction_limit_bytes
    }

    /// Auto avoids constructing a whole-workspace relation for a one-off
    /// query. The first viable request records reuse interest and falls back;
    /// a later request for the same content and representation may build.
    pub fn observe_auto_reuse_opportunity(
        &self,
        request: DerivedLayerRequest,
        workspace_content: WorkspaceContentIdentity,
        max_files: usize,
        max_edges: usize,
    ) -> bool {
        self.with_observations(workspace_content, |observations| {
            if observations.snapshot_rejections.contains(&request)
                || observations
                    .auto_rejections
                    .get(&request)
                    .is_some_and(|rejections| {
                        rejections.iter().any(|(rejected_files, rejected_edges)| {
                            max_files <= *rejected_files && max_edges <= *rejected_edges
                        })
                    })
            {
                return false;
            }
            !observations.auto_reuse_requests.insert(request)
        })
    }

    pub fn record_auto_rejection(
        &self,
        request: DerivedLayerRequest,
        workspace_content: WorkspaceContentIdentity,
        max_files: usize,
        max_edges: usize,
        scope: DerivedLayerRejectionScope,
    ) {
        self.with_observations(workspace_content, |observations| {
            if scope == DerivedLayerRejectionScope::SnapshotBudget {
                observations.snapshot_rejections.insert(request);
                observations.auto_rejections.remove(&request);
                return;
            }
            let rejections = observations.auto_rejections.entry(request).or_default();
            if rejections
                .iter()
                .any(|(files, edges)| max_files <= *files && max_edges <= *edges)
            {
                return;
            }
            rejections.retain(|(files, edges)| *files > max_files || *edges > max_edges);
            rejections.push((max_files, max_edges));
        });
    }

    pub fn acquire(
        &self,
        analyzer: &dyn IAnalyzer,
        request: DerivedLayerRequest,
        workspace_content: WorkspaceContentIdentity,
        cancellation: &CancellationToken,
        build: impl FnOnce() -> DerivedLayerBuildOutcome,
        content_is_current: impl Fn() -> bool,
    ) -> DerivedLayerAcquisition {
        let key = DerivedLayerKey {
            request,
            workspace_content,
        };
        let mut lifecycle = DerivedLayerLifecycle::Hit;
        let mut wait_metrics = CompleteValueWait::default();
        let mut build_metrics = DerivedLayerBuildMetrics::default();
        let selected = self.values.read(&memo_attribution(analyzer), |values, capture| {
            let (acquisition, wait) = values.acquire(&key, cancellation);
            wait_metrics = wait;
            match acquisition {
                BudgetedValueAcquisition::Cached { value } => {
                    if !content_is_current() {
                        return Err(DerivedLayerAcquisition::Unavailable {
                            reason: "derived-layer workspace content changed before reuse".to_string(),
                            over_budget: false, rejection_scope: None, wait,
                            build: DerivedLayerBuildMetrics::default(),
                        });
                    }
                    self.verdicts.record(ArtifactVerdict::Retained(RetentionReason::InputsUnchanged { artifact: key.artifact() }));
                    Ok(Arc::clone(value.arc()))
                }
                BudgetedValueAcquisition::Leader { permit } => {
                    self.verdicts.record(ArtifactVerdict::Invalidated(InvalidationReason::NoRetainedArtifact { artifact: key.artifact() }));
                    let mut reject_followers = false;
                    let entry = capture.try_build_weighted(|| {
                        match build() {
                            DerivedLayerBuildOutcome::Complete { layer, mut metrics } => {
                                metrics.retained_bytes = layer.retained_bytes();
                                build_metrics = metrics;
                                if cancellation.is_cancelled() {
                                    return Err(DerivedLayerAcquisition::Cancelled { wait, build: metrics });
                                }
                                if !content_is_current() {
                                    reject_followers = true;
                                    return Err(DerivedLayerAcquisition::Unavailable {
                                        reason: "derived-layer workspace content changed during build".to_string(),
                                        over_budget: false, rejection_scope: None, wait, build: metrics,
                                    });
                                }
                                let charge = usize::try_from(layer.allocated_bytes()).unwrap_or(usize::MAX);
                                Ok((Arc::new(layer), charge))
                            }
                            DerivedLayerBuildOutcome::Cancelled { metrics } => Err(DerivedLayerAcquisition::Cancelled { wait, build: metrics }),
                            DerivedLayerBuildOutcome::Unavailable { reason, over_budget, rejection_scope, metrics } => {
                                reject_followers = rejection_scope.is_some();
                                if content_is_current() {
                                    Err(DerivedLayerAcquisition::Unavailable {
                                        reason, over_budget, rejection_scope, wait, build: metrics,
                                    })
                                } else {
                                    Err(DerivedLayerAcquisition::Unavailable {
                                        reason: "derived-layer workspace content changed during failed build".to_string(),
                                        over_budget: false, rejection_scope: None, wait, build: metrics,
                                    })
                                }
                            }
                        }
                    });
                    let mut entry = match entry {
                        Ok(entry) => entry,
                        Err(failure) => {
                            if reject_followers {
                                permit.publish_rejected();
                            }
                            return Err(failure);
                        }
                    };
                    let entry = if entry.retainable_in(
                        brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Process,
                    ) {
                        entry.charge(&self.budget, |key| {
                            let mut heap = RetainedHeap::allocated();
                            retained_read_key(&mut heap, key);
                            heap.total()
                        });
                        let charged = brokk_bifrost_core::retention_budget::SelfCharged::allocation_charge(&entry).is_charged();
                        let entry = Arc::new(entry);
                        if charged {
                            permit.publish_complete(SharedAllocation::new(Arc::clone(&entry)));
                        } else {
                            permit.publish_request_owned(SharedAllocation::new(Arc::clone(&entry)));
                        }
                        entry
                    } else {
                        // An execution-dependent layer describes this build's
                        // execution, which a follower of another request does
                        // not share: abandon the flight so followers retry
                        // under their own execution (#9737), and keep the
                        // layer for this caller only.
                        brokk_bifrost_core::profile_count!("memo.not_retained.process", 1);
                        drop(permit);
                        Arc::new(entry)
                    };
                    if !content_is_current() {
                        return Err(DerivedLayerAcquisition::Unavailable {
                            reason: "derived-layer workspace content changed during publication".to_string(),
                            over_budget: false, rejection_scope: None, wait, build: build_metrics,
                        });
                    }
                    lifecycle = DerivedLayerLifecycle::Built;
                    Ok(entry)
                }
                BudgetedValueAcquisition::Rejected => Err(DerivedLayerAcquisition::Unavailable {
                    reason: "derived-layer construction rejected by same-key leader".to_string(),
                    over_budget: false, rejection_scope: None, wait, build: DerivedLayerBuildMetrics::default(),
                }),
                BudgetedValueAcquisition::Cancelled => Err(DerivedLayerAcquisition::Cancelled { wait, build: DerivedLayerBuildMetrics::default() }),
            }
        });
        match selected {
            Ok(entry) => DerivedLayerAcquisition::Ready {
                layer: entry,
                lifecycle,
                wait: wait_metrics,
                build: build_metrics,
            },
            Err(failure) => failure,
        }
    }

    #[cfg(test)]
    pub fn len_for_test(&self) -> u64 {
        self.values
            .read(
                &memo_attribution(&crate::analyzer::MultiAnalyzer::default()),
                |values, _| {
                    Err::<Arc<DerivedLayerEntry>, _>(values.region().stats().entries as u64)
                },
            )
            .err()
            .expect("test observation returns no retained answer")
    }

    #[cfg(test)]
    fn waiting_count_for_test(&self, workspace_content: WorkspaceContentIdentity) -> usize {
        self.values
            .read(
                &memo_attribution(&crate::analyzer::MultiAnalyzer::default()),
                |values, _| {
                    Err::<Arc<DerivedLayerEntry>, _>(values.waiters_for_test(&DerivedLayerKey {
                        request: DerivedLayerRequest::complete_direct_import_topology(),
                        workspace_content,
                    }))
                },
            )
            .err()
            .expect("test observation returns no retained answer")
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Default for SnapshotDerivedLayerCache {
    fn default() -> Self {
        Self::new(
            Self::DEFAULT_CONSTRUCTION_LIMIT_BYTES,
            &RetentionBudget::for_tests(),
        )
    }
}

#[derive(Debug, Clone, Copy)]
pub struct DirectImportTopologyLimits {
    pub max_files: usize,
    pub max_edges: usize,
    pub construction_limit_bytes: u64,
}

pub struct DirectImportTopologyBuild {
    pub outcome: DerivedLayerBuildOutcome,
    pub fallback: Option<RequestLocalDirectImportGraph>,
    /// The verdict of the import-resolution refusals that shaped `outcome`.
    /// A cancellation is a token observation and stays ambient.
    pub reuse: ReuseVerdict,
}

impl CarriesReuseVerdict for DirectImportTopologyBuild {
    fn reuse_verdict(&self) -> ReuseVerdict {
        self.reuse
    }
}

/// Complete import resolution for every analyzed file in one declared support
/// domain. Unsupported files are retained as dense support bits; the reverse
/// relation is exact only when all possible source files were supported.
#[derive(Debug)]
pub struct DirectImportTopology {
    graph: CompactDirectedGraph<ProjectFile>,
    supported_sources: Box<[bool]>,
    gaps: Vec<(
        u32,
        Vec<brokk_bifrost_core::analyzer::capabilities::ImportSourceGap>,
    )>,
    resolved_files: usize,
    /// Raw: compared with `construction_limit_bytes`, unchanged until the R follow-up.
    retained_bytes: u64,
    /// Allocated: the region charge.
    allocated_bytes: u64,
}

fn outgoing_files(graph: &CompactDirectedGraph<ProjectFile>, source: u32) -> Vec<ProjectFile> {
    graph
        .outgoing(source)
        .iter()
        .map(|target| graph.nodes()[*target as usize].clone())
        .collect()
}

fn incoming_files(graph: &CompactDirectedGraph<ProjectFile>, target: u32) -> Vec<ProjectFile> {
    graph
        .incoming(target)
        .iter()
        .map(|source| graph.nodes()[*source as usize].clone())
        .collect()
}

fn incoming_file_count(graph: &CompactDirectedGraph<ProjectFile>, file: &ProjectFile) -> usize {
    graph
        .node_id(file)
        .map_or(0, |target| graph.incoming(target).len())
}

fn sorted_languages_for_files<'a>(files: impl Iterator<Item = &'a ProjectFile>) -> Vec<Language> {
    let mut languages = files
        .map(crate::analyzer::common::language_for_file)
        .collect::<Vec<_>>();
    languages.sort();
    languages.dedup();
    languages
}

impl DirectImportTopology {
    pub fn source_gaps_for(
        &self,
        file: &ProjectFile,
    ) -> Option<&[brokk_bifrost_core::analyzer::capabilities::ImportSourceGap]> {
        let node = self.graph.node_id(file)?;
        self.gaps
            .binary_search_by_key(&node, |(id, _)| *id)
            .ok()
            .map(|index| self.gaps[index].1.as_slice())
    }

    pub fn source_gaps(
        &self,
    ) -> impl Iterator<
        Item = (
            &ProjectFile,
            &[brokk_bifrost_core::analyzer::capabilities::ImportSourceGap],
        ),
    > {
        self.gaps
            .iter()
            .map(|(node, gaps)| (&self.graph.nodes()[*node as usize], gaps.as_slice()))
    }

    pub fn imports_of(&self, file: &ProjectFile) -> Option<Vec<ProjectFile>> {
        let source = self.graph.node_id(file)?;
        if !self.supported_sources[source as usize] {
            return None;
        }
        Some(outgoing_files(&self.graph, source))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn importers_of(&self, file: &ProjectFile) -> Option<Vec<ProjectFile>> {
        if !self.reverse_relation_complete() {
            return None;
        }
        Some(self.known_importers_of(file))
    }

    pub fn known_importers_of(&self, file: &ProjectFile) -> Vec<ProjectFile> {
        let Some(target) = self.graph.node_id(file) else {
            return Vec::new();
        };
        incoming_files(&self.graph, target)
    }

    pub fn import_count(&self, file: &ProjectFile) -> Option<usize> {
        let source = self.graph.node_id(file)?;
        self.supported_sources[source as usize].then(|| self.graph.outgoing(source).len())
    }

    pub fn known_importer_count(&self, file: &ProjectFile) -> usize {
        incoming_file_count(&self.graph, file)
    }

    pub fn reverse_relation_complete(&self) -> bool {
        self.supported_sources.iter().all(|supported| *supported)
    }

    pub fn unsupported_languages(&self) -> Vec<Language> {
        let files = self
            .graph
            .nodes()
            .iter()
            .zip(&self.supported_sources)
            .filter_map(|(file, supported)| (!*supported).then_some(file));
        sorted_languages_for_files(files)
    }

    pub fn resolved_files(&self) -> usize {
        self.resolved_files
    }

    pub fn resolved_edges(&self) -> usize {
        self.graph.edge_count()
    }

    pub fn retained_bytes(&self) -> u64 {
        self.retained_bytes
    }

    pub fn allocated_bytes(&self) -> u64 {
        self.allocated_bytes
    }
}

pub fn build_direct_import_topology(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    cancellation: &CancellationToken,
    limits: DirectImportTopologyLimits,
) -> DirectImportTopologyBuild {
    let started = Instant::now();
    let mut metrics = DerivedLayerBuildMetrics::default();
    let mut files = analyzer.analyzed_files();
    canonicalize_project_files(&mut files);
    if files.len() > limits.max_files || u32::try_from(files.len()).is_err() {
        metrics.elapsed_ns = elapsed_ns(started);
        return DirectImportTopologyBuild {
            outcome: DerivedLayerBuildOutcome::Unavailable {
                reason: format!(
                    "direct import topology file limit exceeded: {} > {}",
                    files.len(),
                    limits.max_files
                ),
                over_budget: true,
                rejection_scope: Some(DerivedLayerRejectionScope::RequestBudget),
                metrics,
            },
            fallback: None,
            reuse: ReuseVerdict::Content,
        };
    }
    if cancellation.is_cancelled() {
        metrics.elapsed_ns = elapsed_ns(started);
        return DirectImportTopologyBuild {
            outcome: DerivedLayerBuildOutcome::Cancelled { metrics },
            fallback: None,
            reuse: ReuseVerdict::Content,
        };
    }

    let maximum_working_bytes = limits.construction_limit_bytes.saturating_mul(3);
    if RequestLocalDirectImportGraph::fixed_working_bytes(&files) > maximum_working_bytes {
        metrics.elapsed_ns = elapsed_ns(started);
        return DirectImportTopologyBuild {
            outcome: DerivedLayerBuildOutcome::Unavailable {
                reason: "direct import topology construction-byte limit exceeded".to_string(),
                over_budget: true,
                rejection_scope: Some(DerivedLayerRejectionScope::SnapshotBudget),
                metrics,
            },
            fallback: None,
            reuse: ReuseVerdict::Content,
        };
    }

    let mut request_graph = RequestLocalDirectImportGraph::from_files(files);
    let ForwardResolution {
        exhausted,
        over_byte_budget: construction_over_budget,
        provider_incomplete,
        reuse,
    } = request_graph.resolve_complete_for_snapshot(
        analyzer,
        token,
        limits.max_files,
        limits.max_edges,
        cancellation,
        maximum_working_bytes,
    );
    metrics.resolved_files = u64::try_from(request_graph.resolved_files()).unwrap_or(u64::MAX);
    metrics.resolved_edges = u64::try_from(request_graph.resolved_edges()).unwrap_or(u64::MAX);
    if cancellation.is_cancelled() {
        metrics.elapsed_ns = elapsed_ns(started);
        return DirectImportTopologyBuild {
            outcome: DerivedLayerBuildOutcome::Cancelled { metrics },
            fallback: None,
            reuse,
        };
    }
    if exhausted {
        metrics.elapsed_ns = elapsed_ns(started);
        return DirectImportTopologyBuild {
            outcome: DerivedLayerBuildOutcome::Unavailable {
                reason: if construction_over_budget {
                    "direct import topology construction-byte limit exceeded".to_string()
                } else {
                    format!(
                        "direct import topology edge limit exceeded: more than {}",
                        limits.max_edges
                    )
                },
                over_budget: true,
                rejection_scope: Some(if construction_over_budget {
                    DerivedLayerRejectionScope::SnapshotBudget
                } else {
                    DerivedLayerRejectionScope::RequestBudget
                }),
                metrics,
            },
            fallback: Some(request_graph),
            reuse,
        };
    }

    if provider_incomplete || !request_graph.coverage_complete() {
        metrics.elapsed_ns = elapsed_ns(started);
        let over_budget = request_graph.estimated_working_bytes() > maximum_working_bytes;
        return DirectImportTopologyBuild {
            outcome: DerivedLayerBuildOutcome::Unavailable {
                reason: if over_budget {
                    "direct import topology construction-byte limit exceeded".to_string()
                } else {
                    "direct import topology has incomplete source evidence".to_string()
                },
                over_budget,
                rejection_scope: over_budget.then_some(DerivedLayerRejectionScope::SnapshotBudget),
                metrics,
            },
            fallback: Some(request_graph),
            reuse,
        };
    }

    let retained_bytes = request_graph.estimated_topology_retained_bytes();
    let projected_working_bytes = request_graph
        .estimated_working_bytes()
        .saturating_add(retained_bytes);
    if retained_bytes > limits.construction_limit_bytes
        || projected_working_bytes > maximum_working_bytes
    {
        metrics.elapsed_ns = elapsed_ns(started);
        metrics.retained_bytes = retained_bytes;
        return DirectImportTopologyBuild {
            outcome: DerivedLayerBuildOutcome::Unavailable {
                reason: format!(
                    "direct import topology retained-byte limit exceeded: {retained_bytes} > {}",
                    limits.construction_limit_bytes
                ),
                over_budget: true,
                rejection_scope: Some(DerivedLayerRejectionScope::SnapshotBudget),
                metrics,
            },
            fallback: Some(request_graph),
            reuse,
        };
    }

    request_graph.freeze();
    let retained_bytes = request_graph
        .compact
        .as_ref()
        .map(|graph| {
            (size_of::<DirectImportTopology>()
                .saturating_sub(size_of::<CompactDirectedGraph<ProjectFile>>()) as u64)
                .saturating_add(graph.estimated_bytes())
                .saturating_add(request_graph.all_files.len() as u64)
                .saturating_add(request_graph.gap_retained_bytes())
        })
        .expect("complete import graph was frozen");
    metrics.elapsed_ns = elapsed_ns(started);
    metrics.retained_bytes = retained_bytes;
    if retained_bytes > limits.construction_limit_bytes {
        return DirectImportTopologyBuild {
            outcome: DerivedLayerBuildOutcome::Unavailable {
                reason: format!(
                    "direct import topology retained-byte limit exceeded: {retained_bytes} > {}",
                    limits.construction_limit_bytes
                ),
                over_budget: true,
                rejection_scope: Some(DerivedLayerRejectionScope::SnapshotBudget),
                metrics,
            },
            fallback: Some(request_graph),
            reuse,
        };
    }
    let allocated_bytes = request_graph.allocated_topology_bytes();
    let topology = request_graph.into_topology(retained_bytes, allocated_bytes);
    DirectImportTopologyBuild {
        outcome: DerivedLayerBuildOutcome::Complete {
            layer: DerivedLayer::DirectImportTopology(topology),
            metrics,
        },
        fallback: None,
        reuse,
    }
}

/// Request-local compatibility implementation used when snapshot acquisition
/// is disabled, incomplete, unsupported, cancelled, or over budget.
#[derive(Debug)]
struct ForwardImportFile {
    targets: Vec<ProjectFile>,
    completeness: brokk_bifrost_core::analyzer::capabilities::ImportFileCompleteness,
}

#[derive(Debug, Default)]
pub struct RequestLocalDirectImportGraph {
    refused_file_charge: Option<(usize, usize)>,
    refused_edge_charge: Option<(usize, usize)>,
    forward: HashMap<ProjectFile, ForwardImportFile>,
    gap_sources:
        BTreeMap<ProjectFile, Vec<brokk_bifrost_core::analyzer::capabilities::ImportSourceGap>>,
    persisted_import_edges: Vec<crate::analyzer::PersistedImportEdge>,
    resolution_dependencies: HashMap<ProjectFile, crate::analyzer::ImportResolutionDependencies>,
    compact: Option<CompactDirectedGraph<ProjectFile>>,
    unsupported: HashSet<ProjectFile>,
    budget_omitted: HashSet<ProjectFile>,
    source_inventory: Option<(bool, Vec<ProjectFile>)>,
    all_files: Vec<ProjectFile>,
    analyzed: HashSet<ProjectFile>,
    attempted_files: usize,
    attempted_imports: usize,
    attempted_edges: usize,
    retained_edges: usize,
    provenance_bytes: u64,
    resolution_dependency_bytes: u64,
    forward_target_capacity: usize,
    gap_retained_bytes: u64,
    complete: bool,
}

/// How one import-resolution pass ended, with the reuse verdict of the
/// refusals that stopped it.
#[derive(Clone, Copy, Debug)]
struct ForwardResolution {
    exhausted: bool,
    over_byte_budget: bool,
    provider_incomplete: bool,
    reuse: ReuseVerdict,
}

impl ForwardResolution {
    fn new(exhausted: bool, over_byte_budget: bool, reuse: ReuseVerdict) -> Self {
        Self {
            exhausted,
            over_byte_budget,
            provider_incomplete: false,
            reuse,
        }
    }

    fn with_provider_incomplete(mut self, provider_incomplete: bool) -> Self {
        self.provider_incomplete = provider_incomplete;
        self
    }
}

/// A byte-budget or omitted-file refusal: mark the current capture through
/// the ambient channel and return the matching explicit verdict.
#[track_caller]
fn execution_dependent() -> ReuseVerdict {
    brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
    ReuseVerdict::ExecutionDependent(ExecutionCause::Other)
}

#[derive(Clone, Copy)]
struct RequestImportResolutionLimits<'a> {
    max_files: usize,
    max_edges: usize,
    cancellation: Option<&'a CancellationToken>,
    maximum_working_bytes: Option<u64>,
    files_are_canonical: bool,
}

impl RequestLocalDirectImportGraph {
    pub fn source_gaps_for(
        &self,
        file: &ProjectFile,
    ) -> Option<&[brokk_bifrost_core::analyzer::capabilities::ImportSourceGap]> {
        self.gap_sources.get(file).map(Vec::as_slice)
    }

    pub fn source_gaps(
        &self,
    ) -> impl Iterator<
        Item = (
            &ProjectFile,
            &[brokk_bifrost_core::analyzer::capabilities::ImportSourceGap],
        ),
    > {
        self.gap_sources
            .iter()
            .map(|(file, gaps)| (file, gaps.as_slice()))
    }

    fn gap_retained_bytes(&self) -> u64 {
        self.gap_retained_bytes
    }

    fn retained_gap_bytes(
        gaps: &[brokk_bifrost_core::analyzer::capabilities::ImportSourceGap],
        capacity: usize,
    ) -> u64 {
        if gaps.is_empty() {
            return 0;
        }
        (size_of::<(
            u32,
            Vec<brokk_bifrost_core::analyzer::capabilities::ImportSourceGap>,
        )>() as u64)
            .saturating_add(
                (capacity
                    * size_of::<brokk_bifrost_core::analyzer::capabilities::ImportSourceGap>())
                    as u64,
            )
            .saturating_add(gaps.iter().filter_map(|gap| gap.candidates.as_ref()).fold(
                0u64,
                |n, candidates| {
                    n.saturating_add((candidates.capacity() * size_of::<String>()) as u64)
                        .saturating_add(candidates.iter().fold(0u64, |sum, candidate| {
                            sum.saturating_add(candidate.capacity() as u64)
                        }))
                },
            ))
    }

    fn gap_allocated_bytes(&self) -> u64 {
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::analyzer::capabilities::ImportSourceGap;
        let entries = self.gap_sources.values();
        let count = entries.clone().count();
        entries.fold(
            allocation_size(count.saturating_mul(size_of::<(u32, Vec<ImportSourceGap>)>())) as u64,
            |total, entry| {
                let total = total.saturating_add(allocation_size(
                    entry
                        .capacity()
                        .saturating_mul(size_of::<ImportSourceGap>()),
                ) as u64);
                entry.iter().filter_map(|gap| gap.candidates.as_ref()).fold(
                    total,
                    |total, paths| {
                        paths.iter().fold(
                            total.saturating_add(allocation_size(
                                paths.capacity().saturating_mul(size_of::<String>()),
                            ) as u64),
                            |total, path| {
                                total.saturating_add(allocation_size(path.capacity()) as u64)
                            },
                        )
                    },
                )
            },
        )
    }
    /// The attempted charge and cap that refused import-file work.
    pub fn refused_file_charge(&self) -> Option<(usize, usize)> {
        self.refused_file_charge
    }
    /// The attempted charge and cap that refused import-edge work.
    pub fn refused_edge_charge(&self) -> Option<(usize, usize)> {
        self.refused_edge_charge
    }

    pub fn new(analyzer: &dyn IAnalyzer) -> Self {
        let mut all_files = analyzer.analyzed_files();
        canonicalize_project_files(&mut all_files);
        Self::from_files(all_files)
    }

    #[doc(hidden)]
    pub fn from_files(all_files: Vec<ProjectFile>) -> Self {
        let analyzed = all_files.iter().cloned().collect();
        Self {
            all_files,
            analyzed,
            ..Self::default()
        }
    }

    fn fixed_working_bytes(files: &[ProjectFile]) -> u64 {
        (size_of::<Self>() as u64).saturating_add((files.len() as u64).saturating_mul(
            (size_of::<ProjectFile>() * 5 + size_of::<(ProjectFile, ForwardImportFile)>() * 2 + 5)
                as u64,
        ))
    }

    /// Raw: compared with `construction_limit_bytes`, unchanged until the R follow-up.
    fn estimated_working_bytes(&self) -> u64 {
        (size_of::<Self>() as u64)
            .saturating_add(
                (self.all_files.capacity() as u64).saturating_mul(size_of::<ProjectFile>() as u64),
            )
            .saturating_add(
                (self.analyzed.capacity() as u64)
                    .saturating_mul((size_of::<ProjectFile>() + 1) as u64),
            )
            .saturating_add(
                (self.forward.capacity() as u64)
                    .saturating_mul((size_of::<(ProjectFile, ForwardImportFile)>() + 1) as u64),
            )
            .saturating_add(
                (self.unsupported.capacity() as u64)
                    .saturating_mul((size_of::<ProjectFile>() + 1) as u64),
            )
            .saturating_add(
                (self.budget_omitted.capacity() as u64)
                    .saturating_mul((size_of::<ProjectFile>() + 1) as u64),
            )
            .saturating_add(
                (self.forward_target_capacity as u64)
                    .saturating_mul(size_of::<ProjectFile>() as u64),
            )
            .saturating_add(self.provenance_bytes)
            .saturating_add(self.resolution_dependency_bytes)
            .saturating_add(self.gap_retained_bytes())
            .saturating_add(
                (self.gap_sources.len() as u64)
                    .saturating_mul((size_of::<ProjectFile>() + 128) as u64),
            )
            .saturating_add(
                (self.persisted_import_edges.capacity() as u64)
                    .saturating_mul(size_of::<crate::analyzer::PersistedImportEdge>() as u64),
            )
            .saturating_add(
                (self.retained_edges as u64)
                    .saturating_mul(size_of::<(ProjectFile, Vec<serde_json::Value>)>() as u64),
            )
            .saturating_add(
                self.compact
                    .as_ref()
                    .map_or(0, CompactDirectedGraph::estimated_bytes),
            )
    }

    /// Allocated: the region charge. The graph's index capacity is the
    /// analyzed set's, as in the raw estimate below.
    fn allocated_topology_bytes(&self) -> u64 {
        (size_of::<DirectImportTopology>()
            .saturating_sub(size_of::<CompactDirectedGraph<ProjectFile>>()) as u64)
            .saturating_add(
                self.compact
                    .as_ref()
                    .map_or(0, CompactDirectedGraph::allocated_estimated_bytes),
            )
            .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                self.all_files.len(),
            ) as u64)
            .saturating_add(self.gap_allocated_bytes())
    }

    /// Raw: compared with `construction_limit_bytes`, unchanged until the R follow-up.
    fn estimated_topology_retained_bytes(&self) -> u64 {
        (size_of::<DirectImportTopology>()
            .saturating_sub(size_of::<CompactDirectedGraph<ProjectFile>>()) as u64)
            .saturating_add(
                CompactDirectedGraph::<ProjectFile>::estimated_bytes_for_parts(
                    self.all_files.len(),
                    self.analyzed.capacity(),
                    self.retained_edges,
                ),
            )
            .saturating_add(self.all_files.len() as u64)
            .saturating_add(self.gap_retained_bytes())
    }

    fn into_topology(mut self, retained_bytes: u64, allocated_bytes: u64) -> DirectImportTopology {
        let graph = self
            .compact
            .take()
            .expect("complete request-local import graph must be frozen");
        let supported_sources = graph
            .nodes()
            .iter()
            .map(|file| !self.unsupported.contains(file))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let mut gaps = Vec::with_capacity(self.gap_sources.len());
        for (file, entries) in self.gap_sources {
            let node = graph
                .node_id(&file)
                .expect("gap source belongs to the graph");
            gaps.push((node, entries));
        }
        gaps.sort_unstable_by_key(|(node, _)| *node);
        DirectImportTopology {
            graph,
            supported_sources,
            gaps,
            resolved_files: self.attempted_files,
            retained_bytes,
            allocated_bytes,
        }
    }

    #[doc(hidden)]
    pub fn persisted_edges(&self) -> Vec<crate::analyzer::PersistedImportEdge> {
        let mut edges = self.persisted_import_edges.clone();
        edges.sort_by(|left, right| {
            left.importer
                .cmp(&right.importer)
                .then_with(|| left.import_ordinal.cmp(&right.import_ordinal))
                .then_with(|| left.target.cmp(&right.target))
        });
        edges
    }

    #[doc(hidden)]
    pub fn persisted_resolution_dependencies(
        &self,
    ) -> Vec<crate::analyzer::PersistedImportDependencies> {
        let mut dependencies = self
            .resolution_dependencies
            .iter()
            .map(
                |(importer, facts)| crate::analyzer::PersistedImportDependencies {
                    importer: importer.clone(),
                    facts: facts.clone(),
                },
            )
            .collect::<Vec<_>>();
        dependencies.sort_by(|left, right| left.importer.cmp(&right.importer));
        dependencies
    }

    pub(crate) fn has_resolution_dependencies(&self, file: &ProjectFile) -> bool {
        self.resolution_dependencies.contains_key(file)
    }

    fn freeze(&mut self) {
        if self.compact.is_some() {
            return;
        }
        let nodes = self.all_files.clone();
        let index_by_file: HashMap<_, _> = nodes
            .iter()
            .enumerate()
            .map(|(index, file)| (file.clone(), index as u32))
            .collect();
        let mut edges = Vec::with_capacity(self.retained_edges);
        for (source, entry) in &self.forward {
            let Some(source) = index_by_file.get(source).copied() else {
                continue;
            };
            edges.extend(entry.targets.iter().filter_map(|target| {
                index_by_file
                    .get(target)
                    .copied()
                    .map(|target| (source, target))
            }));
        }
        self.compact = Some(CompactDirectedGraph::from_indexed_nodes(
            nodes,
            index_by_file,
            edges,
        ));
    }

    pub fn imports_of(&self, file: &ProjectFile) -> Vec<ProjectFile> {
        if let Some(compact) = &self.compact {
            return compact
                .node_id(file)
                .map_or_else(Vec::new, |source| outgoing_files(compact, source));
        }
        self.forward
            .get(file)
            .map(|entry| entry.targets.clone())
            .unwrap_or_default()
    }

    pub fn supports_source(&self, file: &ProjectFile) -> bool {
        !self.unsupported.contains(file)
    }

    pub fn importers_of(&self, file: &ProjectFile) -> Vec<ProjectFile> {
        let Some(compact) = &self.compact else {
            return Vec::new();
        };
        compact
            .node_id(file)
            .map_or_else(Vec::new, |target| incoming_files(compact, target))
    }

    pub fn importer_count(&self, file: &ProjectFile) -> usize {
        self.compact
            .as_ref()
            .map_or(0, |compact| incoming_file_count(compact, file))
    }

    pub fn forward_relation_complete(&self, files: &[ProjectFile]) -> bool {
        files.iter().all(|file| self.forward.get(file).is_some_and(|entry| entry.completeness != brokk_bifrost_core::analyzer::capabilities::ImportFileCompleteness::Partial) && !self.unsupported.contains(file))
    }

    pub fn has_cached_forward(&self, file: &ProjectFile) -> bool {
        self.forward.contains_key(file)
            || self.unsupported.contains(file)
            || self.budget_omitted.contains(file)
    }

    /// Whether any of `files` was visited only at a lower-than-complete
    /// tier. Such files' rows answer this request but must not be published
    /// or reused as a complete graph.
    pub fn has_uncertified_files(&self, files: &[ProjectFile]) -> bool {
        files.iter().any(|file| self.forward.get(file).is_some_and(|entry| entry.completeness == brokk_bifrost_core::analyzer::capabilities::ImportFileCompleteness::Partial))
    }

    pub fn cached_forward_edge_count(&self, file: &ProjectFile) -> usize {
        self.forward
            .get(file)
            .map_or(0, |entry| entry.targets.len())
    }

    pub fn reverse_relation_complete(&self) -> bool {
        self.complete && self.unsupported.is_empty()
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }

    fn coverage_complete(&self) -> bool {
        self.all_files.iter().all(|file| {
            self.unsupported.contains(file)
                || self.forward.get(file).is_some_and(|entry| entry.completeness != brokk_bifrost_core::analyzer::capabilities::ImportFileCompleteness::Partial)
        })
    }

    pub fn unsupported_languages(&self) -> Vec<Language> {
        sorted_languages_for_files(self.unsupported.iter())
    }

    pub fn resolved_files(&self) -> usize {
        self.attempted_files
    }

    pub fn resolved_imports(&self) -> usize {
        self.attempted_imports
    }

    pub fn resolved_edges(&self) -> usize {
        self.attempted_edges
    }

    pub fn ensure_complete(
        &mut self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        max_files: usize,
        max_edges: usize,
        cancellation: Option<&CancellationToken>,
    ) -> bool {
        if self.complete {
            self.freeze();
            return false;
        }
        // A caller of this boolean API cannot carry the verdict yet; the
        // ambient marks still decide for it.
        let outcome = self.resolve_all_canonical_files(
            analyzer,
            token,
            RequestImportResolutionLimits {
                max_files,
                max_edges,
                cancellation,
                maximum_working_bytes: None,
                files_are_canonical: true,
            },
        );
        if outcome.provider_incomplete {
            analyzer.record_query_incomplete(
                crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    "import route evidence unavailable".into(),
                ),
            );
        }
        if !outcome.exhausted && !outcome.provider_incomplete && self.coverage_complete() {
            self.complete = true;
        }
        self.freeze();
        outcome.exhausted
    }

    fn resolve_all_canonical_files(
        &mut self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        limits: RequestImportResolutionLimits<'_>,
    ) -> ForwardResolution {
        let files = self.all_files.clone();
        self.ensure_forward_inner(analyzer, token, &files, None, limits)
    }

    fn resolve_complete_for_snapshot(
        &mut self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        max_files: usize,
        max_edges: usize,
        cancellation: &CancellationToken,
        maximum_working_bytes: u64,
    ) -> ForwardResolution {
        if self.complete {
            return ForwardResolution::new(false, false, ReuseVerdict::Content);
        }
        let outcome = self.resolve_all_canonical_files(
            analyzer,
            token,
            RequestImportResolutionLimits {
                max_files,
                max_edges,
                cancellation: Some(cancellation),
                maximum_working_bytes: Some(maximum_working_bytes),
                files_are_canonical: true,
            },
        );
        if !outcome.exhausted && !outcome.provider_incomplete && self.coverage_complete() {
            self.complete = true;
        }
        outcome
    }

    pub fn ensure_forward(
        &mut self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        files: &[ProjectFile],
        max_files: usize,
        max_edges: usize,
        cancellation: Option<&CancellationToken>,
    ) -> bool {
        let outcome = self.ensure_forward_inner(
            analyzer,
            token,
            files,
            None,
            RequestImportResolutionLimits {
                max_files,
                max_edges,
                cancellation,
                maximum_working_bytes: None,
                files_are_canonical: false,
            },
        );
        if outcome.provider_incomplete {
            analyzer.record_query_incomplete(
                crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    "import route evidence unavailable".into(),
                ),
            );
        }
        outcome.exhausted
    }

    // These inputs identify distinct demand and snapshot state; an envelope would add indirection.
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn ensure_forward_selected(
        &mut self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        files: &[ProjectFile],
        selected_ordinals: &HashMap<ProjectFile, Vec<u32>>,
        max_files: usize,
        max_edges: usize,
        cancellation: Option<&CancellationToken>,
    ) -> bool {
        self.ensure_forward_inner(
            analyzer,
            token,
            files,
            Some(selected_ordinals),
            RequestImportResolutionLimits {
                max_files,
                max_edges,
                cancellation,
                maximum_working_bytes: None,
                files_are_canonical: false,
            },
        )
        // A caller of this boolean API cannot carry the verdict yet; the
        // ambient marks still decide for it.
        .exhausted
    }

    fn ensure_forward_inner(
        &mut self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        files: &[ProjectFile],
        selected_import_ordinals: Option<&HashMap<ProjectFile, Vec<u32>>>,
        limits: RequestImportResolutionLimits<'_>,
    ) -> ForwardResolution {
        let RequestImportResolutionLimits {
            max_files,
            max_edges,
            cancellation,
            maximum_working_bytes,
            files_are_canonical,
        } = limits;
        let mut reuse = ReuseVerdict::Content;
        let mut provider_incomplete = self.has_uncertified_files(files);
        if provider_incomplete {
            reuse.join_in(execution_dependent());
        }
        let previously_omitted = files.iter().any(|file| self.budget_omitted.contains(file));
        self.refused_file_charge = None;
        if !previously_omitted {
            self.refused_edge_charge = None;
        }
        if previously_omitted {
            reuse.join_in(execution_dependent());
        }
        let mut pending = files
            .iter()
            .filter(|file| {
                !self.forward.contains_key(*file)
                    && !self.unsupported.contains(*file)
                    && !self.budget_omitted.contains(*file)
            })
            .cloned()
            .collect::<Vec<_>>();
        if !files_are_canonical {
            canonicalize_project_files(&mut pending);
        }
        if pending.is_empty() {
            return ForwardResolution::new(previously_omitted, false, reuse)
                .with_provider_incomplete(provider_incomplete);
        }

        let available_files = max_files.saturating_sub(self.attempted_files);
        let files_fit = match brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
            self.attempted_files,
            max_files,
        )
        .try_allow(pending.len())
        {
            Ok(()) => true,
            Err(refused) => {
                reuse.join_in(refused.reuse_verdict());
                false
            }
        };
        let mut exhausted = previously_omitted || !files_fit;
        if !files_fit {
            self.refused_file_charge = Some((
                self.attempted_files.saturating_add(pending.len()),
                max_files,
            ));
            pending.truncate(available_files);
        }

        let mut groups: BTreeMap<Language, Vec<ProjectFile>> = BTreeMap::new();
        for file in pending {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return ForwardResolution::new(true, false, reuse)
                    .with_provider_incomplete(provider_incomplete);
            }
            if analyzer.import_analysis_provider_for_file(&file).is_some() {
                groups
                    .entry(crate::analyzer::common::language_for_file(&file))
                    .or_default()
                    .push(file);
            } else {
                self.attempted_files = self.attempted_files.saturating_add(1);
                self.unsupported.insert(file);
                self.compact = None;
                if maximum_working_bytes
                    .is_some_and(|maximum| self.estimated_working_bytes() > maximum)
                {
                    reuse.join_in(execution_dependent());
                    return ForwardResolution::new(true, true, reuse)
                        .with_provider_incomplete(provider_incomplete);
                }
            }
        }

        for (language, grouped_files) in &mut groups {
            let Some(provider) = grouped_files
                .first()
                .and_then(|file| analyzer.import_analysis_provider_for_file(file))
            else {
                continue;
            };
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return ForwardResolution::new(true, false, reuse)
                    .with_provider_incomplete(provider_incomplete);
            }
            if let Err(refused) =
                brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                    self.attempted_edges,
                    max_edges,
                )
                .try_allow(1)
            {
                reuse.join_in(refused.reuse_verdict());
                self.refused_edge_charge =
                    Some((self.attempted_edges.saturating_add(1), max_edges));
                exhausted = true;
                self.budget_omitted.extend(grouped_files.iter().cloned());
                self.compact = None;
                continue;
            }
            let bulk_infos = provider.import_infos_for_files(grouped_files);
            let selected_for_group =
                selected_import_ordinals.map_or_else(HashMap::default, |selected| {
                    grouped_files
                        .iter()
                        .filter_map(|file| {
                            selected
                                .get(file)
                                .map(|ordinals| (file.clone(), ordinals.clone()))
                        })
                        .collect()
                });
            // The edge cap limits output, not memory; a cap smaller than the
            // group would stop early and waste whole-group warming. A bounded
            // construction cannot admit these temporaries.
            let prefetch_eligible = if selected_for_group.is_empty()
                && files_fit
                && !cancellation.is_some_and(CancellationToken::is_cancelled)
                && maximum_working_bytes.is_none()
                && max_edges.saturating_sub(self.attempted_edges) >= grouped_files.len()
                && provider.prefetch_preserves_point_answers()
                && bulk_infos
                    .as_ref()
                    .is_some_and(|infos| grouped_files.iter().all(|file| infos.contains_key(file)))
                && self
                    .all_files
                    .iter()
                    .filter(|file| crate::analyzer::common::language_for_file(file) == *language)
                    .count()
                    == grouped_files.len()
            {
                let (inventory_complete, inventory_rows) =
                    self.source_inventory.get_or_insert_with(|| {
                        let _advisory =
                            crate::analyzer::i_analyzer::AnalyzerQueryScope::for_advisory_read(
                                analyzer,
                            );
                        let inventory =
                            crate::analyzer::i_analyzer::SourceInventoryPreflight::acquire(
                                analyzer,
                            );
                        (inventory.completion.is_complete(), inventory.rows)
                    });
                let language_files = || {
                    inventory_rows.iter().filter(|file| {
                        crate::analyzer::common::language_for_file(file) == *language
                    })
                };
                *inventory_complete
                    && language_files().count() == grouped_files.len()
                    && language_files().collect::<HashSet<_>>()
                        == grouped_files.iter().collect::<HashSet<_>>()
            } else {
                false
            };
            // Charge the batch up front for budget stops. The bulk import-info
            // read is cheap shared work; a suffix left pending by a provider
            // refusal is charged when a later demand actually resolves it.
            self.attempted_files = self.attempted_files.saturating_add(grouped_files.len());
            let visited_files = Cell::new(0usize);
            let byte_budget_exhausted = Cell::new(false);
            let visited_partial = Cell::new(false);
            // The fact visitor below cannot borrow `reuse`; its byte-budget
            // refusals join through this cell.
            let byte_budget_reuse = Cell::new(ReuseVerdict::Content);
            let mut visit_facts =
                |file: &ProjectFile, facts: Vec<crate::analyzer::ImportedFileEdgeFacts>, gaps: Vec<brokk_bifrost_core::analyzer::capabilities::ImportSourceGap>, completeness: brokk_bifrost_core::analyzer::capabilities::ImportFileCompleteness| {
                    let file_index = visited_files.get();
                    assert_eq!(
                        grouped_files.get(file_index),
                        Some(file),
                        "import facts are visited in input order"
                    );
                    visited_files.set(file_index + 1);
                    let partial = completeness == brokk_bifrost_core::analyzer::capabilities::ImportFileCompleteness::Partial;
                    if partial {
                        visited_partial.set(true);
                        self.compact = None;
                    }
                    if cancellation.is_some_and(CancellationToken::is_cancelled) {
                        return false;
                    }
                    self.attempted_imports = self.attempted_imports.saturating_add(facts.len());
                    let mut targets = HashSet::default();
                    let mut persisted = Vec::new();
                    let mut provenance_bytes = 0_u64;
                    let mut edge_work = 0usize;
                    for fact in facts {
                        for (target, provenance) in fact.edges {
                            if !self.analyzed.contains(&target) {
                                continue;
                            }
                            edge_work = edge_work.saturating_add(1);
                            targets.insert(target.clone());
                            if !partial {
                                let provenance_json = serde_json::to_string(&provenance)
                                    .expect("JSON import provenance serializes");
                                provenance_bytes = provenance_bytes.saturating_add(
                                    u64::try_from(provenance_json.len()).unwrap_or(u64::MAX),
                                );
                                let mut route_dependencies = HashSet::default();
                                route_dependencies.insert(rel_path_string(file));
                                route_dependencies.insert(rel_path_string(&target));
                                for route_file in provenance
                                    .iter()
                                    .filter_map(|record| record.get("route_files"))
                                    .filter_map(serde_json::Value::as_array)
                                    .flatten()
                                    .filter_map(serde_json::Value::as_str)
                                {
                                    route_dependencies.insert(route_file.to_owned());
                                }
                                let mut route_dependencies =
                                    route_dependencies.into_iter().collect::<Vec<_>>();
                                route_dependencies.sort_unstable();
                                persisted.push(crate::analyzer::PersistedImportEdge {
                                    importer: file.clone(),
                                    import_ordinal: fact.import_ordinal,
                                    target,
                                    provenance_json,
                                    route_dependencies,
                                });
                            }
                        }
                    }
                    self.attempted_edges = self.attempted_edges.saturating_add(edge_work);
                    let mut targets = targets.into_iter().collect::<Vec<_>>();
                    canonicalize_project_files(&mut targets);

                    let transient_target_bytes = (targets.capacity() as u64)
                        .saturating_mul(size_of::<ProjectFile>() as u64)
                        .saturating_mul(2);
                    if maximum_working_bytes.is_some_and(|maximum| {
                        self.estimated_working_bytes()
                            .saturating_add(transient_target_bytes)
                            .saturating_add(provenance_bytes)
                            > maximum
                    }) {
                        byte_budget_reuse.set(execution_dependent());
                        self.budget_omitted.insert(file.clone());
                        self.compact = None;
                        byte_budget_exhausted.set(true);
                        return false;
                    }

                    let available_edges =
                        max_edges.saturating_sub(self.attempted_edges.saturating_sub(edge_work));
                    if let Err(refused) =
                        brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                            edge_work,
                            available_edges,
                        )
                        .try_allow(0)
                    {
                        byte_budget_reuse
                            .set(byte_budget_reuse.get().join(refused.reuse_verdict()));
                        self.refused_edge_charge = Some((self.attempted_edges, max_edges));
                        exhausted = true;
                        self.budget_omitted.insert(file.clone());
                        self.budget_omitted
                            .extend(grouped_files.iter().skip(file_index + 1).cloned());
                        self.compact = None;
                        return false;
                    }
                    if !partial {
                        self.provenance_bytes = self.provenance_bytes.saturating_add(provenance_bytes);
                        self.persisted_import_edges.extend(persisted);
                    }
                    self.retained_edges = self.retained_edges.saturating_add(targets.len());
                    self.forward_target_capacity = self
                        .forward_target_capacity
                        .saturating_add(targets.capacity());
                    if let Some(previous) = self.gap_sources.remove(file) {
                        self.gap_retained_bytes = self.gap_retained_bytes.saturating_sub(Self::retained_gap_bytes(&previous, previous.capacity()));
                    }
                    if !gaps.is_empty() {
                        self.gap_retained_bytes = self.gap_retained_bytes.saturating_add(Self::retained_gap_bytes(&gaps, gaps.capacity()));
                        self.gap_sources.insert(file.clone(), gaps);
                    }
                    self.forward.insert(file.clone(), ForwardImportFile { targets, completeness });
                    self.compact = None;
                    if maximum_working_bytes
                        .is_some_and(|maximum| self.estimated_working_bytes() > maximum)
                    {
                        byte_budget_reuse.set(execution_dependent());
                        byte_budget_exhausted.set(true);
                        return false;
                    }
                    true
                };
            let streamed = provider.for_each_import_edge_facts_from_infos_with_gaps(
                grouped_files,
                bulk_infos.as_ref(),
                &selected_for_group,
                cancellation,
                &mut visit_facts,
            );
            reuse.join_in(byte_budget_reuse.get());
            if visited_partial.get() {
                provider_incomplete = true;
                reuse.join_in(execution_dependent());
            }
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return ForwardResolution::new(true, false, reuse)
                    .with_provider_incomplete(provider_incomplete);
            }
            if byte_budget_exhausted.get() {
                return ForwardResolution::new(true, true, reuse)
                    .with_provider_incomplete(provider_incomplete);
            }
            match streamed {
                ImportEdgeFactsVisit::Complete => {}
                ImportEdgeFactsVisit::NotPrepared => {
                    debug_assert_eq!(visited_files.get(), 0);
                    self.attempted_files -= grouped_files.len();
                    provider_incomplete = true;
                    reuse.join_in(execution_dependent());
                    continue;
                }
                ImportEdgeFactsVisit::Partial => {
                    assert_eq!(visited_files.get(), grouped_files.len());
                    assert!(visited_partial.get());
                    continue;
                }
                ImportEdgeFactsVisit::Incomplete { first_unfinished } => {
                    assert!(first_unfinished < grouped_files.len());
                    assert_eq!(
                        first_unfinished,
                        visited_files.get(),
                        "the completed prefix was visited exactly once"
                    );
                    debug_assert!(
                        grouped_files[first_unfinished + 1..]
                            .iter()
                            .all(|file| !self.budget_omitted.contains(file))
                    );
                    self.attempted_files -= grouped_files.len() - first_unfinished - 1;
                    provider_incomplete = true;
                    self.compact = None;
                    reuse.join_in(execution_dependent());
                    if maximum_working_bytes
                        .is_some_and(|maximum| self.estimated_working_bytes() > maximum)
                    {
                        return ForwardResolution::new(true, true, reuse)
                            .with_provider_incomplete(provider_incomplete);
                    }
                    continue;
                }
                ImportEdgeFactsVisit::Failed { first_unfinished } => {
                    assert!(first_unfinished < grouped_files.len());
                    assert_eq!(first_unfinished, visited_files.get());
                    debug_assert!(
                        grouped_files[first_unfinished + 1..]
                            .iter()
                            .all(|file| !self.budget_omitted.contains(file))
                    );
                    self.attempted_files -= grouped_files.len() - first_unfinished - 1;
                    self.compact = None;
                    reuse.join_in(execution_dependent());
                    if maximum_working_bytes
                        .is_some_and(|maximum| self.estimated_working_bytes() > maximum)
                    {
                        return ForwardResolution::new(true, true, reuse)
                            .with_provider_incomplete(provider_incomplete);
                    }
                    continue;
                }
                ImportEdgeFactsVisit::Unsupported => {
                    assert_eq!(visited_files.get(), 0);
                    if !selected_for_group.is_empty() {
                        self.unsupported.extend(grouped_files.iter().cloned());
                        self.compact = None;
                        continue;
                    }
                    if cancellation.is_some_and(CancellationToken::is_cancelled) {
                        return ForwardResolution::new(true, false, reuse)
                            .with_provider_incomplete(provider_incomplete);
                    }
                    if prefetch_eligible {
                        if cancellation.is_some_and(CancellationToken::is_cancelled) {
                            return ForwardResolution::new(true, false, reuse)
                                .with_provider_incomplete(provider_incomplete);
                        }
                        let uncancelled = CancellationToken::default();
                        {
                            let _advisory =
                                crate::analyzer::i_analyzer::AnalyzerQueryScope::for_advisory_read(
                                    analyzer,
                                );
                            provider.prefetch_file_dependency_targets(
                                grouped_files,
                                bulk_infos.as_ref(),
                                cancellation.unwrap_or(&uncancelled),
                            );
                        }
                    }
                    for file in grouped_files.iter() {
                        if cancellation.is_some_and(CancellationToken::is_cancelled) {
                            return ForwardResolution::new(true, false, reuse)
                                .with_provider_incomplete(provider_incomplete);
                        }
                        let owned_imports;
                        let imports = if let Some(imports) =
                            bulk_infos.as_ref().and_then(|infos| infos.get(file))
                        {
                            imports.as_slice()
                        } else {
                            owned_imports = provider.import_info_of(token, file);
                            &owned_imports
                        };
                        let imported_edges = provider
                            .imported_file_edge_provenance_from_infos(file, imports)
                            .unwrap_or_else(|| {
                                // This index uses the language-local delegate; cross-language gaps belong to the workspace graph.
                                let targets = crate::analyzer::resolve_imported_files_from_infos(
                                    provider, file, imports,
                                );
                                let provenance = if imports.is_empty() {
                                    serde_json::json!({ "kind": "provider_resolved_import_edge" })
                                } else {
                                    serde_json::json!({
                                        "kind": "structured_import_facts",
                                        "facts": imports
                                    })
                                };
                                targets
                                    .into_iter()
                                    .map(|target| (target, vec![provenance.clone()]))
                                    .collect()
                            });
                        if !visit_facts(
                            file,
                            vec![crate::analyzer::ImportedFileEdgeFacts {
                                import_ordinal: u32::MAX,
                                edges: imported_edges,
                            }],
                            Vec::new(),
                            brokk_bifrost_core::analyzer::capabilities::ImportFileCompleteness::Complete,
                        ) {
                            reuse.join_in(byte_budget_reuse.get());
                            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                                return ForwardResolution::new(true, false, reuse)
                                    .with_provider_incomplete(provider_incomplete);
                            }
                            if byte_budget_exhausted.get() {
                                return ForwardResolution::new(true, true, reuse)
                                    .with_provider_incomplete(provider_incomplete);
                            }
                            break;
                        }
                    }
                }
            }
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return ForwardResolution::new(true, false, reuse)
                    .with_provider_incomplete(provider_incomplete);
            }
            if let Some(dependencies) = provider.import_resolution_dependencies_for_ordinals(
                grouped_files,
                bulk_infos.as_ref(),
                &selected_for_group,
                cancellation,
            ) {
                for file in grouped_files {
                    if let Some(facts) = dependencies.get(file) {
                        let bytes = facts
                            .lookups
                            .iter()
                            .map(|lookup| {
                                rel_path_string(&lookup.consulted_file).len()
                                    + lookup.name.len()
                                    + size_of::<crate::analyzer::ImportLookupDependency>()
                            })
                            .sum::<usize>()
                            + facts
                                .missing_module_path_keys
                                .iter()
                                .map(|(_, key)| key.len() + size_of::<String>() + size_of::<u32>())
                                .sum::<usize>();
                        self.resolution_dependency_bytes = self
                            .resolution_dependency_bytes
                            .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
                        self.resolution_dependencies
                            .insert(file.clone(), facts.clone());
                    }
                }
                if maximum_working_bytes
                    .is_some_and(|maximum| self.estimated_working_bytes() > maximum)
                {
                    reuse.join_in(execution_dependent());
                    return ForwardResolution::new(true, true, reuse)
                        .with_provider_incomplete(provider_incomplete);
                }
            }
        }
        ForwardResolution::new(exhausted, false, reuse)
            .with_provider_incomplete(provider_incomplete)
    }
}

fn canonicalize_project_files(files: &mut Vec<ProjectFile>) {
    let mut keyed = files
        .drain(..)
        .map(|file| (rel_path_string(&file), file))
        .collect::<Vec<_>>();
    keyed.sort_by(|left, right| left.0.cmp(&right.0));
    keyed.dedup_by(|left, right| left.1 == right.1);
    files.extend(keyed.into_iter().map(|(_, file)| file));
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::analyzer::structural::test_support::content_identity as content;

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::thread;

    fn complete_layer(retained_bytes: u64) -> DerivedLayerBuildOutcome {
        let file = ProjectFile::new(std::env::temp_dir(), "bifrost-derived-layer-test.ts");
        let graph = CompactDirectedGraph::new(vec![file], Vec::new());
        DerivedLayerBuildOutcome::Complete {
            layer: DerivedLayer::DirectImportTopology(DirectImportTopology {
                graph,
                supported_sources: vec![true].into_boxed_slice(),
                gaps: Vec::new(),
                resolved_files: 1,
                retained_bytes,
                allocated_bytes: retained_bytes,
            }),
            metrics: DerivedLayerBuildMetrics {
                resolved_files: 1,
                retained_bytes,
                ..DerivedLayerBuildMetrics::default()
            },
        }
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#15812: optional import prefetch failures made successful point resolution incomplete"
    )]
    #[test]
    fn optional_import_prefetch_failures_do_not_invalidate_point_results() {
        use crate::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_core::analyzer::query_token::QueryScope;

        for fail_inventory in [true, false] {
            let mut analyzer = FiniteImports::new(2, &[(0, 1)]);
            analyzer.fail_inventory_probe = fail_inventory;
            analyzer.fail_prefetch = !fail_inventory;
            let scope = AnalyzerQueryScope::new(&analyzer);
            let mut graph = RequestLocalDirectImportGraph::new(&analyzer);
            assert!(!graph.ensure_complete(&analyzer, scope.token(), 10, 10, None));
            assert!(graph.is_complete());
            analyzer.assert_projection(&graph);
            assert!(scope.read_completion().is_ok());
            assert!(scope.store_error().is_none());
            assert_eq!(
                analyzer.optional_reads.load(Ordering::Relaxed),
                if fail_inventory { 1 } else { 2 }
            );
            assert_eq!(analyzer.calls.load(Ordering::Relaxed), 2);
        }
    }

    #[test]
    fn derived_layer_hits_replay_configuration_reads_from_uncaptured_builds() {
        use crate::analyzer::{MultiAnalyzer, capture_query_reads};
        let analyzer = MultiAnalyzer::default();
        let cache = SnapshotDerivedLayerCache::default();
        let request = DerivedLayerRequest::complete_direct_import_topology();
        let cancellation = CancellationToken::default();
        let key = ReadKey::Configuration(StableDigest::sha256(b"topology configuration"));
        let built = cache.acquire(
            &analyzer,
            request,
            content(1),
            &cancellation,
            || {
                analyzer.record_read(key.clone());
                complete_layer(128)
            },
            || true,
        );
        assert!(matches!(
            built,
            DerivedLayerAcquisition::Ready {
                lifecycle: DerivedLayerLifecycle::Built,
                ..
            }
        ));
        for _ in 0..2 {
            let (_, reads) = capture_query_reads(&analyzer, || {
                assert!(
                    cache
                        .get_ready(&analyzer, request, content(1), &cancellation)
                        .is_some()
                );
                assert!(matches!(
                    cache.acquire(
                        &analyzer,
                        request,
                        content(1),
                        &cancellation,
                        || panic!("warm layer must not build"),
                        || true
                    ),
                    DerivedLayerAcquisition::Ready {
                        lifecycle: DerivedLayerLifecycle::Hit,
                        ..
                    }
                ));
            });
            assert_eq!(reads.keys(), vec![key.clone()]);
            assert_eq!(reads.unattributed_reads(), 0);
        }
    }

    #[cfg(test)]
    /// Milestone J (#2449): the cache is keyed by workspace content, so a
    /// second content builds beside the first instead of rotating it away, and
    /// returning to the first content still hits. That is the cross-branch and
    /// undo case the old whole-cache rotation could not serve.
    struct FiniteImports {
        project: crate::TestProject,
        files: Vec<ProjectFile>,
        edges: Vec<(usize, usize)>,
        unsupported: Option<usize>,
        calls: AtomicUsize,
        incomplete_after: Option<usize>,
        partial_file: Option<usize>,
        large_provenance: usize,
        duplicate_partial: bool,
        reported: Mutex<Vec<crate::analyzer::QueryReadIncomplete>>,
        fail_inventory_probe: bool,
        fail_prefetch: bool,
        optional_reads: AtomicUsize,
    }

    impl FiniteImports {
        fn new(count: usize, edges: &[(usize, usize)]) -> Self {
            let root = std::env::temp_dir();
            Self {
                project: crate::TestProject::new(root.clone(), Language::Java),
                files: (0..count)
                    .map(|id| ProjectFile::new(root.clone(), format!("{id}.java")))
                    .collect(),
                edges: edges.to_vec(),
                unsupported: None,
                calls: AtomicUsize::new(0),
                incomplete_after: None,
                partial_file: None,
                large_provenance: 0,
                duplicate_partial: false,
                reported: Mutex::new(Vec::new()),
                fail_inventory_probe: false,
                fail_prefetch: false,
                optional_reads: AtomicUsize::new(0),
            }
        }

        fn assert_projection(&self, graph: &RequestLocalDirectImportGraph) {
            for (id, file) in self.files.iter().enumerate() {
                let forward: Vec<_> = self
                    .edges
                    .iter()
                    .filter(|(source, _)| *source == id)
                    .map(|(_, target)| self.files[*target].clone())
                    .collect();
                let reverse: Vec<_> = self
                    .edges
                    .iter()
                    .filter(|(_, target)| *target == id)
                    .map(|(source, _)| self.files[*source].clone())
                    .collect();
                assert_eq!(graph.imports_of(file), forward, "forward {id}");
                assert_eq!(graph.importers_of(file), reverse, "reverse {id}");
            }
        }
    }

    impl crate::analyzer::CodeUnitIndex for FiniteImports {
        fn project(&self) -> &dyn crate::analyzer::Project {
            &self.project
        }
        fn languages(&self) -> std::collections::BTreeSet<Language> {
            [Language::Java].into_iter().collect()
        }
        fn analyzed_files(&self) -> Vec<ProjectFile> {
            self.files.clone()
        }
        fn all_declarations(&self) -> Box<dyn Iterator<Item = crate::analyzer::CodeUnit> + '_> {
            Box::new(std::iter::empty())
        }
        fn search_definitions(
            &self,
            _: &str,
            _: bool,
        ) -> std::collections::BTreeSet<crate::analyzer::CodeUnit> {
            Default::default()
        }
        fn enclosing_code_unit(
            &self,
            _: &ProjectFile,
            _: &crate::analyzer::Range,
        ) -> Option<crate::analyzer::CodeUnit> {
            None
        }
        fn enclosing_code_unit_for_lines(
            &self,
            _: &ProjectFile,
            _: usize,
            _: usize,
        ) -> Option<crate::analyzer::CodeUnit> {
            None
        }
        fn get_skeleton(&self, _: &crate::analyzer::CodeUnit) -> Option<String> {
            None
        }
        fn get_skeleton_header(&self, _: &crate::analyzer::CodeUnit) -> Option<String> {
            None
        }
        fn get_sources(
            &self,
            _: &crate::analyzer::CodeUnit,
            _: bool,
        ) -> std::collections::BTreeSet<String> {
            Default::default()
        }
    }

    impl IAnalyzer for FiniteImports {
        fn source_file_inventory(&self) -> crate::analyzer::QueryBatch<ProjectFile> {
            self.optional_reads.fetch_add(1, Ordering::Relaxed);
            if self.fail_inventory_probe {
                self.record_query_failure(brokk_bifrost_store_api::error::StoreError::new(
                    "injected inventory failure",
                ));
                crate::analyzer::QueryBatch::incomplete(Vec::new(), 0)
            } else {
                crate::analyzer::QueryBatch::complete(self.files.clone(), self.files.len())
            }
        }
        fn record_query_incomplete(&self, reason: crate::analyzer::QueryReadIncomplete) {
            self.reported.lock().unwrap().push(reason);
        }
        fn update_with_listing(
            &self,
            _: &std::collections::BTreeSet<ProjectFile>,
            _listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
        ) -> Self {
            unimplemented!()
        }
        fn update_all(&self) -> Self {
            unimplemented!()
        }
        fn is_access_expression(&self, _: &ProjectFile, _: usize, _: usize) -> bool {
            false
        }
        fn find_nearest_declaration(
            &self,
            _: &ProjectFile,
            _: usize,
            _: usize,
            _: &str,
        ) -> Option<crate::analyzer::DeclarationInfo> {
            None
        }
        fn import_analysis_provider_for_file(
            &self,
            file: &ProjectFile,
        ) -> Option<&dyn crate::analyzer::ImportAnalysisProvider> {
            (!self.unsupported.is_some_and(|id| self.files[id] == *file)).then_some(self)
        }
    }

    impl crate::analyzer::ImportAnalysisProvider for FiniteImports {
        fn prefetch_preserves_point_answers(&self) -> bool {
            self.fail_inventory_probe || self.fail_prefetch
        }
        fn import_infos_for_files(
            &self,
            files: &[ProjectFile],
        ) -> Option<HashMap<ProjectFile, Vec<crate::analyzer::ImportInfo>>> {
            Some(
                files
                    .iter()
                    .cloned()
                    .map(|file| (file, Vec::new()))
                    .collect(),
            )
        }
        fn prefetch_file_dependency_targets(
            &self,
            _: &[ProjectFile],
            _: Option<&HashMap<ProjectFile, Vec<crate::analyzer::ImportInfo>>>,
            _: &CancellationToken,
        ) {
            self.optional_reads.fetch_add(1, Ordering::Relaxed);
            if self.fail_prefetch {
                self.record_query_failure(brokk_bifrost_store_api::error::StoreError::new(
                    "injected prefetch failure",
                ));
            }
        }
        fn for_each_import_edge_facts_from_infos(
            &self,
            files: &[ProjectFile],
            _: Option<&HashMap<ProjectFile, Vec<crate::analyzer::ImportInfo>>>,
            _: &HashMap<ProjectFile, Vec<u32>>,
            _: Option<&CancellationToken>,
            visit: &mut dyn FnMut(
                &ProjectFile,
                Vec<crate::analyzer::ImportedFileEdgeFacts>,
                brokk_bifrost_core::analyzer::capabilities::ImportFileCompleteness,
            ) -> bool,
        ) -> ImportEdgeFactsVisit {
            let Some(incomplete_file) = self.incomplete_after else {
                return ImportEdgeFactsVisit::Unsupported;
            };
            for (index, file) in files.iter().enumerate() {
                if self.files.get(incomplete_file) == Some(file) {
                    return ImportEdgeFactsVisit::Incomplete {
                        first_unfinished: index,
                    };
                }
                self.calls.fetch_add(1, Ordering::Relaxed);
                let edges = self
                    .edges
                    .iter()
                    .filter(|(source, _)| self.files[*source] == *file)
                    .map(|(_, target)| (self.files[*target].clone(), if self.large_provenance == 0 { Vec::new() } else { vec![serde_json::json!({"payload": "x".repeat(self.large_provenance)})] }))
                    .collect::<HashMap<_, _>>();
                let mut facts = vec![crate::analyzer::ImportedFileEdgeFacts {
                    import_ordinal: 0,
                    edges: edges.clone(),
                }];
                if self.duplicate_partial
                    && self.partial_file.and_then(|i| self.files.get(i)) == Some(file)
                {
                    facts.push(crate::analyzer::ImportedFileEdgeFacts {
                        import_ordinal: 1,
                        edges,
                    });
                }
                if !visit(
                    file,
                    facts,
                    if self.partial_file.and_then(|i| self.files.get(i)) == Some(file) {
                        brokk_bifrost_core::analyzer::capabilities::ImportFileCompleteness::Partial
                    } else {
                        brokk_bifrost_core::analyzer::capabilities::ImportFileCompleteness::Complete
                    },
                ) {
                    break;
                }
            }
            ImportEdgeFactsVisit::Complete
        }
        fn imported_code_units_of(
            &self,
            _: &ProjectFile,
        ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<crate::analyzer::CodeUnit>>>
        {
            Arc::new(brokk_bifrost_core::retention_budget::Accounted::uncharged(
                HashSet::default(),
            ))
        }
        fn referencing_files_of(&self, _: &ProjectFile) -> HashSet<ProjectFile> {
            unimplemented!()
        }
        fn imported_files_from_infos(
            &self,
            file: &ProjectFile,
            _: &[crate::analyzer::ImportInfo],
        ) -> Option<HashSet<ProjectFile>> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Some(
                self.edges
                    .iter()
                    .filter(|(source, _)| self.files[*source] == *file)
                    .map(|(_, target)| self.files[*target].clone())
                    .collect(),
            )
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20700: partial streamed prefixes must survive a later stop and repeated completion"
    )]
    fn import_partial_prefix_remains_incomplete_after_stop_and_repeat() {
        use crate::analyzer::{AnalyzerQueryScope, QueryScope};
        let mut analyzer = FiniteImports::new(2, &[(0, 1)]);
        analyzer.partial_file = Some(0);
        analyzer.incomplete_after = Some(1);
        let scope = AnalyzerQueryScope::new(&analyzer);
        let mut graph = RequestLocalDirectImportGraph::new(&analyzer);
        graph.ensure_complete(&analyzer, scope.token(), 10, 10, None);
        assert!(graph.has_uncertified_files(&analyzer.files[..1]));
        assert_eq!(
            graph.provenance_bytes, 0,
            "discarded partial provenance is not retained"
        );
        assert!(!graph.forward_relation_complete(&analyzer.files[..1]));
        assert!(
            graph
                .persisted_edges()
                .iter()
                .all(|edge| edge.importer != analyzer.files[0])
        );
        assert!(!graph.is_complete());
        graph.ensure_complete(&analyzer, scope.token(), 10, 10, None);
        assert!(!graph.is_complete());
        assert!(!graph.reverse_relation_complete());
        // Every file visited: the repeat cannot rely on a still-pending suffix.
        let mut all_visited = FiniteImports::new(2, &[(0, 1)]);
        all_visited.partial_file = Some(0);
        all_visited.incomplete_after = Some(usize::MAX);
        let scope = AnalyzerQueryScope::new(&all_visited);
        let mut graph = RequestLocalDirectImportGraph::new(&all_visited);
        for _ in 0..2 {
            graph.ensure_complete(&all_visited, scope.token(), 10, 10, None);
            assert!(
                all_visited
                    .files
                    .iter()
                    .all(|file| graph.has_cached_forward(file))
            );
            assert!(!graph.is_complete());
            assert!(!graph.reverse_relation_complete());
            assert!(
                graph
                    .persisted_edges()
                    .iter()
                    .all(|edge| edge.importer != all_visited.files[0])
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20700: partial provenance is discarded and must not consume snapshot working bytes"
    )]
    fn derived_cache_partial_provenance_does_not_consume_working_budget() {
        use crate::analyzer::{AnalyzerQueryScope, QueryScope};
        let mut analyzer = FiniteImports::new(2, &[(0, 1)]);
        analyzer.partial_file = Some(0);
        analyzer.incomplete_after = Some(usize::MAX);
        analyzer.large_provenance = 1_000_000;
        analyzer.duplicate_partial = true;
        let scope = AnalyzerQueryScope::new(&analyzer);
        let mut graph = RequestLocalDirectImportGraph::new(&analyzer);
        let cap = graph.estimated_working_bytes() + 100_000;
        let result = graph.resolve_complete_for_snapshot(
            &analyzer,
            scope.token(),
            2,
            2,
            &CancellationToken::default(),
            cap,
        );
        assert!(!result.over_byte_budget);
        assert_eq!(
            analyzer.calls.load(Ordering::Relaxed),
            2,
            "later file must be visited"
        );
        assert_eq!(
            graph.imports_of(&analyzer.files[0]),
            vec![analyzer.files[1].clone()]
        );
        assert_eq!(graph.provenance_bytes, 0);
        assert!(graph.persisted_edges().is_empty());
        assert_eq!(
            graph.resolved_edges(),
            2,
            "duplicate import edges count before target deduplication"
        );
        let mut limited = RequestLocalDirectImportGraph::new(&analyzer);
        let outcome = limited.resolve_complete_for_snapshot(
            &analyzer,
            scope.token(),
            2,
            1,
            &CancellationToken::default(),
            cap,
        );
        assert!(outcome.exhausted);
        assert_eq!(limited.resolved_edges(), 2);
        assert_eq!(limited.refused_edge_charge, Some((2, 1)));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "4ade110fd6c1: streamed imports must stop at budget and report later incomplete evidence"
    )]
    fn streamed_import_incompleteness_and_budget_stop_are_not_fallbacks() {
        use crate::analyzer::{AnalyzerQueryScope, QueryScope};
        let mut analyzer = FiniteImports::new(3, &[(0, 1), (0, 2), (1, 2), (2, 0)]);
        analyzer.incomplete_after = Some(1);
        let scope = AnalyzerQueryScope::new(&analyzer);
        let mut speculative = RequestLocalDirectImportGraph::new(&analyzer);
        let result = speculative.resolve_complete_for_snapshot(
            &analyzer,
            scope.token(),
            10,
            10,
            &CancellationToken::default(),
            u64::MAX,
        );
        assert!(result.provider_incomplete && !speculative.is_complete());
        assert!(
            analyzer.reported.lock().unwrap().is_empty(),
            "an optional snapshot must not report its refusal as a query failure"
        );
        analyzer.calls.store(0, Ordering::Relaxed);
        let mut graph = RequestLocalDirectImportGraph::new(&analyzer);
        assert!(!graph.ensure_forward(&analyzer, scope.token(), &analyzer.files, 3, 10, None));
        assert_eq!(
            graph.resolved_files(),
            2,
            "the pending suffix is not charged"
        );
        assert_eq!(
            analyzer.calls.load(Ordering::Relaxed),
            1,
            "no fallback replays the first file"
        );
        assert!(!graph.forward_relation_complete(&analyzer.files));
        assert!(!graph.reverse_relation_complete());
        assert!(graph.supports_source(&analyzer.files[0]));
        assert!(graph.supports_source(&analyzer.files[1]));
        assert!(graph.unsupported_languages().is_empty());
        assert!(!graph.has_cached_forward(&analyzer.files[1]));
        assert!(!graph.has_cached_forward(&analyzer.files[2]));
        assert_eq!(
            graph
                .imports_of(&analyzer.files[0])
                .into_iter()
                .collect::<HashSet<_>>(),
            HashSet::from_iter([analyzer.files[1].clone(), analyzer.files[2].clone()]),
        );
        assert!(!graph.ensure_forward(
            &analyzer,
            scope.token(),
            &[analyzer.files[2].clone()],
            10,
            10,
            None
        ));
        assert_eq!(
            graph.imports_of(&analyzer.files[2]),
            vec![analyzer.files[0].clone()]
        );
        assert_eq!(
            analyzer.calls.load(Ordering::Relaxed),
            2,
            "a later healthy source is resolved on demand"
        );
        assert_eq!(
            graph.resolved_files(),
            3,
            "later demand charges the pending file"
        );
        assert!(!graph.ensure_complete(&analyzer, scope.token(), 10, 10, None));
        assert!(!graph.is_complete());
        assert_eq!(
            graph.importers_of(&analyzer.files[1]),
            vec![analyzer.files[0].clone()]
        );
        assert!(
            analyzer
                .reported
                .lock()
                .unwrap()
                .iter()
                .any(|reason| matches!(
                    reason,
                    crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(_)
                ))
        );
        assert!(analyzer.reported.lock().unwrap().iter().any(|reason| reason.execution_cause() == Some(brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause::Provider)));

        drop(scope);
        analyzer.incomplete_after = None;
        let scope = AnalyzerQueryScope::new(&analyzer);
        assert!(!graph.ensure_complete(&analyzer, scope.token(), 10, 10, None));
        assert!(
            graph.reverse_relation_complete(),
            "a successful retry restores complete coverage"
        );
        assert_eq!(graph.importers_of(&analyzer.files[2]).len(), 2);
        drop(scope);
        analyzer.incomplete_after = Some(0);
        let scope = AnalyzerQueryScope::new(&analyzer);
        let mut limited_files = RequestLocalDirectImportGraph::new(&analyzer);
        assert!(limited_files.ensure_forward(
            &analyzer,
            scope.token(),
            &analyzer.files,
            2,
            10,
            None
        ));
        assert_eq!(
            limited_files.resolved_files(),
            1,
            "the unvisited suffix is not charged even when the file limit was exceeded"
        );
        assert!(!limited_files.has_cached_forward(&analyzer.files[1]));
        assert!(!limited_files.ensure_forward(
            &analyzer,
            scope.token(),
            &analyzer.files[1..2],
            2,
            10,
            None
        ));
        assert!(limited_files.forward_relation_complete(&analyzer.files[1..2]));
        assert_eq!(limited_files.resolved_files(), 2);
        drop(scope);
        analyzer.calls.store(0, Ordering::Relaxed);
        analyzer.incomplete_after = Some(usize::MAX);
        let scope = AnalyzerQueryScope::new(&analyzer);
        let mut bounded = RequestLocalDirectImportGraph::new(&analyzer);
        assert!(bounded.ensure_forward(&analyzer, scope.token(), &analyzer.files, 3, 1, None));
        assert_eq!(
            analyzer.calls.load(Ordering::Relaxed),
            1,
            "the refused edge stops later fact computation"
        );

        let mut cap_analyzer = FiniteImports::new(3, &[]);
        cap_analyzer.incomplete_after = Some(0);
        let scope = AnalyzerQueryScope::new(&cap_analyzer);
        let mut limited = RequestLocalDirectImportGraph::new(&cap_analyzer);
        let cap = limited.estimated_working_bytes().saturating_sub(1);
        let result = limited.resolve_complete_for_snapshot(
            &cap_analyzer,
            scope.token(),
            3,
            10,
            &CancellationToken::default(),
            cap,
        );
        assert!(
            result.exhausted && result.over_byte_budget,
            "an incomplete topology must not bypass the tight construction cap"
        );
        assert!(!result.reuse.is_content());
    }

    #[test]
    fn import_graph_file_budgets_are_inclusive() {
        use crate::analyzer::{AnalyzerQueryScope, QueryScope};
        let cancellation = CancellationToken::default();
        for count in [0usize, 3] {
            let analyzer = FiniteImports::new(count, &[]);
            let scope = AnalyzerQueryScope::new(&analyzer);
            for limit in [count.saturating_sub(1), count, count + 1] {
                let built = build_direct_import_topology(
                    &analyzer,
                    scope.token(),
                    &cancellation,
                    DirectImportTopologyLimits {
                        max_files: limit,
                        max_edges: 10,
                        construction_limit_bytes: 1024 * 1024,
                    },
                );
                assert_eq!(
                    matches!(built.outcome, DerivedLayerBuildOutcome::Complete { .. }),
                    count <= limit
                );
                let mut graph = RequestLocalDirectImportGraph::new(&analyzer);
                assert_eq!(
                    graph.ensure_complete(&analyzer, scope.token(), limit, 10, None),
                    count > limit
                );
                assert_eq!(graph.reverse_relation_complete(), count <= limit);
                if count <= limit {
                    analyzer.assert_projection(&graph);
                }
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11321: import graph work cuts omitted the refused file or edge dimension"
    )]
    fn import_graph_projection_and_incremental_completion_match_edge_set() {
        use crate::analyzer::{AnalyzerQueryScope, QueryScope};
        let analyzer = FiniteImports::new(5, &[(0, 1), (0, 3), (1, 2)]);
        let scope = AnalyzerQueryScope::new(&analyzer);
        let token = scope.token();
        let mut graph = RequestLocalDirectImportGraph::new(&analyzer);
        assert!(!graph.reverse_relation_complete());
        assert!(graph.ensure_complete(&analyzer, token, 2, 10, None));
        assert_eq!(graph.refused_file_charge(), Some((5, 2)));
        assert_eq!(graph.refused_edge_charge(), None);
        assert!(!graph.is_complete());
        assert!(!graph.reverse_relation_complete());
        assert!(!graph.ensure_complete(&analyzer, token, 5, 10, None));
        assert_eq!(graph.refused_file_charge(), None);
        assert_eq!(graph.refused_edge_charge(), None);
        assert!(graph.reverse_relation_complete());
        analyzer.assert_projection(&graph);
        let calls = analyzer.calls.load(Ordering::Relaxed);
        assert!(!graph.ensure_complete(&analyzer, token, 5, 10, None));
        assert_eq!(analyzer.calls.load(Ordering::Relaxed), calls);
        let mut fresh = RequestLocalDirectImportGraph::new(&analyzer);
        assert!(!fresh.ensure_forward(&analyzer, token, &analyzer.files, 5, 10, None));
        for file in &analyzer.files {
            assert_eq!(fresh.imports_of(file), graph.imports_of(file));
        }
        assert!(!fresh.ensure_complete(&analyzer, token, 5, 10, None));
        analyzer.assert_projection(&fresh);

        let cancellation = CancellationToken::default();
        let mut snapshot = RequestLocalDirectImportGraph::new(&analyzer);
        let resolution = snapshot.resolve_complete_for_snapshot(
            &analyzer,
            token,
            2,
            10,
            &cancellation,
            u64::MAX,
        );
        assert_eq!(
            (resolution.exhausted, resolution.over_byte_budget),
            (true, false)
        );
        assert!(!snapshot.is_complete());
        let calls = analyzer.calls.load(Ordering::Relaxed);
        assert!(!snapshot.ensure_complete(&analyzer, token, 5, 10, None));
        assert!(analyzer.calls.load(Ordering::Relaxed) > calls);
        analyzer.assert_projection(&snapshot);

        // A snapshot rejected by its edge budget also keeps the fallback incomplete.
        let built = build_direct_import_topology(
            &analyzer,
            token,
            &cancellation,
            DirectImportTopologyLimits {
                max_files: 5,
                max_edges: 1,
                construction_limit_bytes: 1024 * 1024,
            },
        );
        assert!(matches!(
            built.outcome,
            DerivedLayerBuildOutcome::Unavailable { .. }
        ));
        assert!(!built.fallback.unwrap().is_complete());

        let mut unsupported = FiniteImports::new(5, &[]);
        unsupported.unsupported = Some(4);
        let mut graph = RequestLocalDirectImportGraph::new(&unsupported);
        assert!(!graph.ensure_complete(&unsupported, token, 5, 10, None));
        assert!(graph.is_complete());
        assert!(!graph.reverse_relation_complete());
    }

    #[test]
    fn import_graph_forward_input_order_and_duplicates_do_not_spend_budget() {
        use crate::analyzer::{AnalyzerQueryScope, QueryScope};
        let analyzer = FiniteImports::new(2, &[(0, 1)]);
        let scope = AnalyzerQueryScope::new(&analyzer);
        for input in [vec![0, 1], vec![1, 0], vec![1, 0, 1, 0], vec![0, 0, 1]] {
            let files: Vec<_> = input
                .into_iter()
                .map(|id| analyzer.files[id].clone())
                .collect();
            let mut graph = RequestLocalDirectImportGraph::new(&analyzer);
            assert!(!graph.ensure_forward(&analyzer, scope.token(), &files, 2, 10, None));
            assert_eq!(graph.resolved_files(), 2);
            assert!(!graph.ensure_complete(&analyzer, scope.token(), 2, 10, None));
            analyzer.assert_projection(&graph);
            let mut selected = RequestLocalDirectImportGraph::new(&analyzer);
            assert!(!selected.ensure_forward_selected(
                &analyzer,
                scope.token(),
                &files,
                &HashMap::default(),
                2,
                10,
                None
            ));
            assert_eq!(selected.resolved_files(), 2);
            assert!(!selected.ensure_complete(&analyzer, scope.token(), 2, 10, None));
            analyzer.assert_projection(&selected);
        }
    }

    #[test]
    fn snapshot_cache_reuses_by_workspace_content_and_retains_both() {
        let cache = SnapshotDerivedLayerCache::new(1024 * 1024, &RetentionBudget::for_tests());
        let request = DerivedLayerRequest::complete_direct_import_topology();
        let cancellation = CancellationToken::default();
        let builds = AtomicUsize::new(0);

        let first = cache.acquire(
            &crate::analyzer::MultiAnalyzer::default(),
            request,
            content(1),
            &cancellation,
            || {
                builds.fetch_add(1, Ordering::Relaxed);
                complete_layer(128)
            },
            || true,
        );
        assert!(matches!(
            first,
            DerivedLayerAcquisition::Ready {
                lifecycle: DerivedLayerLifecycle::Built,
                ..
            }
        ));
        let second = cache.acquire(
            &crate::analyzer::MultiAnalyzer::default(),
            request,
            content(1),
            &cancellation,
            || {
                builds.fetch_add(1, Ordering::Relaxed);
                complete_layer(128)
            },
            || true,
        );
        assert!(matches!(
            second,
            DerivedLayerAcquisition::Ready {
                lifecycle: DerivedLayerLifecycle::Hit,
                ..
            }
        ));
        let changed = cache.acquire(
            &crate::analyzer::MultiAnalyzer::default(),
            request,
            content(2),
            &cancellation,
            || {
                builds.fetch_add(1, Ordering::Relaxed);
                complete_layer(128)
            },
            || true,
        );
        assert!(matches!(
            changed,
            DerivedLayerAcquisition::Ready {
                lifecycle: DerivedLayerLifecycle::Built,
                ..
            }
        ));
        assert_eq!(builds.load(Ordering::Relaxed), 2);
        assert_eq!(cache.len_for_test(), 2);

        let returned = cache.acquire(
            &crate::analyzer::MultiAnalyzer::default(),
            request,
            content(1),
            &cancellation,
            || panic!("returning to retained content must not rebuild"),
            || true,
        );
        assert!(matches!(
            returned,
            DerivedLayerAcquisition::Ready {
                lifecycle: DerivedLayerLifecycle::Hit,
                ..
            }
        ));
    }

    #[cfg(test)]
    /// A build whose workspace content moved while it ran is refused rather
    /// than published, even though its key names content the cache would
    /// otherwise be willing to retain.
    #[test]
    fn a_late_build_against_content_that_moved_is_never_published() {
        let cache = SnapshotDerivedLayerCache::new(1024 * 1024, &RetentionBudget::for_tests());
        let request = DerivedLayerRequest::complete_direct_import_topology();
        let cancellation = CancellationToken::default();
        let builds = AtomicUsize::new(0);

        let current = cache.acquire(
            &crate::analyzer::MultiAnalyzer::default(),
            request,
            content(2),
            &cancellation,
            || {
                builds.fetch_add(1, Ordering::Relaxed);
                complete_layer(128)
            },
            || true,
        );
        assert!(matches!(
            current,
            DerivedLayerAcquisition::Ready {
                lifecycle: DerivedLayerLifecycle::Built,
                ..
            }
        ));

        let delayed = cache.acquire(
            &crate::analyzer::MultiAnalyzer::default(),
            request,
            content(1),
            &cancellation,
            || {
                builds.fetch_add(1, Ordering::Relaxed);
                complete_layer(128)
            },
            || false,
        );
        assert!(matches!(
            delayed,
            DerivedLayerAcquisition::Unavailable { .. }
        ));
        assert_eq!(builds.load(Ordering::Relaxed), 2);
        assert_eq!(
            cache.len_for_test(),
            1,
            "only the acquisition whose content stayed current is retained"
        );

        let hit = cache.acquire(
            &crate::analyzer::MultiAnalyzer::default(),
            request,
            content(2),
            &cancellation,
            || {
                builds.fetch_add(1, Ordering::Relaxed);
                complete_layer(128)
            },
            || true,
        );
        assert!(matches!(
            hit,
            DerivedLayerAcquisition::Ready {
                lifecycle: DerivedLayerLifecycle::Hit,
                ..
            }
        ));
        assert_eq!(builds.load(Ordering::Relaxed), 2);
    }

    #[cfg(test)]
    #[test]
    fn cancelled_and_late_stale_builds_do_not_publish() {
        let cache = SnapshotDerivedLayerCache::new(1024 * 1024, &RetentionBudget::for_tests());
        let request = DerivedLayerRequest::complete_direct_import_topology();
        let cancelled = CancellationToken::default();
        cancelled.cancel();
        let acquisition = cache.acquire(
            &crate::analyzer::MultiAnalyzer::default(),
            request,
            content(1),
            &cancelled,
            || complete_layer(128),
            || true,
        );
        assert!(matches!(
            acquisition,
            DerivedLayerAcquisition::Cancelled { .. }
        ));
        assert_eq!(cache.len_for_test(), 0);

        let cancellation = CancellationToken::default();
        let stale = cache.acquire(
            &crate::analyzer::MultiAnalyzer::default(),
            request,
            content(1),
            &cancellation,
            || complete_layer(128),
            || false,
        );
        assert!(matches!(stale, DerivedLayerAcquisition::Unavailable { .. }));
        assert_eq!(cache.len_for_test(), 0);
    }

    #[cfg(test)]
    /// Milestone J (#2449): every reuse or rebuild decision is recorded, and a
    /// caller with no content identity widens to a rebuild with the typed
    /// reason rather than reusing a value it cannot prove current.
    #[test]
    fn every_decision_records_a_verdict_and_a_missing_identity_widens() {
        let cache = SnapshotDerivedLayerCache::new(1024 * 1024, &RetentionBudget::for_tests());
        let request = DerivedLayerRequest::complete_direct_import_topology();
        let cancellation = CancellationToken::default();

        cache.acquire(
            &crate::analyzer::MultiAnalyzer::default(),
            request,
            content(1),
            &cancellation,
            || complete_layer(128),
            || true,
        );
        cache.acquire(
            &crate::analyzer::MultiAnalyzer::default(),
            request,
            content(1),
            &cancellation,
            || panic!("warm acquisition must not rebuild"),
            || true,
        );
        cache.record_missing_content_identity(request);

        let (retained, invalidated) = cache.verdicts().totals();
        assert_eq!((1, 2), (retained, invalidated));
        let labels = cache
            .verdicts()
            .recent()
            .iter()
            .map(|verdict| verdict.stable_label())
            .collect::<Vec<_>>();
        assert_eq!(
            vec![
                "no_retained_artifact",
                "inputs_unchanged",
                "content_identity_evidence_missing",
            ],
            labels
        );
    }

    #[cfg(test)]
    #[test]
    fn unavailable_build_can_retry() {
        let cache = SnapshotDerivedLayerCache::new(1024 * 1024, &RetentionBudget::for_tests());
        let request = DerivedLayerRequest::complete_direct_import_topology();
        let cancellation = CancellationToken::default();
        let first = cache.acquire(
            &crate::analyzer::MultiAnalyzer::default(),
            request,
            content(1),
            &cancellation,
            || DerivedLayerBuildOutcome::Unavailable {
                reason: "incomplete".to_string(),
                over_budget: false,
                rejection_scope: None,
                metrics: DerivedLayerBuildMetrics::default(),
            },
            || true,
        );
        assert!(matches!(first, DerivedLayerAcquisition::Unavailable { .. }));
        let retry = cache.acquire(
            &crate::analyzer::MultiAnalyzer::default(),
            request,
            content(1),
            &cancellation,
            || complete_layer(128),
            || true,
        );
        assert!(matches!(
            retry,
            DerivedLayerAcquisition::Ready {
                lifecycle: DerivedLayerLifecycle::Built,
                ..
            }
        ));
    }

    #[cfg(test)]
    #[test]
    fn auto_rejections_keep_incomparable_request_budgets_and_snapshot_failures() {
        let cache = SnapshotDerivedLayerCache::new(1024 * 1024, &RetentionBudget::for_tests());
        let request = DerivedLayerRequest::complete_direct_import_topology();
        let workspace_content = content(1);

        cache.record_auto_rejection(
            request,
            workspace_content,
            10,
            100,
            DerivedLayerRejectionScope::RequestBudget,
        );
        cache.record_auto_rejection(
            request,
            workspace_content,
            100,
            10,
            DerivedLayerRejectionScope::RequestBudget,
        );

        // Each Pareto point suppresses only budgets it dominates.
        assert!(!cache.observe_auto_reuse_opportunity(request, workspace_content, 5, 50));
        assert!(!cache.observe_auto_reuse_opportunity(request, workspace_content, 50, 5));
        assert!(!cache.observe_auto_reuse_opportunity(request, workspace_content, 50, 50));
        assert!(cache.observe_auto_reuse_opportunity(request, workspace_content, 50, 50));

        cache.record_auto_rejection(
            request,
            workspace_content,
            usize::MAX,
            usize::MAX,
            DerivedLayerRejectionScope::SnapshotBudget,
        );
        assert!(!cache.observe_auto_reuse_opportunity(
            request,
            workspace_content,
            usize::MAX,
            usize::MAX
        ));
    }

    fn wait_for_follower(cache: &SnapshotDerivedLayerCache) {
        brokk_bifrost_core::test_support::wait_for_nonzero_count(
            || cache.waiting_count_for_test(content(1)),
            "same-key derived request did not enter the single-flight wait",
        );
    }

    #[cfg(test)]
    #[test]
    fn same_key_builds_once_and_cancelled_follower_does_not_cancel_leader() {
        let cache = Arc::new(SnapshotDerivedLayerCache::new(
            1024 * 1024,
            &RetentionBudget::for_tests(),
        ));
        let request = DerivedLayerRequest::complete_direct_import_topology();
        let builds = Arc::new(AtomicUsize::new(0));
        let (leader_started_tx, leader_started_rx) = mpsc::channel();
        let (release_leader_tx, release_leader_rx) = mpsc::channel();

        let leader_cache = Arc::clone(&cache);
        let leader_builds = Arc::clone(&builds);
        let leader = thread::spawn(move || {
            leader_cache.acquire(
                &crate::analyzer::MultiAnalyzer::default(),
                request,
                content(1),
                &CancellationToken::default(),
                || {
                    leader_builds.fetch_add(1, Ordering::Relaxed);
                    leader_started_tx.send(()).expect("signal leader start");
                    release_leader_rx.recv().expect("release leader");
                    complete_layer(128)
                },
                || true,
            )
        });
        leader_started_rx.recv().expect("leader started");

        let follower_cancellation = CancellationToken::default();
        let follower_token = follower_cancellation.clone();
        let follower_cache = Arc::clone(&cache);
        let follower_builds = Arc::clone(&builds);
        let follower = thread::spawn(move || {
            follower_cache.acquire(
                &crate::analyzer::MultiAnalyzer::default(),
                request,
                content(1),
                &follower_token,
                || {
                    follower_builds.fetch_add(1, Ordering::Relaxed);
                    complete_layer(128)
                },
                || true,
            )
        });
        wait_for_follower(&cache);
        follower_cancellation.cancel();
        let cancelled = follower.join().expect("cancelled follower");
        assert!(matches!(
            cancelled,
            DerivedLayerAcquisition::Cancelled { .. }
        ));

        release_leader_tx.send(()).expect("release leader build");
        let built = leader.join().expect("leader thread");
        assert!(matches!(
            built,
            DerivedLayerAcquisition::Ready {
                lifecycle: DerivedLayerLifecycle::Built,
                ..
            }
        ));
        assert_eq!(builds.load(Ordering::Relaxed), 1);

        let hit = cache.acquire(
            &crate::analyzer::MultiAnalyzer::default(),
            request,
            content(1),
            &CancellationToken::default(),
            || {
                builds.fetch_add(1, Ordering::Relaxed);
                complete_layer(128)
            },
            || true,
        );
        assert!(matches!(
            hit,
            DerivedLayerAcquisition::Ready {
                lifecycle: DerivedLayerLifecycle::Hit,
                ..
            }
        ));
        assert_eq!(builds.load(Ordering::Relaxed), 1);
    }
    #[test]
    fn import_graph_foreign_and_unvisited_sources_preserve_indexed_edges() {
        use crate::analyzer::{AnalyzerQueryScope, QueryScope};
        for count in [0, 2] {
            let edges = if count == 0 { vec![] } else { vec![(0, 1)] };
            let analyzer = FiniteImports::new(count, &edges);
            let scope = AnalyzerQueryScope::new(&analyzer);
            let foreign = ProjectFile::new(std::env::temp_dir(), "foreign.java");
            let graph = RequestLocalDirectImportGraph::new(&analyzer);
            for file in analyzer.files.iter().chain(std::iter::once(&foreign)) {
                assert!(graph.imports_of(file).is_empty());
            }
            // Vary the finite foreign-source relation and input order. Freezing
            // must preserve all indexed edges regardless of hash iteration.
            for foreign_count in 1..=16 {
                let mut graph = RequestLocalDirectImportGraph::new(&analyzer);
                let mut files = analyzer.files.clone();
                files.extend((0..foreign_count).map(|index| {
                    ProjectFile::new(std::env::temp_dir(), format!("foreign{index}.java"))
                }));
                files.rotate_left(foreign_count);
                assert!(!graph.ensure_forward(&analyzer, scope.token(), &files, 100, 100, None));
                graph.freeze();
                analyzer.assert_projection(&graph);
            }
            let built = build_direct_import_topology(
                &analyzer,
                scope.token(),
                &CancellationToken::default(),
                DirectImportTopologyLimits {
                    max_files: 100,
                    max_edges: 100,
                    construction_limit_bytes: 1024 * 1024,
                },
            );
            let DerivedLayerBuildOutcome::Complete {
                layer: DerivedLayer::DirectImportTopology(topology),
                ..
            } = built.outcome
            else {
                panic!("complete topology")
            };
            assert_eq!(topology.imports_of(&foreign), None);
            for (id, file) in analyzer.files.iter().enumerate() {
                let expected: Vec<_> = edges
                    .iter()
                    .filter(|(source, _)| *source == id)
                    .map(|(_, target)| analyzer.files[*target].clone())
                    .collect();
                assert_eq!(topology.imports_of(file), Some(expected));
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support;
