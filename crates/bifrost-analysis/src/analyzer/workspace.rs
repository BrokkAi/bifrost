use crate::analyzer::multi_analyzer::WorkspaceBuildContext;
use crate::analyzer::multi_analyzer::build_language_delegate;
use crate::analyzer::semantic::SemanticIrVersionCurrent;
use crate::analyzer::semantic_model::catalog::ActivationPublicationReceipt;
use brokk_bifrost_core::analyzer::project::AsProject;
use brokk_bifrost_core::analyzer::project_reads::{
    PathObservation, WorkspacePathKind, publish_directory_kind, publish_path_observation,
};
pub use brokk_bifrost_store_api::traits::PendingCandidateFence;

/// Admission of an artifact to the shared composed flow search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompositionReadiness {
    Ready,
    Language,
    NoRows,
}

/// Whether the language certifies the caller inventory used by composition.
pub fn composition_language_supported(
    key: &crate::analyzer::semantic::SemanticArtifactKey,
) -> bool {
    use crate::analyzer::semantic::SemanticLanguage;
    matches!(key.language(), SemanticLanguage::Standard(language)
        if crate::analyzer::languages::language_support(language)
            .is_some_and(|support| support.certifies_caller_inventory()))
}

use crate::analyzer::semantic_model::ActivationInputs;
use crate::analyzer::semantic_model::DependencyDiscoveryEvidence;
use crate::analyzer::semantic_model::DependencyDiscoveryOutcome;
use crate::analyzer::semantic_model::DependencyPackLimits;
use crate::analyzer::semantic_model::DependencyPackPreparationOutcome;
use crate::analyzer::semantic_model::DependencyResolver;
use crate::analyzer::semantic_model::DependencyResolverBounds;
use crate::analyzer::semantic_model::PendingDependencyPackAcquisition;
use crate::analyzer::semantic_model::RuntimeArtifactPublication;
use crate::analyzer::semantic_model::SemanticModelActivationEvidence;
use crate::analyzer::semantic_model::SemanticModelActivationPersistence;
use crate::analyzer::semantic_model::SemanticModelActivationRequest;
use crate::analyzer::semantic_model::SemanticModelRuntimeOutcome;
use crate::analyzer::semantic_model::SemanticPackCatalog;
use crate::analyzer::semantic_model::SubprocessPolicy;
use crate::analyzer::semantic_model::acquire_active_semantic_models_with_inputs;
use crate::analyzer::semantic_model::prepare_installed_dependency_packs_for_release;

use brokk_bifrost_store_api::error::StoreError;

use crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership;
use crate::analyzer::tree_sitter_analyzer::WorkspaceBuildSnapshot;
use brokk_bifrost_core::analyzer::tree_identity::HostExternalContext;

use crate::analyzer::AnalyzerBuildTierAccess;
use crate::analyzer::AnalyzerConfig;
use crate::analyzer::AnalyzerDelegate;
use crate::analyzer::BuildProgress;
use crate::analyzer::IAnalyzer;
use crate::analyzer::Language;
use crate::analyzer::MultiAnalyzer;
use crate::analyzer::Project;
use crate::analyzer::ProjectFile;
use crate::analyzer::RevisionBlobIdentities;

use crate::hash::HashMap;

use crate::profiling;

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use std::panic::AssertUnwindSafe;

use std::path::Path;
use std::path::PathBuf;

use std::sync::Arc;

pub use crate::analyzer::semantic::SemanticArtifactSourceOutcome;

/// A selected proof's source, held on its request's resident-source ledger.
/// The budget retains only a weak owner; dropping this value releases the hold
/// through normal ledger reconciliation, including on early returns.
#[doc(hidden)]
pub struct HeldSemanticArtifactSourceSnapshot {
    snapshot: Arc<crate::analyzer::semantic::SemanticArtifactSourceSnapshot>,
}

impl HeldSemanticArtifactSourceSnapshot {
    pub fn key(&self) -> &crate::analyzer::semantic::SemanticArtifactKey {
        self.snapshot.key()
    }

    pub fn source(&self) -> &str {
        self.snapshot.source()
    }
}

/// The repository's shared content-addressed analyzer cache, opened once for a
/// request that analyzes immutable revisions of that repository.
///
/// Parsed facts are keyed by Git blob id and language storage key, not by
/// workspace, so a revision image can read every blob the cache already holds
/// -- from the live worktree, a linked worktree, or an earlier revision
/// request -- and contributes the ones it had to parse back to all of them.
/// The cache location resolves from the *original* repository root through the
/// standard funnel; a revision image's own root is a self-deleting export
/// directory and must never be used to derive it.
#[doc(hidden)]
pub struct SharedAnalyzerCache {
    store: Arc<crate::analyzer::store::AnalyzerStore>,
}

impl SharedAnalyzerCache {
    /// Open the persisted cache serving `repository_root` for a caller that
    /// passes each operation's own cancellation token to the build.
    ///
    /// Sharing one cache must not share a deadline: two concurrent views of the
    /// same repository each wait for the cache's cross-process build lock under
    /// their own token, so cancelling either operation leaves the other
    /// running (#14874). This opener therefore stores no token at all.
    pub fn open_shared(
        repository_root: &Path,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<Self, StoreError> {
        if !brokk_bifrost_core::gitblob::has_object_database(repository_root) {
            return Err(StoreError::new(format!(
                "{} is not inside a git repository, so it has no shared analyzer cache to serve immutable revision analysis",
                repository_root.display()
            )));
        }
        let db_path = crate::analyzer::store::analyzer_db_path(repository_root);
        let store = brokk_bifrost_resolution_api::backend::store_backend().open_persistent_with_config(&db_path, &Default::default(), budget).map_err(
            |error| {
                error.context(format!(
                    "opening the shared analyzer cache at {} for immutable revision analysis; this cache is derived state, so remove {} and retry to rebuild it, or set BIFROST_CACHE_ROOT to relocate it off a read-only checkout",
                    db_path.display(),
                    db_path.display(),
                ))
            },
        )?;
        Ok(Self { store })
    }

    fn store(&self) -> Arc<crate::analyzer::store::AnalyzerStore> {
        Arc::clone(&self.store)
    }

    pub fn retention_budget(&self) -> &brokk_bifrost_core::retention_budget::RetentionBudget {
        self.store.retention_budget()
    }

    /// Claim the workspace projection rows an immutable image at `image_root`
    /// is about to publish, so they are removed when the request ends.
    #[doc(hidden)]
    pub fn claim_revision_workspace(&self, image_root: &Path) -> WorkspaceProjectionLease {
        WorkspaceProjectionLease::new(
            self.store(),
            // Resolved now, while the export directory still exists:
            // `WorkspaceId::for_root` canonicalizes, and a canonicalization
            // that fails after the directory is unlinked would produce a
            // different identity than the build published under.
            brokk_bifrost_store_api::snapshot::WorkspaceId::for_root(image_root),
        )
    }
}

/// The workspace projection rows one session publishes into a shared cache,
/// removed when this value drops. Scoped live projects retain this lease in
/// their analyzer contexts; immutable revision exports retain it with the image.
///
/// Query paths mount a workspace's files through `workspace_heads` and
/// `workspace_file_versions`, so a revision image must publish them to be
/// queryable at all -- declaration lookup, package resolution and path-symbol
/// resolution all read those rows. They describe a session's file set rather
/// than a live workspace, though, so leaving them behind would
/// grow the shared cache by one whole file listing per request forever. The
/// parsed blob facts the same build published are keyed by content and stay:
/// those are the reusable asset.
#[doc(hidden)]
pub struct WorkspaceProjectionLease {
    store: Arc<crate::analyzer::store::AnalyzerStore>,
    workspace_id: brokk_bifrost_store_api::snapshot::WorkspaceId,
}

impl WorkspaceProjectionLease {
    pub(crate) fn new(
        store: Arc<crate::analyzer::store::AnalyzerStore>,
        workspace_id: brokk_bifrost_store_api::snapshot::WorkspaceId,
    ) -> Self {
        // Ephemeral stores can also be shared by retained snapshots. Their
        // request projections need the same cleanup as persistent stores.
        Self {
            store,
            workspace_id,
        }
    }
}

impl Drop for WorkspaceProjectionLease {
    fn drop(&mut self) {
        if let Err(error) = self.store.delete_workspace_projection(&self.workspace_id) {
            eprintln!(
                "bifrost: could not drop the session's workspace projection rows from the \
                 shared analyzer cache; they will be reclaimed when this language's analysis \
                 generation next changes: {error}"
            );
        }
    }
}

/// Holds a session head until the last owner releases the view. Revision pins
/// then protect readers until lease-aware collection can retire the rows.
pub struct SessionHeadLease {
    store: Arc<crate::analyzer::store::AnalyzerStore>,
    workspace_id: brokk_bifrost_store_api::snapshot::WorkspaceId,
    marker: Option<brokk_bifrost_core::cache_leases::SessionHeadMarker>,
}

impl SessionHeadLease {
    fn new(
        store: Arc<crate::analyzer::store::AnalyzerStore>,
        workspace_id: brokk_bifrost_store_api::snapshot::WorkspaceId,
    ) -> Result<Self, StoreError> {
        let marker = store
            .db_path()
            .map(|db_path| {
                brokk_bifrost_core::cache_leases::SessionHeadMarker::acquire(
                    db_path,
                    workspace_id.as_str(),
                )
                .map_err(StoreError::new)
            })
            .transpose()?;
        Ok(Self {
            store,
            workspace_id,
            marker,
        })
    }
}

impl Drop for SessionHeadLease {
    fn drop(&mut self) {
        match self.store.clear_workspace_heads(&self.workspace_id) {
            Ok(_) => {
                if let Some(marker) = self.marker.take()
                    && let Err(error) = marker.remove()
                {
                    eprintln!("bifrost: could not remove session workspace marker: {error}");
                }
            }
            Err(error) => {
                eprintln!("bifrost: could not clear session workspace heads: {error}");
            }
        }
    }
}

/// The immutable authority one [`PinnedTreeView`] answers from.
///
/// A pinned view is one generation of one project, held still while other
/// sessions advance their own. This value names everything that generation
/// depends on, so a caller can record what it read (the project view, the
/// membership listing, the configuration, the per-language revisions and their
/// projection incarnations) without reaching back into a live analyzer that may
/// already describe the next generation.
#[doc(hidden)]
pub struct TreeViewAuthority {
    project: Arc<dyn Project>,
    membership: Option<Arc<GenerationWorkspaceMembership>>,
    config: AnalyzerConfig,
    requested_languages: Option<BTreeSet<Language>>,
    host_external_context: Option<HostExternalContext>,
    snapshots: Arc<brokk_bifrost_store_api::snapshot::WorkspaceSnapshots>,
    incarnations: Arc<brokk_bifrost_store_api::snapshot::WorkspaceProjectionIncarnations>,
}

impl TreeViewAuthority {
    /// The project this view reads. A live source is accepted only when its
    /// bytes match the view's selected OID; immutable tree projects read Git.
    pub fn project(&self) -> &Arc<dyn Project> {
        &self.project
    }

    /// The generation membership this view was built from, when it captured
    /// one.
    pub fn membership(&self) -> Option<&Arc<GenerationWorkspaceMembership>> {
        self.membership.as_ref()
    }

    /// The configuration the view was analyzed under.
    pub fn config(&self) -> &AnalyzerConfig {
        &self.config
    }

    /// Where the host keeps the untracked documents a tree project cannot
    /// hold, when the project declares one.
    pub fn host_external_context(&self) -> Option<&HostExternalContext> {
        self.host_external_context.as_ref()
    }

    /// Every storage language's selected `(workspace_id, lang, generation,
    /// revision)` across all present delegates, JVM siblings included.
    pub fn snapshots(&self) -> &Arc<brokk_bifrost_store_api::snapshot::WorkspaceSnapshots> {
        &self.snapshots
    }

    /// The projection incarnation of each selected snapshot, captured from the
    /// store when the view was pinned.
    pub fn incarnations(
        &self,
    ) -> &Arc<brokk_bifrost_store_api::snapshot::WorkspaceProjectionIncarnations> {
        &self.incarnations
    }
}

#[doc(hidden)]
pub type FrozenProjectionLease = Box<dyn brokk_bifrost_store_api::traits::FrozenProjectionGuard>;

/// A [`WorkspaceAnalyzer`] frozen onto one generation, with the cache leases
/// that keep that generation alive.
///
/// The view holds the analyzer, its [`TreeViewAuthority`], the
/// `<db>.leases/` revision pins that stop cache collection from retiring the
/// selected revisions, and any session head lease and live projection lease.
/// Dropping the last session head lease clears its heads; dropping a live
/// projection lease removes that projection. A caller that splits the view must
/// keep its handles alongside the analyzer (see [`Self::into_parts`]).
#[doc(hidden)]
pub struct PinnedTreeView {
    analyzer: WorkspaceAnalyzer,
    authority: Arc<TreeViewAuthority>,
    paths: Option<Arc<super::PinnedPathIndex>>,
    _head_lease: Option<Arc<SessionHeadLease>>,
    _frozen_projection: Option<FrozenProjectionLease>,
    _revision_pins: Vec<crate::analyzer::store::RevisionPin>,
    _projection_lease: Option<Arc<WorkspaceProjectionLease>>,
}

/// The parts of a [`PinnedTreeView`], for a caller that must store the analyzer
/// somewhere that cannot hold the view itself.
///
/// The pins and leases retain what the view held. Keep them together for as
/// long as the analyzer lives so its revisions and projection remain usable.
#[doc(hidden)]
pub struct PinnedTreeViewParts {
    pub analyzer: WorkspaceAnalyzer,
    pub authority: Arc<TreeViewAuthority>,
    pub head_lease: Option<Arc<SessionHeadLease>>,
    pub revision_pins: Vec<crate::analyzer::store::RevisionPin>,
    pub projection_lease: Option<Arc<WorkspaceProjectionLease>>,
    pub frozen_projection: Option<FrozenProjectionLease>,
}

impl PinnedTreeView {
    /// Whether this view has begun a live read of an unidentified file.
    pub fn has_read_live_unindexed(&self) -> bool {
        self.paths
            .as_ref()
            .is_some_and(|paths| paths.has_read_live_unindexed())
    }

    /// Construct the #15039 reconcile input for these changed paths.
    pub fn paired_reconcile_input(
        &self,
        head: &PinnedTreeView,
        changed_paths: &[String],
        cancellation: &crate::CancellationToken,
    ) -> Result<brokk_bifrost_resolution_api::paired_view::PairedViewReconcileInput, StoreError>
    {
        use brokk_bifrost_resolution_api::paired_view::{
            BlobPublicationStamp, PairedPathChange, PairedViewReconcileInput, PlacedOid,
        };
        use brokk_bifrost_store_api::snapshot::PinnedWorkspaceInputKind;
        let base_store = self
            .store()
            .ok_or_else(|| StoreError::new("base view has no store"))?;
        let head_store = head
            .store()
            .ok_or_else(|| StoreError::new("head view has no store"))?;
        if !Arc::ptr_eq(base_store, head_store) {
            return Err(StoreError::new("paired views must share a store"));
        }
        let changed: BTreeSet<_> = changed_paths.iter().cloned().collect();
        let mut storage_languages = BTreeMap::new();
        for view in [self, head] {
            if let WorkspaceAnalyzer::Multi(analyzer) = &view.analyzer {
                for producer in analyzer
                    .delegates()
                    .values()
                    .flat_map(|d| d.paired_stamp_producers())
                {
                    storage_languages.insert(producer.storage_language, producer.language);
                }
            }
        }
        type PlacementPair = (Option<PlacedOid>, Option<PlacedOid>);
        let mut entries: BTreeMap<(String, String, bool), PlacementPair> = BTreeMap::new();
        let mut head_placements = Vec::new();
        for (is_head, view) in [(false, self), (true, head)] {
            for snapshot in view.snapshots().values() {
                for placement in
                    base_store.selected_placements(snapshot, changed_paths, cancellation)?
                {
                    let key = (
                        placement.rel_path.clone(),
                        placement.storage_language.clone(),
                        false,
                    );
                    let value = PlacedOid {
                        storage_language: placement.storage_language.clone(),
                        oid: placement.blob_oid,
                    };
                    let pair = entries.entry(key).or_default();
                    if is_head {
                        pair.1 = Some(value);
                        head_placements.push(placement);
                    } else {
                        pair.0 = Some(value);
                    }
                }
                for row in base_store.selected_configuration_inputs_at_paths(
                    snapshot,
                    changed_paths,
                    cancellation,
                )? {
                    if row.input_kind != PinnedWorkspaceInputKind::Configuration
                        || row.file_present == Some(false)
                        || !changed.contains(&row.rel_path)
                    {
                        continue;
                    }
                    let Some(language) = storage_languages.get(&snapshot.lang) else {
                        return Err(StoreError::new(format!(
                            "missing configuration producer for {}",
                            snapshot.lang
                        )));
                    };
                    if !crate::analyzer::store::WorkspaceConfigurationInput::is_native_input(
                        *language,
                        Path::new(&row.rel_path),
                    ) {
                        continue;
                    }
                    let key = (row.rel_path, snapshot.lang.clone(), true);
                    let value = PlacedOid {
                        storage_language: snapshot.lang.clone(),
                        oid: row.blob_oid,
                    };
                    let pair = entries.entry(key).or_default();
                    if is_head {
                        pair.1 = Some(value);
                    } else {
                        pair.0 = Some(value);
                    }
                }
            }
        }
        let mut paths = Vec::new();
        let mut manifests = Vec::new();
        let mut foreign = Vec::new();
        for ((rel_path, language, manifest), (base, next)) in entries {
            let index = paths.len();
            if manifest {
                manifests.push(index);
            } else {
                let file = ProjectFile::new(
                    head.authority.project().root().to_path_buf(),
                    Path::new(&rel_path),
                );
                let mut owners = BTreeSet::new();
                for view in [self, head] {
                    if let WorkspaceAnalyzer::Multi(analyzer) = &view.analyzer {
                        for (candidate, delegate) in analyzer.delegates() {
                            if (*candidate == file.language()
                                || delegate.analyzer().is_analyzed(&file))
                                && let Some(owner) = delegate.primary_storage_language(&file)
                            {
                                owners.insert(owner);
                            }
                        }
                    }
                }
                if owners.len() != 1 {
                    return Err(StoreError::new(format!(
                        "cannot determine unique primary storage language for {rel_path:?}: {owners:?}"
                    )));
                }
                if !owners.contains(language.as_str()) {
                    foreign.push(index);
                }
            }
            paths.push(PairedPathChange {
                base,
                head: next,
                rel_path,
            });
        }
        let mut stamps = Vec::new();
        let generations = head
            .snapshots()
            .iter()
            .map(|(lang, snapshot)| (lang.clone(), snapshot.generation))
            .collect();
        if let WorkspaceAnalyzer::Multi(analyzer) = &head.analyzer {
            for producer in analyzer
                .delegates()
                .values()
                .flat_map(|delegate| delegate.paired_stamp_producers())
            {
                let Some(snapshot) = head.snapshots().get(&producer.storage_language) else {
                    continue;
                };
                let placements: Vec<_> = head_placements
                    .iter()
                    .filter(|p| p.storage_language == producer.storage_language)
                    .collect();
                let requests: Vec<_> = placements
                    .iter()
                    .map(|p| {
                        brokk_bifrost_resolution_api::store_api::CompleteAnalysisBlobRequest::new(
                            brokk_bifrost_core::gitblob::BlobKey {
                                oid: p.blob_oid,
                                lang: p.storage_language.clone(),
                                variant: p.parse_variant,
                            },
                            Vec::<String>::new(),
                        )
                    })
                    .collect();
                let missing = base_store
                    .missing_published_complete_analysis_blob_keys_at_generations_for_epoch(
                        &requests,
                        &generations,
                        producer.language,
                        producer.resolution_epoch,
                    )?;
                for (placement, request) in placements.into_iter().zip(requests) {
                    stamps.push(BlobPublicationStamp {
                        storage_language: placement.storage_language.clone(),
                        parse_variant: placement.parse_variant,
                        oid: placement.blob_oid,
                        generation: snapshot.generation,
                        analysis_epoch: producer.analysis_epoch,
                        resolution_epoch: producer.resolution_epoch,
                        facts_published: !missing.iter().any(|item| item.key() == request.key()),
                    });
                }
            }
        }
        if stamps.len() != head_placements.len() {
            return Err(StoreError::new(
                "paired view has missing or overlapping producer authorities",
            ));
        }
        Ok(PairedViewReconcileInput {
            base: self.snapshots().as_ref().clone(),
            head: head.snapshots().as_ref().clone(),
            paths,
            manifests,
            foreign,
            stamps,
            base_incarnations: self.incarnations().as_ref().clone(),
            head_incarnations: head.incarnations().as_ref().clone(),
        })
    }
    /// The shared store that owns this view's selected revisions.
    pub fn store(&self) -> Option<&Arc<crate::analyzer::store::AnalyzerStore>> {
        self.analyzer.store()
    }

    /// Leases protecting this view's selected revisions.
    pub fn revision_pins(&self) -> &[crate::analyzer::store::RevisionPin] {
        &self._revision_pins
    }

    pub(crate) fn freeze_owned_projection(&mut self) {
        let context = match &self.analyzer {
            WorkspaceAnalyzer::Empty(analyzer) => analyzer.build_context.as_deref(),
            WorkspaceAnalyzer::Multi(analyzer) => analyzer.build_context(),
        }
        .expect("a pinned view has a build context");
        let context = context.store_context();
        self._frozen_projection = Some(
            context
                .store
                .freeze_workspace_projection(&context.workspace_id),
        );
    }

    /// The pinned analyzer.
    pub fn analyzer(&self) -> &WorkspaceAnalyzer {
        &self.analyzer
    }

    /// The pinned analyzer, named for callers that also read the authority.
    pub fn as_workspace_analyzer(&self) -> &WorkspaceAnalyzer {
        &self.analyzer
    }

    /// The immutable authority this view answers from.
    pub fn authority(&self) -> &Arc<TreeViewAuthority> {
        &self.authority
    }

    /// Every storage language's selected revision, JVM siblings included.
    pub fn snapshots(&self) -> &Arc<brokk_bifrost_store_api::snapshot::WorkspaceSnapshots> {
        self.authority.snapshots()
    }

    /// The captured projection incarnation of each selected revision.
    pub fn incarnations(
        &self,
    ) -> &Arc<brokk_bifrost_store_api::snapshot::WorkspaceProjectionIncarnations> {
        self.authority.incarnations()
    }

    /// Source bytes this view retained because its project can no longer
    /// re-read them. `None` for an immutable tree project and for a view that
    /// retained none, and empty for a clean Git checkout.
    pub fn pinned_source_bytes(
        &self,
    ) -> Option<&crate::analyzer::tree_sitter_analyzer::PinnedSourceBytes> {
        self.analyzer.pinned_source_bytes()
    }

    /// Whether the view refuses every live-disk source read.
    pub fn pins_source_against_live_disk(&self) -> bool {
        self.analyzer.pins_source_against_live_disk()
    }

    /// Split the view, keeping its retention handles with its analyzer.
    pub fn into_parts(self) -> PinnedTreeViewParts {
        PinnedTreeViewParts {
            analyzer: self.analyzer,
            authority: self.authority,
            head_lease: self._head_lease,
            revision_pins: self._revision_pins,
            projection_lease: self._projection_lease,
            frozen_projection: self._frozen_projection,
        }
    }
}

/// Two simultaneously retained immutable tree views.
pub struct PairedTreeViews {
    pub base: PinnedTreeView,
    pub head: PinnedTreeView,
}

/// A language context reads configuration from its selected SQL revision.
/// Source reads and listing ownership remain with the caller's project. Rust
/// naming retains selected Cargo manifests, and a missing selected input
/// never falls back to a file that happens to remain on disk.
/// Store failures mark only the observing query; memoized consumers above it
/// are tracked separately.
pub(crate) struct SelectedConfigurationProject {
    project_reads: brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot,
    project: Arc<dyn Project>,
    language: Language,
    source: Arc<dyn ConfigurationSource>,
    naming_source: Option<StoredManifestSource>,
    publication: Option<SelectedConfigurationPublication>,
}

struct SelectedConfigurationPublication {
    store: Arc<crate::analyzer::store::AnalyzerStore>,
    snapshot: brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
    _projection_lease: Option<Arc<WorkspaceProjectionLease>>,
}

enum BoundedConfigurationRead {
    Missing,
    TooLarge,
    Bytes(Vec<u8>),
}

trait ConfigurationSource: Send + Sync {
    fn selected_view(
        &self,
    ) -> Option<Box<dyn brokk_bifrost_core::analyzer::project::SelectedConfigurationView + '_>>
    {
        None
    }
    fn selected_failure_counter(
        &self,
    ) -> Option<&brokk_bifrost_core::analyzer::configuration::SelectedFailureCounter> {
        None
    }
    fn lists_path(&self, _path: &str) -> bool {
        false
    }
    fn retained_bytes(&self) -> usize {
        0
    }
    fn bytes(&self, path: &str) -> std::io::Result<Option<Vec<u8>>>;
    /// The held file's length, without copying or loading its bytes.
    fn byte_len(&self, path: &str) -> std::io::Result<Option<u64>>;
    /// Whether this provider holds the file, without copying its bytes.
    fn presence(&self, path: &str) -> std::io::Result<bool> {
        self.bytes(path).map(|bytes| bytes.is_some())
    }
    /// One decision on a path's coordinate: held, absent, or selected as
    /// unavailable. An unavailable path is never absent and is never decided
    /// by a live disk read. An error proves neither presence nor absence.
    fn coordinate_status(
        &self,
        path: &str,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::configuration::SelectedCoordinateStatus>
    {
        use brokk_bifrost_core::analyzer::configuration::SelectedCoordinateStatus as Status;
        self.presence(path)
            .map(|held| if held { Status::Held } else { Status::Absent })
    }
    /// The held bytes when they fit `max_bytes`, decided on the held length
    /// before any copy of the body.
    fn read_bounded(
        &self,
        path: &str,
        max_bytes: usize,
    ) -> std::io::Result<BoundedConfigurationRead> {
        let Some(len) = self.byte_len(path)? else {
            return Ok(BoundedConfigurationRead::Missing);
        };
        if len > u64::try_from(max_bytes).unwrap_or(u64::MAX) {
            return Ok(BoundedConfigurationRead::TooLarge);
        }
        Ok(self.bytes(path)?.map_or(
            BoundedConfigurationRead::Missing,
            BoundedConfigurationRead::Bytes,
        ))
    }
    /// Whether a held file certifies its own coordinate without disk. Only a
    /// provider whose inputs were admitted by the typed selected-view
    /// admission when captured, and are immutable afterwards, may say so.
    /// Otherwise a refusal of the coordinate by the project view is terminal.
    fn admits_held_coordinates(&self) -> bool {
        false
    }
    /// Whether the provider holds a file strictly below `directory`.
    fn holds_file_below(&self, _directory: &str) -> bool {
        false
    }
    fn bytes_with_conn(
        &self,
        _conn: &dyn brokk_bifrost_core::analyzer::pinned_reads::PinnedSelectionReads,
        path: &str,
    ) -> std::io::Result<Option<Vec<u8>>> {
        self.bytes(path)
    }
}

/// The build's configuration capture, indexed by relative path once so each
/// naming probe is a lookup rather than a scan of every captured input.
struct CapturedConfigurationSource {
    inputs: Arc<Vec<crate::analyzer::store::WorkspaceConfigurationInput>>,
    present: HashMap<String, usize>,
    unavailable: HashMap<String, crate::analyzer::store::UnavailableConfigurationCause>,
    source_paths: std::collections::HashSet<String>,
}

struct CapturedConfigurationView<'a> {
    source: &'a CapturedConfigurationSource,
    unavailable: std::sync::atomic::AtomicBool,
}

impl brokk_bifrost_core::analyzer::project::SelectedConfigurationView
    for CapturedConfigurationView<'_>
{
    fn observed_unavailable(&self) -> bool {
        self.unavailable.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn lists_path(&self, path: &Path) -> bool {
        if path.as_os_str().is_empty() {
            return false;
        }
        let Some(key) = exact_coordinate_key(path) else {
            self.unavailable
                .store(true, std::sync::atomic::Ordering::Relaxed);
            return false;
        };
        if self.source.unavailable_at_or_above(&key).is_some() {
            self.unavailable
                .store(true, std::sync::atomic::Ordering::Relaxed);
            return false;
        }
        self.source.source_paths.contains(&key) || self.source.present.contains_key(&key)
    }

    fn bytes(&self, path: &Path) -> std::io::Result<Option<Vec<u8>>> {
        let key = exact_configuration_key(path).inspect_err(|_| {
            self.unavailable
                .store(true, std::sync::atomic::Ordering::Relaxed);
        })?;
        if let Some((candidate, cause)) = self.source.unavailable_at_or_above(&key) {
            self.unavailable
                .store(true, std::sync::atomic::Ordering::Relaxed);
            return Err(unavailable_configuration_io_error(candidate, Some(cause)));
        }
        Ok(self
            .source
            .present
            .get(&key)
            .map(|&index| self.source.inputs[index].source_bytes().to_vec()))
    }
}

impl CapturedConfigurationSource {
    fn view(&self) -> CapturedConfigurationView<'_> {
        CapturedConfigurationView {
            source: self,
            unavailable: std::sync::atomic::AtomicBool::new(false),
        }
    }
    fn unavailable_at_or_above<'a>(
        &self,
        path: &'a str,
    ) -> Option<(
        &'a str,
        crate::analyzer::store::UnavailableConfigurationCause,
    )> {
        if self.unavailable.is_empty() {
            return None;
        }
        for ancestor in Path::new(path).ancestors() {
            let candidate = ancestor.to_str().unwrap_or("");
            if let Some(&cause) = self.unavailable.get(candidate) {
                return Some((candidate, cause));
            }
        }
        None
    }

    fn new(
        inputs: Arc<Vec<crate::analyzer::store::WorkspaceConfigurationInput>>,
        files: &[ProjectFile],
        unavailable: &[brokk_bifrost_resolution_api::workspace_inputs::UnavailableConfigurationInput],
    ) -> Self {
        let present = inputs
            .iter()
            .enumerate()
            .filter(|(_, input)| input.file_present)
            .map(|(index, input)| (input.relative_path().to_string(), index))
            .collect();
        Self {
            inputs,
            present,
            unavailable: unavailable
                .iter()
                .map(|input| (input.rel_path.clone(), input.cause))
                .collect(),
            source_paths: files
                .iter()
                .filter_map(|file| {
                    brokk_bifrost_core::path_utils::exact_rel_path_key(file.rel_path())
                })
                .collect(),
        }
    }
}

impl ConfigurationSource for CapturedConfigurationSource {
    fn selected_view(
        &self,
    ) -> Option<Box<dyn brokk_bifrost_core::analyzer::project::SelectedConfigurationView + '_>>
    {
        Some(Box::new(self.view()))
    }
    fn retained_bytes(&self) -> usize {
        std::mem::size_of_val(&self.source_paths)
            + self.source_paths.capacity() * (std::mem::size_of::<String>() + 1)
            + self
                .source_paths
                .iter()
                .map(String::capacity)
                .sum::<usize>()
            + std::mem::size_of_val(&self.unavailable)
            + self.unavailable.capacity()
                * (std::mem::size_of::<(
                    String,
                    crate::analyzer::store::UnavailableConfigurationCause,
                )>() + 1)
            + self.unavailable.keys().map(String::capacity).sum::<usize>()
    }
    fn lists_path(&self, path: &str) -> bool {
        self.unavailable_at_or_above(path).is_none()
            && (self.source_paths.contains(path) || self.present.contains_key(path))
    }
    fn bytes(&self, path: &str) -> std::io::Result<Option<Vec<u8>>> {
        if let Some((candidate, cause)) = self.unavailable_at_or_above(path) {
            return Err(unavailable_configuration_io_error(candidate, Some(cause)));
        }
        Ok(self
            .present
            .get(path)
            .map(|&index| self.inputs[index].source_bytes().to_vec()))
    }
    fn byte_len(&self, path: &str) -> std::io::Result<Option<u64>> {
        if let Some((candidate, cause)) = self.unavailable_at_or_above(path) {
            return Err(unavailable_configuration_io_error(candidate, Some(cause)));
        }
        Ok(self
            .present
            .get(path)
            .map(|&index| self.inputs[index].source_bytes().len() as u64))
    }
    fn presence(&self, path: &str) -> std::io::Result<bool> {
        if let Some((candidate, cause)) = self.unavailable_at_or_above(path) {
            return Err(unavailable_configuration_io_error(candidate, Some(cause)));
        }
        Ok(self.present.contains_key(path))
    }
    fn coordinate_status(
        &self,
        path: &str,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::configuration::SelectedCoordinateStatus>
    {
        use crate::analyzer::store::UnavailableConfigurationCause as Cause;
        use brokk_bifrost_core::analyzer::configuration::SelectedCoordinateStatus as Status;
        if let Some((candidate, cause)) = self.unavailable_at_or_above(path) {
            let cause = if candidate == path || cause == Cause::Refused {
                cause
            } else {
                Cause::Indeterminate
            };
            return Ok(Status::Unavailable(cause));
        }
        Ok(if self.present.contains_key(path) {
            Status::Held
        } else {
            Status::Absent
        })
    }
    fn admits_held_coordinates(&self) -> bool {
        true
    }
    fn holds_file_below(&self, directory: &str) -> bool {
        if self.unavailable_at_or_above(directory).is_some() {
            return false;
        }
        self.present.keys().any(|path| {
            path.strip_prefix(directory)
                .is_some_and(|rest| rest.starts_with('/'))
                && self.unavailable_at_or_above(path).is_none()
        })
    }
}

type ManifestRoots = std::collections::HashSet<String>;
type ManifestBytes = HashMap<String, Vec<u8>>;
type ManifestError = brokk_bifrost_core::analyzer::store_error::StoreError;

struct StoredManifestSource {
    manifests: Result<ManifestBytes, ManifestError>,
    target_roots: Result<ManifestRoots, ManifestError>,
    /// The project's configuration source: it already holds and charges the
    /// snapshot's unavailable map, so this source adds no retained state.
    unavailable: Arc<StoredConfigurationSource>,
}

struct StoredManifestView<'a> {
    source: &'a StoredManifestSource,
    unavailable: std::sync::atomic::AtomicBool,
}

impl StoredManifestSource {
    fn view(&self) -> StoredManifestView<'_> {
        StoredManifestView {
            source: self,
            unavailable: Default::default(),
        }
    }
}

impl StoredManifestView<'_> {
    fn unavailable(&self, error: &ManifestError) -> std::io::Error {
        self.unavailable
            .store(true, std::sync::atomic::Ordering::Relaxed);
        selected_store_failure(error.clone())
    }

    /// Why the snapshot holds `key` as unavailable, if it does. A language
    /// that does not track unavailable inputs runs no statement.
    fn unavailable_cause(
        &self,
        key: &str,
    ) -> std::io::Result<Option<crate::analyzer::store::UnavailableConfigurationCause>> {
        use brokk_bifrost_resolution_api::workspace_inputs::SelectedConfigurationLookup as Lookup;
        let source = &self.source.unavailable;
        if !source
            .store
            .tracks_unavailable_configuration(&source.snapshot.lang)
        {
            return Ok(None);
        }
        match source.unavailable_lookup(key)? {
            UnavailableLookup::Covered(cause) => Ok(cause),
            UnavailableLookup::Point => match source
                .store
                .selected_configuration_source_length_or_unavailable(&source.snapshot, key)
                .map_err(selected_read_failure)?
            {
                Lookup::Unavailable(cause) => Ok(Some(cause)),
                Lookup::Selected(_) => Ok(None),
            },
        }
    }

    /// Fail unless neither `key` nor any ancestor directory (up to the
    /// workspace root) is held as unavailable: an unavailable manifest or
    /// layout file makes everything it could route or own unknown.
    fn require_available_at_or_above(&self, key: &str) -> std::io::Result<()> {
        for ancestor in Path::new(key).ancestors() {
            let candidate = ancestor.to_str().unwrap_or("");
            match self.unavailable_cause(candidate) {
                Ok(None) => {}
                Ok(Some(cause)) => {
                    self.unavailable
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                    return Err(unavailable_configuration_io_error(candidate, Some(cause)));
                }
                Err(error) => {
                    self.unavailable
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                    return Err(error);
                }
            }
        }
        Ok(())
    }
}

impl StoredManifestView<'_> {
    /// [`SelectedConfigurationView::bytes`](brokk_bifrost_core::analyzer::project::SelectedConfigurationView::bytes)
    /// answering the held length, with the same unavailable accounting.
    fn byte_len(&self, path: &Path) -> std::io::Result<Option<u64>> {
        self.source
            .target_roots
            .as_ref()
            .map_err(|error| self.unavailable(error))?;
        let manifests = self
            .source
            .manifests
            .as_ref()
            .map_err(|error| self.unavailable(error))?;
        let key = exact_configuration_key(path)?;
        self.require_available_at_or_above(&key)?;
        Ok(manifests.get(&key).map(|bytes| bytes.len() as u64))
    }
}

impl brokk_bifrost_core::analyzer::project::SelectedConfigurationView for StoredManifestView<'_> {
    fn observed_unavailable(&self) -> bool {
        self.unavailable.load(std::sync::atomic::Ordering::Relaxed)
    }
    fn lists_path(&self, path: &Path) -> bool {
        match &self.source.target_roots {
            Ok(roots) => {
                if path.as_os_str().is_empty() {
                    return false;
                }
                match exact_coordinate_key(path) {
                    Some(key) => {
                        if self.require_available_at_or_above(&key).is_err() {
                            return false;
                        }
                        roots.contains(&key)
                    }
                    None => {
                        self.unavailable
                            .store(true, std::sync::atomic::Ordering::Relaxed);
                        false
                    }
                }
            }
            Err(error) => {
                self.unavailable(error);
                false
            }
        }
    }
    fn bytes(&self, path: &Path) -> std::io::Result<Option<Vec<u8>>> {
        self.source
            .target_roots
            .as_ref()
            .map_err(|error| self.unavailable(error))?;
        let manifests = self
            .source
            .manifests
            .as_ref()
            .map_err(|error| self.unavailable(error))?;
        let key = exact_configuration_key(path)?;
        self.require_available_at_or_above(&key)?;
        Ok(manifests.get(&key).cloned())
    }
}

impl ConfigurationSource for StoredManifestSource {
    fn lists_path(&self, path: &str) -> bool {
        brokk_bifrost_core::analyzer::project::SelectedConfigurationView::lists_path(
            &self.view(),
            Path::new(path),
        )
    }
    fn bytes(&self, path: &str) -> std::io::Result<Option<Vec<u8>>> {
        brokk_bifrost_core::analyzer::project::SelectedConfigurationView::bytes(
            &self.view(),
            Path::new(path),
        )
    }
    fn byte_len(&self, path: &str) -> std::io::Result<Option<u64>> {
        self.view().byte_len(Path::new(path))
    }
    fn retained_bytes(&self) -> usize {
        self.target_roots.as_ref().map_or_else(
            |error| error.retained_message_capacity(),
            |roots| {
                std::mem::size_of_val(roots)
                    + roots.capacity() * (std::mem::size_of::<String>() + 1)
                    + roots.iter().map(String::capacity).sum::<usize>()
            },
        ) + self.manifests.as_ref().map_or_else(
            |error| error.retained_message_capacity(),
            |manifests| {
                std::mem::size_of_val(manifests)
                    + manifests.capacity() * (std::mem::size_of::<(String, Vec<u8>)>() + 1)
                    + manifests
                        .iter()
                        .map(|(path, bytes)| path.capacity() + bytes.capacity())
                        .sum::<usize>()
            },
        )
    }
}

pub(super) fn selected_store_failure(
    error: brokk_bifrost_core::analyzer::store_error::StoreError,
) -> std::io::Error {
    crate::analyzer::i_analyzer::record_selected_store_failure(error.clone());
    std::io::Error::other(error)
}

/// A complete snapshot map and its precomputed heap charge.
struct UnavailableConfigurationMap {
    entries: brokk_bifrost_core::hash::HashMap<
        String,
        crate::analyzer::store::UnavailableConfigurationCause,
    >,
    heap_bytes: usize,
}

fn unavailable_configuration_map_bytes(map: &UnavailableConfigurationMap) -> usize {
    map.heap_bytes
}

struct StoredConfigurationSource {
    store: Arc<crate::analyzer::store::AnalyzerStore>,
    snapshot: brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
    /// The paths the snapshot holds as unavailable. A published revision never
    /// changes, so one read answers every later path question. The map is
    /// loaded at most once per source and charged to the store's retention
    /// budget. A concurrent cold racer, and any read after a refused, evicted
    /// or failed load, uses the indexed per-path probe instead: it neither
    /// waits for the load nor rescans the relation.
    unavailable: crate::analyzer::common::BudgetedArcCell<UnavailableConfigurationMap>,
    /// Set by the one reader that loads `unavailable`. A load that was
    /// cancelled releases it so a later reader can still populate the map.
    load_claimed: std::sync::atomic::AtomicBool,
}

/// How one path's unavailable evidence is decided.
enum UnavailableLookup {
    /// The snapshot's map answers: the path's cause, or `None` when the
    /// snapshot does not hold it as unavailable.
    Covered(Option<crate::analyzer::store::UnavailableConfigurationCause>),
    /// No map covers this read: use the combined indexed point probe.
    Point,
}

/// Stored configuration rows key a path by its slash-folded string. A caller
/// may spell the same coordinate with a literal Unix backslash, so every
/// lookup folds first and reaches the same row as the writer.
fn fold_config_key(path: &str) -> std::borrow::Cow<'_, str> {
    if path.contains('\\') {
        std::borrow::Cow::Owned(path.replace('\\', "/"))
    } else {
        std::borrow::Cow::Borrowed(path)
    }
}

/// A selected read of a path the selected revision holds as unavailable.
/// It is neither `NotFound` nor a store failure, so it never reads as absence
/// and never counts against the selected failure counter.
fn unavailable_configuration_io_error(
    path: &str,
    cause: Option<crate::analyzer::store::UnavailableConfigurationCause>,
) -> std::io::Error {
    use crate::analyzer::store::UnavailableConfigurationCause as Cause;
    match cause {
        Some(Cause::NonRegular) => brokk_bifrost_core::contained_read::NonRegularFile::error(),
        Some(Cause::Refused) => std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            brokk_bifrost_core::contained_read::ContainedReadRefusal {
                rel_path: PathBuf::from(path),
                cause: brokk_bifrost_core::contained_read::ContainedReadRefusalCause::Containment,
            },
        ),
        Some(Cause::Indeterminate | Cause::ReadUnavailable | Cause::Oversized) | None => {
            std::io::Error::other(
                brokk_bifrost_core::analyzer::project_reads::RevisionViewUnavailable::new(format!(
                    "{path} is unavailable in selected configuration ({cause:?})"
                )),
            )
        }
    }
}

/// A selected read that stopped because its query was cancelled records
/// cancellation, not a store failure; any other failure is recorded as one.
fn selected_read_failure(
    error: brokk_bifrost_core::analyzer::store_error::StoreError,
) -> std::io::Error {
    if error.is_cancelled() {
        brokk_bifrost_core::analyzer::configuration::observe_selected_store_failure(&error);
        crate::analyzer::i_analyzer::record_request_row_read_cancelled();
        return std::io::Error::other(error);
    }
    selected_store_failure(error)
}

impl StoredConfigurationSource {
    /// Decide how `folded` is checked for unavailable evidence. At most one
    /// reader per source loads the snapshot's map; every other read, and every
    /// read once that load was refused, evicted or failed, takes the point
    /// probe. A language that does not track unavailable inputs never loads
    /// or charges a map.
    fn unavailable_lookup(&self, folded: &str) -> std::io::Result<UnavailableLookup> {
        use brokk_bifrost_core::analyzer::store_error::StoreError;
        use std::sync::atomic::Ordering;
        if !self
            .store
            .tracks_unavailable_configuration(&self.snapshot.lang)
        {
            return Ok(UnavailableLookup::Point);
        }
        let token = crate::analyzer::i_analyzer::current_query_cancellation().unwrap_or_default();
        let cancelled = || {
            selected_read_failure(StoreError::cancelled(
                "selected configuration read cancelled",
            ))
        };
        if token.is_cancelled() {
            return Err(cancelled());
        }
        if let Some(map) = self.unavailable.get() {
            return Ok(UnavailableLookup::Covered(map.entries.get(folded).copied()));
        }
        if self
            .load_claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(UnavailableLookup::Point);
        }
        let entries = match self
            .store
            .selected_unavailable_configuration_map(&self.snapshot, &token)
        {
            Ok(Some(entries)) => entries,
            Ok(None) => return Ok(UnavailableLookup::Point),
            Err(error) if error.is_cancelled() => {
                self.load_claimed.store(false, Ordering::Release);
                return Err(selected_read_failure(error));
            }
            Err(_) => return Ok(UnavailableLookup::Point),
        };
        let mut heap_bytes = brokk_bifrost_core::allocation_size::hash_table_heap_bytes(
            entries.capacity(),
            std::mem::size_of::<(
                String,
                crate::analyzer::store::UnavailableConfigurationCause,
            )>(),
        );
        for (index, path) in entries.keys().enumerate() {
            if brokk_bifrost_core::cancellation::is_cancelled_at_checkpoint(Some(&token), index) {
                self.load_claimed.store(false, Ordering::Release);
                return Err(cancelled());
            }
            heap_bytes = heap_bytes.saturating_add(path.capacity());
        }
        if token.is_cancelled() {
            self.load_claimed.store(false, Ordering::Release);
            return Err(cancelled());
        }
        let map = UnavailableConfigurationMap {
            entries,
            heap_bytes,
        };
        let accounted = self.unavailable.get_or_build_pool_independent(|| map);
        if token.is_cancelled() {
            return Err(cancelled());
        }
        Ok(UnavailableLookup::Covered(
            accounted.entries.get(folded).copied(),
        ))
    }
}

impl ConfigurationSource for StoredConfigurationSource {
    fn selected_failure_counter(
        &self,
    ) -> Option<&brokk_bifrost_core::analyzer::configuration::SelectedFailureCounter> {
        Some(self.store.selected_failure_counter())
    }
    fn coordinate_status(
        &self,
        path: &str,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::configuration::SelectedCoordinateStatus>
    {
        use brokk_bifrost_core::analyzer::configuration::SelectedCoordinateStatus as Status;
        use brokk_bifrost_resolution_api::workspace_inputs::SelectedConfigurationLookup as Lookup;
        let folded = fold_config_key(path);
        // The held length decides the status without a body copy.
        let length = match self.unavailable_lookup(folded.as_ref())? {
            UnavailableLookup::Covered(Some(cause)) => {
                return Ok(Status::Unavailable(cause));
            }
            UnavailableLookup::Covered(None) => self
                .store
                .selected_configuration_source_length_for_revision(&self.snapshot, folded.as_ref())
                .map_err(selected_read_failure)?,
            UnavailableLookup::Point => match self
                .store
                .selected_configuration_source_length_or_unavailable(
                    &self.snapshot,
                    folded.as_ref(),
                )
                .map_err(selected_read_failure)?
            {
                Lookup::Unavailable(cause) => {
                    return Ok(Status::Unavailable(cause));
                }
                Lookup::Selected(length) => length,
            },
        };
        Ok(match length {
            Some(_) => Status::Held,
            None => Status::Absent,
        })
    }
    fn admits_held_coordinates(&self) -> bool {
        true
    }
    fn bytes(&self, path: &str) -> std::io::Result<Option<Vec<u8>>> {
        use brokk_bifrost_resolution_api::workspace_inputs::SelectedConfigurationLookup as Lookup;
        let folded = fold_config_key(path);
        match self.unavailable_lookup(folded.as_ref())? {
            UnavailableLookup::Covered(Some(cause)) => {
                Err(unavailable_configuration_io_error(path, Some(cause)))
            }
            UnavailableLookup::Covered(None) => self
                .store
                .selected_configuration_source_for_revision(&self.snapshot, folded.as_ref())
                .map_err(selected_read_failure),
            UnavailableLookup::Point => match self
                .store
                .selected_configuration_source_or_unavailable(&self.snapshot, folded.as_ref())
                .map_err(selected_read_failure)?
            {
                Lookup::Unavailable(cause) => {
                    Err(unavailable_configuration_io_error(path, Some(cause)))
                }
                Lookup::Selected(bytes) => Ok(bytes),
            },
        }
    }
    fn byte_len(&self, path: &str) -> std::io::Result<Option<u64>> {
        use brokk_bifrost_resolution_api::workspace_inputs::SelectedConfigurationLookup as Lookup;
        let folded = fold_config_key(path);
        match self.unavailable_lookup(folded.as_ref())? {
            UnavailableLookup::Covered(Some(cause)) => {
                Err(unavailable_configuration_io_error(path, Some(cause)))
            }
            UnavailableLookup::Covered(None) => self
                .store
                .selected_configuration_source_length_for_revision(&self.snapshot, folded.as_ref())
                .map_err(selected_read_failure),
            UnavailableLookup::Point => match self
                .store
                .selected_configuration_source_length_or_unavailable(
                    &self.snapshot,
                    folded.as_ref(),
                )
                .map_err(selected_read_failure)?
            {
                Lookup::Unavailable(cause) => {
                    Err(unavailable_configuration_io_error(path, Some(cause)))
                }
                Lookup::Selected(length) => Ok(length),
            },
        }
    }
    fn read_bounded(
        &self,
        path: &str,
        max_bytes: usize,
    ) -> std::io::Result<BoundedConfigurationRead> {
        use brokk_bifrost_resolution_api::workspace_inputs::SelectedConfigurationBoundedRead as Read;
        let folded = fold_config_key(path);
        let read = match self.unavailable_lookup(folded.as_ref())? {
            UnavailableLookup::Covered(Some(cause)) => Read::Unavailable(cause),
            UnavailableLookup::Covered(None) => self
                .store
                .selected_configuration_source_bounded_for_revision(
                    &self.snapshot,
                    folded.as_ref(),
                    max_bytes,
                )
                .map_err(selected_read_failure)?,
            UnavailableLookup::Point => self
                .store
                .selected_configuration_source_bounded_or_unavailable(
                    &self.snapshot,
                    folded.as_ref(),
                    max_bytes,
                )
                .map_err(selected_read_failure)?,
        };
        match read {
            Read::Unavailable(cause) => Err(unavailable_configuration_io_error(path, Some(cause))),
            Read::TooLarge(_) => Ok(BoundedConfigurationRead::TooLarge),
            Read::Selected(Some(bytes)) => Ok(BoundedConfigurationRead::Bytes(bytes)),
            Read::Selected(None) => Ok(BoundedConfigurationRead::Missing),
        }
    }
    fn bytes_with_conn(
        &self,
        conn: &dyn brokk_bifrost_core::analyzer::pinned_reads::PinnedSelectionReads,
        path: &str,
    ) -> std::io::Result<Option<Vec<u8>>> {
        let folded = fold_config_key(path);
        // The borrowed connection answers from the pinned transaction; the
        // pool is never re-entered while it is held.
        if let Some(kind) = conn
            .selected_configuration_unavailable_kind(self.snapshot.as_pinned_ref(), folded.as_ref())
            .map_err(selected_read_failure)?
        {
            return Err(match kind {
                WorkspacePathKind::Other => {
                    brokk_bifrost_core::contained_read::NonRegularFile::error()
                }
                WorkspacePathKind::Refused => unavailable_configuration_io_error(
                    path,
                    Some(crate::analyzer::store::UnavailableConfigurationCause::Refused),
                ),
                _ => unavailable_configuration_io_error(path, None),
            });
        }
        conn.selected_configuration_source(self.snapshot.as_pinned_ref(), folded.as_ref())
            .map_err(selected_read_failure)
    }
}

/// The exact portable key of a coordinate, tolerating component-equivalent
/// separator spellings (`a//b`, `a/b/`, `a/./b`) while rejecting literal Unix
/// backslashes, non-UTF-8 bytes, NUL, leading `./`, `..`, absolute roots, and
/// empty paths. Canonical paths return immediately on the fast path; the
/// fallback appends literal components without reparsing drive-shaped interior
/// names on Windows.
fn exact_coordinate_key(path: &Path) -> Option<String> {
    use brokk_bifrost_core::{
        path_normalization::push_literal_component, path_utils::exact_rel_path_key,
    };
    exact_rel_path_key(path).or_else(|| {
        let mut canonical = PathBuf::new();
        for component in path.components() {
            let std::path::Component::Normal(part) = component else {
                return None;
            };
            push_literal_component(&mut canonical, part);
        }
        exact_rel_path_key(&canonical)
    })
}

/// The exact portable key of a configuration or selected-module coordinate.
/// A coordinate with no exact key (a Unix literal backslash, non-UTF-8 bytes)
/// is refused rather than folded onto an exact twin or answered as absent.
pub(super) fn exact_configuration_key(path: &Path) -> std::io::Result<String> {
    exact_coordinate_key(path)
        .ok_or_else(|| brokk_bifrost_core::contained_read::refuse_non_exact_path(path))
}

/// The wrapper is the outer getter for configuration reads, so it records on
/// its delegate's slot; a fresh slot would dispatch to no installed recorder.
fn delegate_read_slot(
    project: &dyn Project,
) -> brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot {
    project
        .project_read_slot()
        .expect("analyzer entry wraps every project with a read slot (with_project_read_slot)")
        .clone()
}

impl SelectedConfigurationProject {
    pub(crate) fn new(
        project: Arc<dyn Project>,
        language: Language,
        store: Arc<crate::analyzer::store::AnalyzerStore>,
        snapshot: brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
        projection_lease: Option<Arc<WorkspaceProjectionLease>>,
    ) -> Self {
        let config_source = Arc::new(StoredConfigurationSource {
            store: Arc::clone(&store),
            snapshot: snapshot.clone(),
            unavailable: crate::analyzer::common::BudgetedArcCell::new(
                store.retention_budget(),
                "analysis.selected_unavailable_configuration",
                unavailable_configuration_map_bytes,
            ),
            load_claimed: std::sync::atomic::AtomicBool::new(false),
        });
        let naming_source = (language == Language::Rust).then(|| StoredManifestSource {
            target_roots: store.selected_rust_target_roots(&snapshot),
            manifests: store.selected_cargo_manifests(&snapshot),
            unavailable: Arc::clone(&config_source),
        });
        let project_reads = delegate_read_slot(project.as_ref());
        Self {
            project_reads,
            project,
            language,
            source: config_source,
            naming_source,
            publication: Some(SelectedConfigurationPublication {
                store,
                snapshot,
                _projection_lease: projection_lease,
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn captured(
        project: Arc<dyn Project>,
        language: Language,
        inputs: Arc<Vec<crate::analyzer::store::WorkspaceConfigurationInput>>,
        files: &[ProjectFile],
    ) -> Self {
        Self::captured_with_unavailable(project, language, inputs, files, &[])
    }

    pub(crate) fn captured_with_unavailable(
        project: Arc<dyn Project>,
        language: Language,
        inputs: Arc<Vec<crate::analyzer::store::WorkspaceConfigurationInput>>,
        files: &[ProjectFile],
        unavailable: &[brokk_bifrost_resolution_api::workspace_inputs::UnavailableConfigurationInput],
    ) -> Self {
        let project_reads = delegate_read_slot(project.as_ref());
        Self {
            project_reads,
            project,
            language,
            source: Arc::new(CapturedConfigurationSource::new(inputs, files, unavailable)),
            naming_source: None,
            publication: None,
        }
    }

    fn is_configuration(&self, path: &Path) -> bool {
        crate::analyzer::store::WorkspaceConfigurationInput::is_native_input(self.language, path)
    }

    fn configuration_source(&self, file: &ProjectFile) -> std::io::Result<Option<Vec<u8>>> {
        let key = exact_configuration_key(file.rel_path())?;
        self.source.bytes(&key)
    }

    /// The selected raw bytes with their raw content identity. Every string,
    /// decoded and limited route decodes this one snapshot, so the receipt
    /// names the original bytes and never a projection of them.
    fn configuration_snapshot(
        &self,
        file: &ProjectFile,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot> {
        self.configuration_source(file)?
            .map(brokk_bifrost_core::analyzer::project::ProjectFileSnapshot::disk)
            .ok_or_else(|| self.missing_configuration_error(file.rel_path()))
    }

    fn missing_configuration_error(&self, path: &Path) -> std::io::Error {
        use brokk_bifrost_core::contained_read::{ContainedReadRefusal, ContainedReadRefusalCause};

        let refusal = || {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                ContainedReadRefusal {
                    rel_path: path.to_path_buf(),
                    cause: ContainedReadRefusalCause::Containment,
                },
            )
        };
        match self.project.source_path_refusal(path) {
            Some(brokk_bifrost_core::analyzer::project::SourcePathRefusal::Owned(class)) => {
                return brokk_bifrost_core::analyzer_owned_paths::AnalyzerOwnedRefusal::error(
                    path, class,
                );
            }
            Some(brokk_bifrost_core::analyzer::project::SourcePathRefusal::Unresolvable) => {
                return refusal();
            }
            None => {}
        }
        match self.project.observe_rel_path(path).kind {
            WorkspacePathKind::File | WorkspacePathKind::Absent => std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("{} is absent from selected configuration", path.display()),
            ),
            WorkspacePathKind::Refused => refusal(),
            WorkspacePathKind::Other | WorkspacePathKind::Directory => {
                brokk_bifrost_core::contained_read::NonRegularFile::error()
            }
            WorkspacePathKind::Indeterminate => std::io::Error::other(
                brokk_bifrost_core::analyzer::project_reads::RevisionViewUnavailable::new(format!(
                    "{} is indeterminate in selected configuration",
                    path.display()
                )),
            ),
        }
    }

    /// The one decision for a configuration coordinate. The project view
    /// admits the coordinate and owner; the selected provider answers leaf
    /// presence. A live absent leaf does not erase captured bytes, and a live
    /// file does not override captured absence.
    fn select_configuration(&self, mut observed: PathObservation) -> PathObservation {
        // A non-exact coordinate has no held key: the delegate's refusal stands,
        // and neither a held twin nor an absent answer may replace it.
        let Some(path) = exact_coordinate_key(&observed.workspace_rel) else {
            observed.kind = WorkspacePathKind::Refused;
            return observed;
        };
        // An unreadable provider proves neither presence nor absence.
        use brokk_bifrost_core::analyzer::configuration::SelectedCoordinateStatus as Status;
        let held = match self.source.coordinate_status(&path) {
            Ok(Status::Unavailable(cause)) => {
                observed.kind = cause.path_kind();
                return observed;
            }
            Ok(Status::Held) => Some(true),
            Ok(Status::Absent) => Some(false),
            Err(_) => None,
        };
        observed.kind = match (held, observed.kind) {
            (Some(true), WorkspacePathKind::File | WorkspacePathKind::Absent) => {
                WorkspacePathKind::File
            }
            (Some(true), WorkspacePathKind::Refused | WorkspacePathKind::Indeterminate)
                if self.source.admits_held_coordinates() =>
            {
                WorkspacePathKind::File
            }
            (Some(true), kind) => kind,
            (Some(false), WorkspacePathKind::File | WorkspacePathKind::Absent) => {
                WorkspacePathKind::Absent
            }
            (Some(false), kind) => kind,
            (None, _) => WorkspacePathKind::Indeterminate,
        };
        observed
    }

    /// Decide a configuration coordinate and publish the chosen tuple under
    /// the caller's outer scope.
    fn publish_configuration(&self, observed: PathObservation) -> PathObservation {
        let observed = self.select_configuration(observed);
        publish_path_observation(self.root(), &observed, false);
        observed
    }

    fn admitted_file(
        &self,
        observed: &PathObservation,
        allow_missing: bool,
    ) -> Option<ProjectFile> {
        (observed.kind == WorkspacePathKind::File
            || allow_missing
                && observed.kind == WorkspacePathKind::Absent
                && observed.observed_root.is_some())
        .then(|| ProjectFile::new(self.root(), &observed.workspace_rel))
    }

    fn lookup_absolute(&self, absolute: &Path, allow_missing: bool) -> Option<ProjectFile> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.absolute_path(self.as_project(), absolute));
        match self.project.observe_absolute_path(absolute) {
            Ok(observed) if self.is_configuration(&observed.workspace_rel) => {
                if !self.admits_source_path(&observed.workspace_rel) {
                    brokk_bifrost_core::analyzer::project_reads::publish_path_refused(
                        self.root(),
                        &observed.workspace_rel,
                    );
                    return None;
                }
                let observed = self.publish_configuration(observed);
                self.admitted_file(&observed, allow_missing)
            }
            // The delegate publishes its own authoritative tuple, or none
            // when it cannot identify the coordinate.
            Ok(_) | Err(_) if allow_missing => {
                self.project.file_by_abs_path_allow_missing(absolute)
            }
            Ok(_) | Err(_) => self.project.file_by_abs_path(absolute),
        }
    }
}

impl Project for SelectedConfigurationProject {
    fn parent_lookup_policy(&self) -> brokk_bifrost_core::contained_read::ParentLookupPolicy {
        self.project.parent_lookup_policy()
    }

    fn listing_covered_prefixes(&self) -> Option<Arc<[PathBuf]>> {
        self.project.listing_covered_prefixes()
    }
    fn configuration_listing_omissions_complete(&self) -> bool {
        let certified = brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            self.project.configuration_listing_omissions_complete()
        });
        brokk_bifrost_core::analyzer::project_reads::record_omission_certification(
            self.as_project(),
            certified,
        );
        certified
    }
    fn replay_selected_store_failure(
        &self,
        error: brokk_bifrost_core::analyzer::store_error::StoreError,
    ) {
        crate::analyzer::i_analyzer::record_selected_store_failure(error);
    }

    fn selected_configuration_view(
        &self,
    ) -> Option<Box<dyn brokk_bifrost_core::analyzer::project::SelectedConfigurationView + '_>>
    {
        self.naming_source
            .as_ref()
            .map(|source| {
                Box::new(source.view())
                    as Box<dyn brokk_bifrost_core::analyzer::project::SelectedConfigurationView>
            })
            .or_else(|| {
                (self.language == Language::Rust)
                    .then(|| self.source.selected_view())
                    .flatten()
            })
    }

    fn selected_failure_counter(
        &self,
    ) -> Option<&brokk_bifrost_core::analyzer::configuration::SelectedFailureCounter> {
        self.source.selected_failure_counter()
    }

    fn adopt_retention_budget(
        &self,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Option<Arc<dyn Send + Sync>> {
        self.project.adopt_retention_budget(budget)
    }

    fn exact_absence_authority(
        &self,
    ) -> Option<brokk_bifrost_core::analyzer::project::ExactAbsenceAuthority> {
        self.project.exact_absence_authority()
    }

    fn host_external_context(
        &self,
    ) -> Option<&brokk_bifrost_core::analyzer::tree_identity::HostExternalContext> {
        self.project.host_external_context()
    }

    fn build_authority(&self) -> brokk_bifrost_core::analyzer::project::ProjectBuildAuthority<'_> {
        self.project.build_authority()
    }

    /// Configuration selection narrows what a path resolves to inside the
    /// delegated view; it never widens the view, so the delegate's scope and
    /// pin classification are this view's.
    fn is_live_sources_subset(&self) -> bool {
        self.project.is_live_sources_subset()
    }

    fn is_pinned_view(&self) -> bool {
        self.project.is_pinned_view()
    }

    fn admits_source_path(&self, relative: &Path) -> bool {
        self.project.admits_source_path(relative)
    }

    fn source_path_refusal(
        &self,
        relative: &Path,
    ) -> Option<brokk_bifrost_core::analyzer::project::SourcePathRefusal> {
        self.project.source_path_refusal(relative)
    }

    fn check_source_read_admission(&self, relative: &Path) -> std::io::Result<()> {
        self.project.check_source_read_admission(relative)
    }

    fn analyzer_owned_paths(
        &self,
    ) -> Arc<brokk_bifrost_core::analyzer_owned_paths::AnalyzerOwnedPaths> {
        self.project.analyzer_owned_paths()
    }
    fn configure_generated_directories(&self, directories: &[PathBuf]) {
        self.project.configure_generated_directories(directories);
    }

    fn file_listing_stamp(
        &self,
    ) -> Option<Vec<brokk_bifrost_core::analyzer::project::ProjectViewStamp>> {
        // Configuration bytes are pinned separately. Listing membership and
        // omissions still belong to the delegated project view.
        self.project.file_listing_stamp()
    }

    fn listing_receipt_structurally_unknown(&self) -> bool {
        self.project.listing_receipt_structurally_unknown()
    }

    fn entry_is_symlink(&self, rel_path: &Path) -> std::io::Result<bool> {
        self.project.entry_is_symlink(rel_path)
    }

    fn enumerates_listing_per_observation(&self) -> bool {
        self.project.enumerates_listing_per_observation()
    }

    fn membership_point_observation(
        &self,
        listing: &brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing,
    ) -> Option<brokk_bifrost_core::analyzer::project::WorkspaceMembershipPointObservation> {
        self.project.membership_point_observation(listing)
    }

    fn listing_ignore_inputs_verified(
        &self,
        listing: &brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing,
    ) -> bool {
        self.project.listing_ignore_inputs_verified(listing)
    }

    fn unlisted_changed_path_requires_listing_refresh(
        &self,
        file: &ProjectFile,
    ) -> std::io::Result<bool> {
        self.project
            .unlisted_changed_path_requires_listing_refresh(file)
    }

    fn has_exact_directory_entry(&self, file: &ProjectFile) -> std::io::Result<bool> {
        self.project.has_exact_directory_entry(file)
    }

    fn proves_opaque_gitlink(&self, rel_path: &Path) -> bool {
        self.project.proves_opaque_gitlink(rel_path)
    }

    #[cfg(windows)]
    fn watcher_path_requires_listing_refresh(&self, file: &ProjectFile) -> bool {
        self.project.watcher_path_requires_listing_refresh(file)
    }

    fn update_cached_listing_for_resolved_path(&self, file: &ProjectFile) -> bool {
        self.project.update_cached_listing_for_resolved_path(file)
    }

    fn directory_entries(
        &self,
        parent: &Path,
    ) -> std::io::Result<
        BTreeMap<ProjectFile, brokk_bifrost_core::analyzer::project::DirectoryEntryKind>,
    > {
        self.project.directory_entries(parent)
    }

    fn ignore_rules_digest(&self) -> std::io::Result<[u8; 32]> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.ignore_rules(self.as_project()));
        self.project.ignore_rules_digest()
    }
    fn project_read_slot(
        &self,
    ) -> Option<&brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot> {
        Some(&self.project_reads)
    }
    fn install_read_recorder(
        &self,
        capability: brokk_bifrost_core::analyzer::project_reads::ReadCapability,
    ) -> bool {
        self.project.install_read_recorder(capability.clone());
        self.project_reads.install(capability);
        true
    }
    fn selected_module_name(&self, file: &ProjectFile) -> std::io::Result<Option<String>> {
        let Some(publication) = &self.publication else {
            return if self.language == Language::Python {
                Ok(None)
            } else {
                self.project.selected_module_name(file)
            };
        };
        if !crate::analyzer::store::store_language_support(self.language)
            .expect("selected language has store support")
            .publishes_own_module_file_anchors()
        {
            return self.project.selected_module_name(file);
        }
        let key = exact_configuration_key(file.rel_path())?;
        publication
            .store
            .selected_module_name(&publication.snapshot, &key)
            .map_err(selected_store_failure)
    }
    fn selected_module_name_with_conn(
        &self,
        conn: &dyn brokk_bifrost_core::analyzer::pinned_reads::PinnedSelectionReads,
        file: &ProjectFile,
    ) -> std::io::Result<Option<String>> {
        let Some(publication) = &self.publication else {
            return if self.language == Language::Python {
                Ok(None)
            } else {
                self.project.selected_module_name_with_conn(conn, file)
            };
        };
        if !crate::analyzer::store::store_language_support(self.language)
            .expect("selected language has store support")
            .publishes_own_module_file_anchors()
        {
            return self.project.selected_module_name_with_conn(conn, file);
        }
        let key = exact_configuration_key(file.rel_path())?;
        conn.selected_module_name(publication.snapshot.as_pinned_ref(), &key)
            .map_err(selected_store_failure)
    }
    fn selected_configuration_lists_path(&self, path: &Path) -> bool {
        let source: &dyn ConfigurationSource = self
            .naming_source
            .as_ref()
            .map_or(self.source.as_ref(), |source| source);
        exact_coordinate_key(path).is_some_and(|key| source.lists_path(&key))
    }
    fn selected_configuration_retained_bytes(&self) -> usize {
        self.naming_source.as_ref().map_or_else(
            || self.source.retained_bytes(),
            ConfigurationSource::retained_bytes,
        )
    }

    fn selected_configuration_bytes(&self, path: &Path) -> std::io::Result<Option<Vec<u8>>> {
        let source: &dyn ConfigurationSource = self
            .naming_source
            .as_ref()
            .map_or(self.source.as_ref(), |source| source);
        let key = exact_configuration_key(path)?;
        source.bytes(&key)
    }

    fn selected_configuration_unavailable_kind_with_conn(
        &self,
        conn: &dyn brokk_bifrost_core::analyzer::pinned_reads::PinnedSelectionReads,
        path: &Path,
    ) -> std::io::Result<Option<WorkspacePathKind>> {
        if !self.is_configuration(path) {
            return self
                .project
                .selected_configuration_unavailable_kind_with_conn(conn, path);
        }
        let key = exact_configuration_key(path)?;
        let kind = if let Some(publication) = &self.publication {
            conn.selected_configuration_unavailable_kind(publication.snapshot.as_pinned_ref(), &key)
                .map_err(selected_read_failure)?
        } else {
            match self.source.coordinate_status(&key)? {
                brokk_bifrost_core::analyzer::configuration::SelectedCoordinateStatus::Unavailable(
                    cause,
                ) => Some(cause.path_kind()),
                _ => None,
            }
        };
        if let Some(kind) = kind {
            let _project_read = self
                .project_read_slot()
                .map(|slot| slot.path(self.as_project(), path));
            let mut observed = self.project.observe_rel_path(path);
            observed.kind = kind;
            publish_path_observation(self.root(), &observed, false);
        }
        Ok(kind)
    }

    fn selected_configuration_coordinate_status(
        &self,
        path: &Path,
    ) -> std::io::Result<
        Option<brokk_bifrost_core::analyzer::configuration::SelectedCoordinateStatus>,
    > {
        let key = exact_configuration_key(path)?;
        self.source.coordinate_status(&key).map(Some)
    }

    fn selected_configuration_bytes_with_conn(
        &self,
        conn: &dyn brokk_bifrost_core::analyzer::pinned_reads::PinnedSelectionReads,
        path: &Path,
    ) -> std::io::Result<Option<Vec<u8>>> {
        let target_main = brokk_bifrost_core::analyzer::project::is_rust_target_layout_main(path);
        if let Some(naming) = &self.naming_source
            && (target_main || path.file_name().is_some_and(|name| name == "Cargo.toml"))
        {
            let key = exact_configuration_key(path)?;
            let view = naming.view();
            let source = &naming.unavailable;
            let held = source.unavailable.get();
            for ancestor in Path::new(&key).ancestors() {
                let coordinate = ancestor.to_str().expect("exact configuration coordinate");
                if let Some(map) = &held {
                    if let Some(&cause) = map.entries.get(coordinate) {
                        return Err(unavailable_configuration_io_error(coordinate, Some(cause)));
                    }
                } else if conn
                    .selected_configuration_unavailable_kind(
                        source.snapshot.as_pinned_ref(),
                        coordinate,
                    )
                    .map_err(selected_read_failure)?
                    .is_some()
                {
                    return Err(unavailable_configuration_io_error(coordinate, None));
                }
            }
            let roots = naming
                .target_roots
                .as_ref()
                .map_err(|error| view.unavailable(error))?;
            if target_main {
                // This probe needs only presence, after the availability check above.
                return Ok(roots.contains(&key).then(Vec::new));
            }
            let manifests = naming
                .manifests
                .as_ref()
                .map_err(|error| view.unavailable(error))?;
            return Ok(manifests.get(&key).cloned());
        }
        if target_main {
            let key = exact_configuration_key(path)?;
            let bytes = self.source.bytes_with_conn(conn, &key)?;
            return Ok(bytes.or_else(|| self.source.lists_path(&key).then(Vec::new)));
        }
        if !self.is_configuration(path) {
            return self
                .project
                .selected_configuration_bytes_with_conn(conn, path);
        }
        let file = ProjectFile::new(self.root(), path);
        let read = self.project_reads.source(
            self.as_project(),
            &file,
            || {
                let key = exact_configuration_key(path)?;
                self.source
                    .bytes_with_conn(conn, &key)?
                    .map(brokk_bifrost_core::analyzer::project::ProjectFileSnapshot::disk)
                    .ok_or_else(|| self.missing_configuration_error(path))
            },
            |snapshot| Some(snapshot.oid()),
        );
        match read {
            Ok(snapshot) => Ok(Some(snapshot.bytes().to_vec())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn configuration_source_with_conn(
        &self,
        conn: &dyn brokk_bifrost_core::analyzer::pinned_reads::PinnedSelectionReads,
        path: &Path,
    ) -> std::io::Result<Option<String>> {
        if !self.is_configuration(path) {
            return self.project.configuration_source_with_conn(conn, path);
        }
        // The pinned connection reads the same selected bytes as
        // `read_source_snapshot`, so it records the same content receipt, or
        // an absent one, on the shared slot.
        let file = ProjectFile::new(self.root(), path);
        let read = self.project_reads.source(
            self.as_project(),
            &file,
            || {
                let key = exact_configuration_key(path)?;
                self.source
                    .bytes_with_conn(conn, &key)?
                    .map(brokk_bifrost_core::analyzer::project::ProjectFileSnapshot::disk)
                    .ok_or_else(|| self.missing_configuration_error(path))?
                    .decode()
            },
            |source| Some(source.oid()),
        );
        match read {
            Ok(source) => Ok(Some(source.source().to_owned())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }
    fn root(&self) -> &Path {
        self.project.root()
    }
    fn coverage(&self) -> brokk_bifrost_core::analyzer::project::ProjectCoverage {
        self.project.coverage()
    }
    fn workspace_root_for_file(&self, file: &ProjectFile) -> PathBuf {
        self.project.workspace_root_for_file(file)
    }
    fn analyzer_languages(&self) -> BTreeSet<Language> {
        self.project_reads
            .languages(self.as_project(), || self.project.analyzer_languages())
    }
    fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        self.project.all_files()
    }
    fn authoritative_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        self.project.authoritative_files()
    }
    fn authoritative_files_with_omissions(
        &self,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        self.project.authoritative_files_with_omissions()
    }
    fn all_files_shared(&self) -> std::io::Result<Arc<BTreeSet<ProjectFile>>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        self.project.all_files_shared()
    }
    fn cached_omissions_if_available(
        &self,
    ) -> std::io::Result<
        Option<std::sync::Arc<Vec<brokk_bifrost_core::analyzer::project::WorkspaceFileOmission>>>,
    > {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        self.project.cached_omissions_if_available()
    }
    fn cached_listing_if_available(
        &self,
    ) -> std::io::Result<Option<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>>
    {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        self.project.cached_listing_if_available()
    }
    fn cached_analyzable_files_from(
        &self,
        files: &BTreeSet<ProjectFile>,
        language: Language,
    ) -> std::io::Result<Option<BTreeSet<ProjectFile>>> {
        let _project_read = brokk_bifrost_core::analyzer::project_reads::listing_read(self);
        self.project.cached_analyzable_files_from(files, language)
    }
    fn all_files_with_omissions(
        &self,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing> {
        // The delegate owns this unchanged listing and its read receipts. In
        // particular, a live-backed subset must retain both source owners.
        self.project.all_files_with_omissions()
    }
    fn all_files_with_ignore_observation(
        &self,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ObservedWorkspaceFileListing> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        self.project.all_files_with_ignore_observation()
    }
    fn all_files_with_ignore_observation_for(
        &self,
        additional_files: &BTreeSet<ProjectFile>,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ObservedWorkspaceFileListing> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        self.project
            .all_files_with_ignore_observation_for(additional_files)
    }
    fn workspace_file_listing_count(&self) -> usize {
        self.project.workspace_file_listing_count()
    }
    fn analyzable_files(&self, language: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
        let _project_read = brokk_bifrost_core::analyzer::project_reads::listing_read(self);
        self.project.analyzable_files(language)
    }
    fn analyzable_files_from(
        &self,
        files: &BTreeSet<ProjectFile>,
        language: Language,
    ) -> std::io::Result<BTreeSet<ProjectFile>> {
        let _project_read = brokk_bifrost_core::analyzer::project_reads::listing_read(self);
        self.project.analyzable_files_from(files, language)
    }
    fn probe_selected_path_absence(
        &self,
        path: &Path,
    ) -> brokk_bifrost_core::analyzer::project::SelectedPathAbsence {
        use brokk_bifrost_core::analyzer::project::SelectedPathAbsence;
        let evidence = self.project.probe_selected_path_absence(path);
        if !self.is_configuration(path)
            || matches!(
                evidence,
                SelectedPathAbsence::Unavailable | SelectedPathAbsence::Unknown
            )
        {
            return evidence;
        }
        let Ok(key) = exact_configuration_key(path) else {
            return SelectedPathAbsence::Unavailable;
        };
        match self.source.bytes(&key) {
            Ok(Some(_)) => SelectedPathAbsence::Present,
            Ok(None)
                if self.project.source_path_refusal(path).is_none()
                    && matches!(
                        self.project.observe_rel_path(path).kind,
                        WorkspacePathKind::File | WorkspacePathKind::Absent
                    ) =>
            {
                SelectedPathAbsence::Absent
            }
            Ok(None) => SelectedPathAbsence::Unavailable,
            Err(_) => SelectedPathAbsence::Unavailable,
        }
    }
    fn observe_rel_path(&self, path: &Path) -> PathObservation {
        let observed = self.project.observe_rel_path(path);
        if self.is_configuration(&observed.workspace_rel) {
            self.select_configuration(observed)
        } else {
            observed
        }
    }
    fn observe_absolute_path(&self, absolute: &Path) -> std::io::Result<PathObservation> {
        let observed = self.project.observe_absolute_path(absolute)?;
        Ok(if self.is_configuration(&observed.workspace_rel) {
            self.select_configuration(observed)
        } else {
            observed
        })
    }
    fn workspace_coordinate(&self, absolute: &Path) -> std::io::Result<PathBuf> {
        self.project.workspace_coordinate(absolute)
    }
    fn revision_blob_oid(&self, file: &ProjectFile) -> Option<git2::Oid> {
        self.project.revision_blob_oid(file)
    }
    fn revision_blob_size_bytes(&self, file: &ProjectFile) -> std::io::Result<Option<u64>> {
        self.project.revision_blob_size_bytes(file)
    }
    fn path_kind(&self, path: &Path) -> WorkspacePathKind {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.path(self.as_project(), path));
        if !self.admits_source_path(path) {
            brokk_bifrost_core::analyzer::project_reads::publish_path_refused(self.root(), path);
            return WorkspacePathKind::Refused;
        }
        if !self.is_configuration(path) {
            return self.project.path_kind(path);
        }
        let observed = self.project.observe_rel_path(path);
        self.publish_configuration(observed).kind
    }
    fn lookup_literal(&self, path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.path(self.as_project(), path));
        if !self.admits_source_path(path) {
            brokk_bifrost_core::analyzer::project_reads::publish_path_refused(self.root(), path);
            return (None, WorkspacePathKind::Refused);
        }
        if !self.is_configuration(path) {
            return self.project.lookup_literal(path);
        }
        let observed = self.project.observe_rel_path(path);
        let observed = self.publish_configuration(observed);
        (self.admitted_file(&observed, false), observed.kind)
    }
    fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
        self.lookup_literal(path).0
    }
    fn file_by_abs_path(&self, absolute: &Path) -> Option<ProjectFile> {
        self.lookup_absolute(absolute, false)
    }
    fn file_by_abs_path_allow_missing(&self, absolute: &Path) -> Option<ProjectFile> {
        self.lookup_absolute(absolute, true)
    }
    fn observe_directory(&self, path: &Path) -> WorkspacePathKind {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.directory(self.as_project(), path));
        // The delegate publishes the listing and path evidence for the
        // prefix, including any uncertainty. A captured configuration file
        // below the prefix makes it a directory only where the delegate
        // proves the coordinate absent.
        let kind = self.project.observe_directory(path);
        if kind != WorkspacePathKind::Absent || path.as_os_str().is_empty() {
            return kind;
        }
        let observed = match exact_coordinate_key(path) {
            Some(key) if self.source.holds_file_below(&key) => PathObservation {
                workspace_rel: path.to_owned(),
                observed_root: self.project.observe_rel_path(path).observed_root,
                kind: WorkspacePathKind::Directory,
            },
            Some(_) => return kind,
            None => PathObservation {
                workspace_rel: path.to_owned(),
                observed_root: None,
                kind: WorkspacePathKind::Refused,
            },
        };
        publish_path_observation(self.root(), &observed, false);
        publish_directory_kind(observed.kind);
        observed.kind
    }
    fn has_directory(&self, path: &Path) -> bool {
        self.observe_directory(path) == WorkspacePathKind::Directory
    }
    fn open_disk_file(&self, file: &ProjectFile) -> std::io::Result<std::fs::File> {
        self.project.open_disk_file(file)
    }
    fn read_disk_bytes(&self, file: &ProjectFile) -> std::io::Result<Vec<u8>> {
        self.project.read_disk_bytes(file)
    }
    fn read_disk_bytes_limited(
        &self,
        file: &ProjectFile,
        max_bytes: usize,
    ) -> std::io::Result<Option<Vec<u8>>> {
        self.project.read_disk_bytes_limited(file, max_bytes)
    }
    fn persistence_root(&self) -> Option<&Path> {
        self.project.persistence_root()
    }
    fn is_gitignored(&self, path: &Path) -> bool {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.git_ignore(self.as_project(), path));
        self.project.is_gitignored(path)
    }
    fn retained_ignore_input_paths(&self) -> Vec<PathBuf> {
        self.project.retained_ignore_input_paths()
    }

    fn preflight_ignore_input_timestamps(
        &self,
        changed: &BTreeSet<ProjectFile>,
        directory_scopes: &BTreeSet<ProjectFile>,
    ) -> Result<
        brokk_bifrost_core::analyzer::project::IgnoreInputPreflight,
        brokk_bifrost_core::analyzer::project::InputReceiptUnavailable,
    > {
        self.project
            .preflight_ignore_input_timestamps(changed, directory_scopes)
    }
    fn retained_ignore_observation(
        &self,
    ) -> brokk_bifrost_core::analyzer::project::RetainedIgnoreObservation {
        self.project.retained_ignore_observation()
    }
    fn ignore_observation_for_files(
        &self,
        files: &BTreeSet<ProjectFile>,
    ) -> Result<
        brokk_bifrost_core::analyzer::project::IgnoreObservation,
        brokk_bifrost_core::analyzer::project::IgnoreObservationError,
    > {
        self.project.ignore_observation_for_files(files)
    }
    fn bind_listing(
        &self,
        listing: &brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ObservedWorkspaceFileListing> {
        self.project.bind_listing(listing)
    }

    fn is_bifrostignored(
        &self,
        path: &Path,
    ) -> Result<bool, brokk_bifrost_core::analyzer::project::IgnoreObservationError> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.ignore_rules(self.as_project()));
        self.project.is_bifrostignored(path)
    }
    fn probe_exact_path_absence(
        &self,
        rel_path: &Path,
    ) -> brokk_bifrost_core::analyzer::project::ProjectPathAbsence {
        self.project.probe_exact_path_absence(rel_path)
    }
    fn probe_exact_path_absence_in_window(
        &self,
        rel_path: &Path,
    ) -> brokk_bifrost_core::analyzer::project::ProjectPathAbsence {
        self.project.probe_exact_path_absence_in_window(rel_path)
    }
    fn invalidate_cached_file_listing(&self) {
        self.project.invalidate_cached_file_listing();
    }

    fn revalidate_symlink_omissions(&self, changed: &BTreeSet<ProjectFile>) {
        self.project.revalidate_symlink_omissions(changed);
    }

    fn update_cached_listing_for_path(&self, path: &Path) -> bool {
        self.project.update_cached_listing_for_path(path)
    }
    fn update_cached_listing_for_removed_paths(&self, files: &[ProjectFile]) -> bool {
        self.project.update_cached_listing_for_removed_paths(files)
    }
    fn read_source(&self, file: &ProjectFile) -> std::io::Result<String> {
        self.read_source_snapshot(file)
            .map(|snapshot| snapshot.source().to_owned())
    }
    fn read_source_limited(
        &self,
        file: &ProjectFile,
        max: usize,
    ) -> std::io::Result<Option<String>> {
        self.read_source_snapshot_limited(file, max)
            .map(|snapshot| snapshot.map(|snapshot| snapshot.source().to_owned()))
    }
    fn read_file_snapshot(
        &self,
        file: &ProjectFile,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot> {
        self.project_reads.source(
            self.as_project(),
            file,
            || {
                if !self.is_configuration(file.rel_path()) {
                    self.project.read_file_snapshot(file)
                } else {
                    self.configuration_snapshot(file)
                }
            },
            |snapshot| Some(snapshot.oid()),
        )
    }
    fn read_source_snapshot(
        &self,
        file: &ProjectFile,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot> {
        self.project_reads.source(
            self.as_project(),
            file,
            || {
                if !self.is_configuration(file.rel_path()) {
                    return self.project.read_source_snapshot(file);
                }
                self.configuration_snapshot(file)?.decode()
            },
            |source| Some(source.oid()),
        )
    }
    fn read_source_snapshot_limited(
        &self,
        file: &ProjectFile,
        max: usize,
    ) -> std::io::Result<Option<brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot>> {
        self.project_reads.source(
            self.as_project(),
            file,
            || {
                if !self.is_configuration(file.rel_path()) {
                    return self.project.read_source_snapshot_limited(file, max);
                }
                // The limit applies to the decoded text, as it always has here.
                Ok(Some(self.configuration_snapshot(file)?.decode()?)
                    .filter(|snapshot| snapshot.source().len() <= max))
            },
            |source| source.as_ref().map(|source| source.oid()),
        )
    }
    fn read_file_snapshot_limited(
        &self,
        file: &ProjectFile,
        max: usize,
    ) -> std::io::Result<Option<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot>> {
        self.project_reads.source(
            self.as_project(),
            file,
            || {
                if !self.is_configuration(file.rel_path()) {
                    return self.project.read_file_snapshot_limited(file, max);
                }
                // Unlike the text route, the raw bound applies to the raw bytes,
                // and the held length refuses an oversized value before any
                // copy or hash of its body.
                let key = exact_configuration_key(file.rel_path())?;
                match self.source.read_bounded(&key, max)? {
                    BoundedConfigurationRead::Missing => {
                        Err(self.missing_configuration_error(file.rel_path()))
                    }
                    BoundedConfigurationRead::TooLarge => Ok(None),
                    BoundedConfigurationRead::Bytes(bytes) => Ok(Some(
                        brokk_bifrost_core::analyzer::project::ProjectFileSnapshot::disk(bytes),
                    )
                    .filter(|snapshot| snapshot.bytes().len() <= max)),
                }
            },
            |snapshot| snapshot.as_ref().map(|snapshot| snapshot.oid()),
        )
    }
    fn analysis_generation(&self) -> u64 {
        self.project.analysis_generation()
    }
}

pub struct EmptyAnalyzer {
    generation_snapshot: Option<brokk_bifrost_core::budgeted_value_cache::GenerationSnapshot>,
    snapshot_caches: Arc<crate::analyzer::AnalyzerSnapshotCaches>,
    pending_updates: BTreeSet<ProjectFile>,
    full_refresh_pending: bool,
    update_error: Option<StoreError>,
    project: Arc<dyn Project>,
    build_context: Option<Arc<WorkspaceBuildContext>>,
    /// A storeless workspace has no owner's budget, so its runtime caches
    /// use one that keeps nothing.
    retain_nothing: brokk_bifrost_core::retention_budget::RetentionBudget,
    project_reads: super::tree_sitter_analyzer::ProjectReadRegistry,
    // Fixed snapshot value for persisted C# receipt verification tests.
    #[cfg(test)]
    csharp_parse_variant_for_test: Result<brokk_bifrost_core::gitblob::ParseVariant, String>,
}
impl Clone for EmptyAnalyzer {
    fn clone(&self) -> Self {
        let mut clone = Self::new(Arc::clone(&self.project));
        clone.snapshot_caches = Arc::clone(&self.snapshot_caches);
        clone.build_context = self.build_context.clone();
        clone.generation_snapshot = self.generation_snapshot.clone();
        clone.pending_updates = self.pending_updates.clone();
        clone.full_refresh_pending = self.full_refresh_pending;
        clone.update_error = self.update_error.clone();
        #[cfg(test)]
        {
            clone.csharp_parse_variant_for_test = self.csharp_parse_variant_for_test.clone();
        }
        clone
    }
}

impl EmptyAnalyzer {
    pub(crate) fn clone_for_pack_activation(&self) -> Self {
        let mut candidate = self.clone();
        candidate.snapshot_caches = Arc::new(self.snapshot_caches.clone_for_pack_activation());
        candidate
    }
}
impl EmptyAnalyzer {
    pub fn new(project: Arc<dyn Project>) -> Self {
        let project = super::project_read_facade::with_project_read_slot(project);
        let project_reads = super::tree_sitter_analyzer::ProjectReadRegistry::new(&project);
        let retain_nothing =
            brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing();
        Self {
            generation_snapshot: super::i_analyzer::current_generation_snapshot(),
            snapshot_caches: Arc::new(crate::analyzer::AnalyzerSnapshotCaches::new_with_budget(
                0,
                &retain_nothing,
            )),
            pending_updates: BTreeSet::new(),
            full_refresh_pending: false,
            update_error: None,
            project,
            project_reads,
            build_context: None,
            retain_nothing,
            #[cfg(test)]
            csharp_parse_variant_for_test: Ok(brokk_bifrost_core::gitblob::ParseVariant::Empty),
        }
    }
    #[cfg(test)]
    pub(crate) fn with_csharp_parse_variant_for_test(
        mut self,
        variant: brokk_bifrost_core::gitblob::ParseVariant,
    ) -> Self {
        self.csharp_parse_variant_for_test = Ok(variant);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_csharp_parse_variant_error_for_test(mut self, error: &str) -> Self {
        self.csharp_parse_variant_for_test = Err(error.to_owned());
        self
    }

    fn new_for_workspace(build_context: Arc<WorkspaceBuildContext>) -> Self {
        let mut analyzer = Self::new(Arc::clone(build_context.project()));
        analyzer.snapshot_caches =
            Arc::new(crate::analyzer::AnalyzerSnapshotCaches::new_with_budget(
                0,
                build_context.retention_budget(),
            ));
        if !build_context.store_context().workspace_listing_complete {
            analyzer.update_error = Some(
                build_context
                    .store_context()
                    .membership
                    .as_ref()
                    .expect("workspace construction captured membership")
                    .listing_failure(),
            );
            analyzer.full_refresh_pending = true;
        }
        analyzer.build_context = Some(build_context);
        analyzer
    }
    pub(crate) fn clone_for_read_attribution(&self) -> Self {
        Self {
            generation_snapshot: self.generation_snapshot.clone(),
            snapshot_caches: Arc::clone(&self.snapshot_caches),
            pending_updates: self.pending_updates.clone(),
            full_refresh_pending: self.full_refresh_pending,
            update_error: self.update_error.clone(),
            project: Arc::clone(&self.project),
            build_context: self.build_context.clone(),
            retain_nothing: self.retain_nothing.clone(),
            project_reads: self.project_reads.clone(),
            #[cfg(test)]
            csharp_parse_variant_for_test: self.csharp_parse_variant_for_test.clone(),
        }
    }
}

use crate::analyzer::CodeUnitIndex;

impl CodeUnitIndex for EmptyAnalyzer {
    fn requested_languages(&self) -> Option<&std::collections::BTreeSet<Language>> {
        self.build_context
            .as_deref()
            .and_then(WorkspaceBuildContext::requested_languages)
    }

    fn enclosing_code_unit(
        &self,
        _file: &crate::analyzer::ProjectFile,
        _range: &crate::analyzer::Range,
    ) -> Option<crate::analyzer::CodeUnit> {
        None
    }

    fn enclosing_code_unit_for_lines(
        &self,
        _file: &crate::analyzer::ProjectFile,
        _start_line: usize,
        _end_line: usize,
    ) -> Option<crate::analyzer::CodeUnit> {
        None
    }

    fn all_declarations(&self) -> Box<dyn Iterator<Item = crate::analyzer::CodeUnit> + '_> {
        Box::new(std::iter::empty())
    }

    fn languages(&self) -> std::collections::BTreeSet<Language> {
        std::collections::BTreeSet::new()
    }

    fn project(&self) -> &dyn Project {
        self.project.as_ref()
    }

    fn get_definitions(&self, _fq_name: &str) -> Vec<crate::analyzer::CodeUnit> {
        Vec::new()
    }

    fn direct_children(
        &self,
        _code_unit: &crate::analyzer::CodeUnit,
    ) -> Vec<crate::analyzer::CodeUnit> {
        Vec::new()
    }

    fn ranges(&self, _code_unit: &crate::analyzer::CodeUnit) -> Vec<crate::analyzer::Range> {
        Vec::new()
    }

    fn get_skeleton(&self, _code_unit: &crate::analyzer::CodeUnit) -> Option<String> {
        None
    }

    fn get_skeleton_header(&self, _code_unit: &crate::analyzer::CodeUnit) -> Option<String> {
        None
    }

    fn get_source(
        &self,
        _code_unit: &crate::analyzer::CodeUnit,
        _include_comments: bool,
    ) -> Option<String> {
        None
    }

    fn get_sources(
        &self,
        _code_unit: &crate::analyzer::CodeUnit,
        _include_comments: bool,
    ) -> std::collections::BTreeSet<String> {
        std::collections::BTreeSet::new()
    }

    fn search_definitions(
        &self,
        _pattern: &str,
        _auto_quote: bool,
    ) -> std::collections::BTreeSet<crate::analyzer::CodeUnit> {
        std::collections::BTreeSet::new()
    }

    fn known_refused_sources(
        &self,
    ) -> Vec<(
        Language,
        brokk_bifrost_core::analyzer::query_batch::KnownNonIndexedFile,
    )> {
        Vec::new()
    }

    fn indexed_source_files(&self) -> crate::analyzer::QueryBatch<ProjectFile> {
        use brokk_bifrost_core::analyzer::query_batch::{
            KnownNonIndexedFile, QueryIncompleteReason,
        };

        if self.update_error.is_some() || self.full_refresh_pending {
            return crate::analyzer::QueryBatch::incomplete_inventory(
                Vec::new(),
                0,
                vec![QueryIncompleteReason::unknown_inventory()],
            );
        }
        let listing = self
            .build_context
            .as_ref()
            .and_then(|context| context.store_context().membership.as_ref())
            .and_then(|membership| membership.listing().ok())
            .cloned()
            .or_else(|| self.project.cached_listing_if_available().ok().flatten());
        let Some((files, omissions, _)) = listing
            .as_ref()
            .map(brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing::parts)
        else {
            return crate::analyzer::QueryBatch::incomplete_inventory(
                Vec::new(),
                0,
                vec![QueryIncompleteReason::unknown_inventory()],
            );
        };
        let mut known_non_indexed = Vec::new();
        let mut incomplete_reasons = Vec::new();
        for file in files.iter() {
            if Language::from_path(file.rel_path()) == Language::None {
                known_non_indexed.push(KnownNonIndexedFile::unindexed_file_type(
                    file.rel_path().to_path_buf(),
                ));
            } else {
                // An analyzable source file present in an EmptyAnalyzer means
                // its language delegate was not built; fail closed.
                incomplete_reasons.push(QueryIncompleteReason::unknown_inventory());
            }
        }
        for omission in omissions.iter() {
            match KnownNonIndexedFile::classify_listing_omission(omission.clone(), |o| {
                crate::analyzer::languages::omission_hides_workspace_source(std::iter::empty(), o)
            }) {
                Ok(known) => known_non_indexed.push(known),
                Err(reason) => incomplete_reasons.push(reason),
            }
        }
        known_non_indexed.sort();
        known_non_indexed.dedup();
        incomplete_reasons.sort();
        incomplete_reasons.dedup();
        if incomplete_reasons.is_empty() {
            crate::analyzer::QueryBatch::complete_with_known_non_indexed(
                Vec::new(),
                0,
                known_non_indexed,
            )
        } else {
            crate::analyzer::QueryBatch::incomplete_with_reasons(
                Vec::new(),
                0,
                known_non_indexed,
                incomplete_reasons,
            )
        }
    }
}

impl IAnalyzer for EmptyAnalyzer {
    fn generation_snapshot(
        &self,
    ) -> Option<&brokk_bifrost_core::budgeted_value_cache::GenerationSnapshot> {
        self.generation_snapshot.as_ref()
    }

    fn snapshot_caches(&self) -> Option<&crate::analyzer::AnalyzerSnapshotCaches> {
        if let Some(context) = &self.build_context {
            self.snapshot_caches
                .semantic_models()
                .bind_inventory_store(context.store());
        }
        Some(&self.snapshot_caches)
    }

    fn active_query_semantic_model_input(
        &self,
    ) -> Option<crate::analyzer::semantic_model::SemanticModelInput> {
        self.project_reads.semantic_model_input()
    }

    fn active_query_semantic_model_snapshot(
        &self,
    ) -> Option<Option<Arc<crate::analyzer::semantic_model::ActiveSemanticModelSnapshot>>> {
        self.project_reads
            .semantic_model_input()
            .map(|read| read.snapshot().cloned())
    }

    fn active_query_semantic_model_overlay_read(
        &self,
    ) -> Option<crate::analyzer::semantic_model::SemanticModelOverlayRead> {
        self.project_reads
            .semantic_model_input()
            .map(|input| input.overlay_read())
    }

    fn active_query_host_activation_context(
        &self,
    ) -> Option<Option<Arc<crate::analyzer::semantic_model::HostActivationContext>>> {
        self.project_reads.host_activation_context()
    }

    #[cfg(test)]
    fn selected_parse_variant(
        &self,
        _file: &brokk_bifrost_core::analyzer::ProjectFile,
    ) -> Option<brokk_bifrost_core::gitblob::ParseVariant> {
        #[cfg(test)]
        if _file.language() == Language::CSharp {
            return match &self.csharp_parse_variant_for_test {
                Ok(variant) => Some(*variant),
                Err(error) => {
                    self.record_query_failure(StoreError::new(error));
                    None
                }
            };
        }
        // Only C# carries parse variants.
        Some(brokk_bifrost_core::gitblob::ParseVariant::Empty)
    }

    fn generation_membership(
        &self,
    ) -> &Arc<super::tree_sitter_analyzer::GenerationWorkspaceMembership> {
        self.build_context
            .as_ref()
            .and_then(|context| context.store_context().membership.as_ref())
            .unwrap_or_else(|| {
                super::tree_sitter_analyzer::GenerationWorkspaceMembership::unavailable()
            })
    }

    fn require_workspace_languages(&self, languages: &[Language]) -> Result<(), StoreError> {
        self.build_context.as_ref().map_or(Ok(()), |context| {
            context.require_workspace_languages(languages)
        })
    }

    fn dynamic_import_sources(
        &self,
        seed_files: Option<&[ProjectFile]>,
    ) -> Result<Vec<(String, String)>, StoreError> {
        if let Some(context) = &self.build_context {
            context.require_import_source_selection(seed_files)?;
        }
        Ok(Vec::new())
    }

    fn begin_query(&self, context: &Arc<crate::analyzer::AnalyzerQueryContext>) {
        if let Some(error) = &self.update_error {
            context.record_store_error(error.clone());
        }
        self.project_reads.begin_query(context);
    }
    fn end_query(&self, context: &Arc<crate::analyzer::AnalyzerQueryContext>) {
        self.project_reads.end_query(context);
    }
    fn current_query_read_completion(&self) -> Result<(), crate::analyzer::QueryReadIncomplete> {
        super::i_analyzer::current_domain_read_completion()
    }
    fn record_query_incomplete(&self, reason: crate::analyzer::QueryReadIncomplete) {
        super::i_analyzer::record_query_incomplete_on_current_contexts(reason);
    }
    fn supports_selected_read_recording(&self) -> bool {
        true
    }

    fn record_read(&self, key: crate::analyzer::ReadKey) {
        self.project_reads.record_read(key);
    }
    fn record_read_receipt(&self, keys: &Arc<[crate::analyzer::ReadKey]>) {
        super::i_analyzer::record_receipt_on_active_ledgers(&self.project_reads.contexts(), keys);
    }
    fn record_read_snapshot(
        &self,
        receipt: &Arc<
            dyn brokk_bifrost_core::analyzer::memo_attribution::DetachedMemoReads<
                    crate::analyzer::ReadKey,
                >,
        >,
    ) {
        super::i_analyzer::record_snapshot_on_active_ledgers(
            &self.project_reads.contexts(),
            receipt,
        );
    }
    fn record_read_capture(&self, reads: &crate::analyzer::ReadLedger) {
        super::i_analyzer::record_capture_on_active_ledgers(&self.project_reads.contexts(), reads);
    }
    #[track_caller]
    fn record_unattributed_reads(&self, count: usize) {
        self.project_reads.record_unattributed_reads(count);
    }
    fn refuse_read_reuse(&self) {
        super::i_analyzer::record_reuse_refusal(
            || self.project_reads.read_ledger_attached(),
            || self.project_reads.contexts(),
        );
    }
    fn records_query_reads(&self) -> bool {
        true
    }

    fn read_ledger_attached(&self) -> bool {
        self.project_reads.read_ledger_attached()
    }
    fn read_ledger_contexts(&self) -> Vec<Arc<crate::analyzer::AnalyzerQueryContext>> {
        self.project_reads.contexts()
    }

    fn current_thread_read_ledger(&self) -> Option<Arc<crate::analyzer::ReadLedger>> {
        super::i_analyzer::current_thread_read_ledger()
    }

    fn update_with_listing(
        &self,
        _changed_files: &std::collections::BTreeSet<crate::analyzer::ProjectFile>,
        _listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> Self
    where
        Self: Sized,
    {
        self.clone()
    }

    fn update_all(&self) -> Self
    where
        Self: Sized,
    {
        self.clone()
    }

    fn is_access_expression(
        &self,
        _file: &crate::analyzer::ProjectFile,
        _start_byte: usize,
        _end_byte: usize,
    ) -> bool {
        false
    }

    fn find_nearest_declaration(
        &self,
        _file: &crate::analyzer::ProjectFile,
        _start_byte: usize,
        _end_byte: usize,
        _ident: &str,
    ) -> Option<crate::analyzer::DeclarationInfo> {
        None
    }
}

#[derive(Clone)]
pub enum WorkspaceAnalyzer {
    Empty(EmptyAnalyzer),
    Multi(Box<MultiAnalyzer>),
}

/// A whole-workspace build, or the previous selection carrying a listing
/// failure encountered before any delegate was built.
#[doc(hidden)]
pub enum WorkspaceRefresh {
    Built(WorkspaceAnalyzer),
    ListingFailed(WorkspaceAnalyzer),
}

impl WorkspaceRefresh {
    fn into_snapshot(self) -> WorkspaceAnalyzer {
        match self {
            Self::Built(snapshot) | Self::ListingFailed(snapshot) => snapshot,
        }
    }
}

/// Speculative whole-workspace refresh whose activation owner stays unarmed
/// until committed after store pinning and fence commit succeed (#14377, #15541).
#[doc(hidden)]
pub enum SpeculativeWorkspaceRefresh {
    Built(SpeculativeWorkspaceUpdate),
    ListingFailed(SpeculativeWorkspaceUpdate),
}

/// Hash the identities supplied by the active provider registry. The ordered
/// input also lets a regression test simulate one binary's adapter bump.
#[doc(hidden)]
pub fn policy_lowering_identity_from_adapters(
    adapters: impl IntoIterator<
        Item = (
            Language,
            crate::analyzer::semantic::service::SemanticAdapterIdentity,
            Option<crate::analyzer::semantic::AdapterSemanticsVersion>,
        ),
    >,
) -> crate::analyzer::semantic::ids::StableDigest {
    use crate::analyzer::semantic::ids::LengthDelimitedDigest;
    let mut digest = LengthDelimitedDigest::new(b"bifrost-policy-active-lowering:v1");
    digest.push(crate::analyzer::semantic::SemanticIrVersion::current().as_bytes());
    for (language, identity, type_flow) in adapters {
        digest.push(language.config_label().as_bytes());
        digest.push(identity.adapter.name().as_bytes());
        digest.push(identity.adapter.fingerprint().as_bytes());
        digest.push(identity.configuration.as_bytes());
        digest.push(identity.dependencies.as_bytes());
        digest.push(
            brokk_bifrost_resolution_api::backend::store_backend()
                .identities()
                .semantic_ir_producer_epoch(language, &identity)
                .as_bytes(),
        );
        // A presence marker keeps the field sequence fixed per language, so
        // adding or removing a type-flow adapter always changes the digest.
        match type_flow {
            Some(version) => {
                digest.push(b"type-flow:some");
                digest.push(version.name().as_bytes());
                digest.push(version.fingerprint().as_bytes());
            }
            None => digest.push(b"type-flow:none"),
        }
    }
    digest.finish()
}

/// Caller-owned state needed to activate explicitly configured dependency packs.
/// Construction reconciles source build membership without opening a semantic-pack
/// catalog. Hosts opt into pack activation by supplying this context.
#[derive(Clone, Copy)]
pub struct DependencyPackWorkspaceContext<'a, C = &'a SemanticPackCatalog> {
    pub catalog: C,
    pub persistence: Option<SemanticModelActivationPersistence<'a>>,
    pub activation: &'a SemanticModelActivationRequest,
    pub limits: DependencyPackLimits,
    pub cancellation: &'a crate::CancellationToken,
}

type DependencyPackDiscoveryResult = (
    &'static dyn DependencyResolver,
    DependencyPackLimits,
    crate::analyzer::semantic_model::CapturedDependencyDiscovery,
);

pub type PythonSemanticModelWorkspaceContext<'a> = DependencyPackWorkspaceContext<'a>;

#[derive(Debug)]
pub struct PythonSemanticModelActivationOutcome {
    pub discovery: DependencyDiscoveryOutcome,
    pub preparation: Option<DependencyPackPreparationOutcome>,
    pub runtime: Option<SemanticModelRuntimeOutcome>,
}

/// One dependency ecosystem whose exact local evidence a host can activate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DependencyPackEcosystem {
    Jvm,
    DotNet,
    Npm,
    Python,
    Go,
    Cargo,
    Ruby,
    Composer,
    Cpp,
}

impl DependencyPackEcosystem {
    /// Every ecosystem a host can activate. Hosts iterate this to select the
    /// ecosystems their workspace needs.
    pub const ALL: [Self; 9] = [
        Self::Jvm,
        Self::DotNet,
        Self::Npm,
        Self::Python,
        Self::Go,
        Self::Cargo,
        Self::Ruby,
        Self::Composer,
        Self::Cpp,
    ];

    pub fn languages(self) -> &'static [Language] {
        match self {
            Self::Jvm => &[Language::Java, Language::Kotlin, Language::Scala],
            Self::DotNet => &[Language::CSharp],
            Self::Npm => &[Language::JavaScript, Language::TypeScript],
            Self::Python => &[Language::Python],
            Self::Go => &[Language::Go],
            Self::Cargo => &[Language::Rust],
            Self::Ruby => &[Language::Ruby],
            Self::Composer => &[Language::Php],
            Self::Cpp => &[Language::Cpp],
        }
    }

    /// Stable lowercase label used by workspace configuration documents
    /// (`.bifrost/packs.json`) and activation reporting.
    pub fn label(self) -> &'static str {
        match self {
            Self::Jvm => "jvm",
            Self::DotNet => "dotnet",
            Self::Npm => "npm",
            Self::Python => "python",
            Self::Go => "go",
            Self::Cargo => "cargo",
            Self::Ruby => "ruby",
            Self::Composer => "composer",
            Self::Cpp => "cpp",
        }
    }

    /// Runtime pack ecosystems (for example maven/pypi) need not equal the
    /// workspace route labels (jvm/python). Language ownership is authoritative.
    pub(crate) fn from_activation_evidence(language: &str, ecosystem: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|ecosystem| {
                ecosystem
                    .languages()
                    .iter()
                    .any(|candidate| candidate.config_label() == language)
            })
            .or_else(|| Self::from_label(ecosystem))
    }

    /// Parse one configuration-document label back into its ecosystem.
    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|ecosystem| ecosystem.label() == label)
    }

    /// Base names of the files whose change can invalidate this ecosystem's
    /// published pack proof (#1628).
    ///
    /// A host watches these names, calls
    /// [`WorkspaceAnalyzer::invalidate_dependency_pack_state`] for the matching
    /// ecosystems, and re-activates. The list covers both the files a resolver
    /// reads directly and the conventional manifests a host names as evidence
    /// for the evidence-driven ecosystems (Cargo, Ruby, Composer, Python),
    /// whose exact paths are configuration rather than convention. Naming a
    /// file that a given configuration does not read costs one redundant
    /// activation; missing one would leave stale proof in place, so this table
    /// errs toward invalidating.
    ///
    /// Most of discovery is reading these files. Two ecosystems can do more
    /// than read: JVM discovery in `JvmDependencyDiscoveryMode::OfflineBuildTools`
    /// runs Maven and Gradle, and Go discovery runs `go list`. Each resolver
    /// states which through [`DependencyResolver::bounds`], because this
    /// sentence used to claim no resolver ran a package manager and was wrong
    /// for exactly those two (#2442).
    pub fn dependency_inputs(self) -> &'static [&'static str] {
        self.resolver().dependency_inputs()
    }

    /// Whether a revision path must accompany this ecosystem's source files
    /// in an immutable file-dependency image.
    ///
    /// This is the reader-side predicate, not merely the manifest basename
    /// list used for dependency-pack invalidation. JVM and .NET analyzers also
    /// consume patterned build inputs such as arbitrary `*.gradle`, `*.props`,
    /// and `*.targets` files. Keeping the predicate here gives workspace
    /// construction and revision export one source of truth.
    #[doc(hidden)]
    pub fn is_file_dependency_input(self, path: &Path) -> bool {
        crate::analyzer::languages::language_support_for_hook(
            self.languages()[0],
            "is_file_dependency_input",
        )
        .expect("dependency ecosystem primary language support")
        .is_file_dependency_input(path)
    }

    /// The resolver that discovers this ecosystem's dependencies, paired with
    /// the adapter that turns them into packs.
    ///
    /// This registry replaced a hard-coded match in
    /// [`WorkspaceAnalyzer::activate_dependency_packs`] that restated the
    /// resolver-to-adapter pairing inline, which is how the activation loop
    /// came to hold per-ecosystem limit adjustments as well.
    pub(crate) fn resolver(self) -> &'static dyn DependencyResolver {
        crate::analyzer::languages::language_support_for_hook(
            self.languages()[0],
            "dependency_pack_resolver",
        )
        .expect("dependency ecosystem primary language support")
        .dependency_pack_resolver()
        .expect("dependency ecosystem resolver")
    }
}

/// The bounds a resolver that only reads files declares: no process, no clock
/// of its own, and a walk bounded by the project's file listing and
/// `DependencyPackLimits`.
#[doc(hidden)]
pub const READS_FILES_ONLY: DependencyResolverBounds = DependencyResolverBounds {
    max_files_walked: None,
    max_metadata_bytes: None,
    subprocess: SubprocessPolicy::Forbidden,
    wall_clock: None,
};

#[doc(hidden)]
pub fn build_tool_dependency_resolver_bounds(
    timeout: Option<std::time::Duration>,
    max_metadata_bytes: Option<u64>,
) -> DependencyResolverBounds {
    DependencyResolverBounds {
        max_metadata_bytes,
        subprocess: if timeout.is_some() {
            SubprocessPolicy::OfflineBuildTools
        } else {
            SubprocessPolicy::Forbidden
        },
        wall_clock: timeout,
        ..READS_FILES_ONLY
    }
}

#[derive(Debug, Clone)]
pub struct DependencyPackEcosystemOutcome {
    pub ecosystem: DependencyPackEcosystem,
    pub discovery: DependencyDiscoveryOutcome,
    pub preparation: Option<DependencyPackPreparationOutcome>,
}

impl DependencyPackEcosystemOutcome {
    /// Clear this invocation's work counters. Informational evidence includes
    /// semantic standard-library expectations, so it stays.
    pub(crate) fn clear_work_counters(&mut self) {
        self.discovery.profile.metadata_inputs_considered = 0;
        self.discovery.profile.dependencies_resolved = 0;
        if let Some(preparation) = &mut self.preparation {
            preparation.profile = Default::default();
            preparation.jdk_alias_outcomes.clear();
            for pack in &mut preparation.packs {
                pack.status =
                    crate::analyzer::semantic_model::DependencyPackPreparationStatus::Reused;
            }
        }
    }
}

/// Result of one host-owned activation transaction.
#[derive(Debug, Clone)]
pub struct DependencyPackActivationOutcome {
    pub ecosystems: Vec<DependencyPackEcosystemOutcome>,
    pub runtime: Option<SemanticModelRuntimeOutcome>,
    /// Hosts must refresh published diagnostics when this value is true.
    pub diagnostic_refresh_required: bool,
}

fn not_attempted_dependency_ecosystems(
    ecosystems: &[DependencyPackEcosystem],
) -> Vec<DependencyPackEcosystemOutcome> {
    ecosystems
        .iter()
        .map(|ecosystem| DependencyPackEcosystemOutcome {
            ecosystem: *ecosystem,
            discovery: DependencyDiscoveryOutcome {
                complete: false,
                ..DependencyDiscoveryOutcome::complete(vec![])
            },
            preparation: None,
        })
        .collect()
}

impl DependencyPackActivationOutcome {
    fn cancelled(
        ecosystems: &[DependencyPackEcosystem],
        limits: crate::analyzer::semantic_model::SemanticModelRuntimeLimits,
    ) -> Self {
        Self {
            ecosystems: ecosystems
                .iter()
                .map(|ecosystem| DependencyPackEcosystemOutcome {
                    ecosystem: *ecosystem,
                    discovery: DependencyDiscoveryOutcome::cancelled_with_message(
                        "activation cancelled before selection",
                    ),
                    preparation: None,
                })
                .collect(),
            diagnostic_refresh_required: false,
            runtime: Some(
                crate::analyzer::semantic_model::runtime::catalog_lifecycle_error(
                    limits,
                    "activation cancelled before selection",
                    crate::analyzer::semantic_model::CatalogError::Cancelled,
                ),
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DependencyPackPublicationKind {
    Full,
    Subset,
}

struct DependencyPackPublicationEvidence<'a> {
    kind: DependencyPackPublicationKind,
    pending_previous:
        Option<crate::analyzer::semantic_model::runtime::PendingDependencyPublication>,
    dependencies: Vec<(Box<[Language]>, DependencyDiscoveryEvidence)>,
    withdrawn_languages: Vec<Language>,
    pending_languages: Vec<Language>,
    jdk_artifacts: Option<HashMap<PathBuf, SemanticModelActivationEvidence>>,
    python_runtime: Option<PreparedDependencyRuntime<'a>>,
}

/// Correlate a configured source toolchain with the exact pack produced from
/// that home's artifacts. Discovery IDs are run-local join keys; only the
/// prepared evidence's artifact digest authorizes later call applicability.
#[doc(hidden)]
pub fn prepared_jdk_artifacts_for_source_bindings(
    config: &AnalyzerConfig,
    project_root: &Path,
    outcomes: &[DependencyPackEcosystemOutcome],
) -> Option<HashMap<PathBuf, SemanticModelActivationEvidence>> {
    prepared_jdk_artifacts_for_source_bindings_at(config, Some(project_root), outcomes)
}

pub(crate) fn prepared_jdk_artifacts_for_source_bindings_at(
    config: &AnalyzerConfig,
    host_root: Option<&Path>,
    outcomes: &[DependencyPackEcosystemOutcome],
) -> Option<HashMap<PathBuf, SemanticModelActivationEvidence>> {
    Language::ANALYZABLE
        .iter()
        .filter_map(|&language| crate::analyzer::languages::language_support(language))
        .find_map(|support| support.dependency_source_artifacts(config, host_root, outcomes))
}

#[derive(Debug)]
struct StagedDependencyDiscoveryEntry {
    ecosystem: DependencyPackEcosystem,
    config: AnalyzerConfig,
    limits: DependencyPackLimits,
    discovery: crate::analyzer::semantic_model::CapturedDependencyDiscovery,
}

/// Per-ecosystem captured discovery and receipts handed from the installed
/// stage to the configured stage within one semantic-pack warm.
#[derive(Debug, Default)]
pub struct StagedDependencyDiscoveryHandoff {
    entries: Vec<StagedDependencyDiscoveryEntry>,
}

impl StagedDependencyDiscoveryHandoff {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn take_ecosystem(
        &mut self,
        ecosystem: DependencyPackEcosystem,
    ) -> Option<StagedDependencyDiscoveryEntry> {
        let index = self
            .entries
            .iter()
            .position(|entry| entry.ecosystem == ecosystem)?;
        Some(self.entries.swap_remove(index))
    }
}

/// The installed-pack stage's activation: the published interim outcome plus
/// every dependency whose exact acquisition remains for the full stage.
#[derive(Debug)]
pub struct InstalledDependencyPackActivationOutcome {
    pub outcome: DependencyPackActivationOutcome,
    pub pending: Vec<PendingDependencyPackAcquisition>,
    pub discovery_handoff: Option<StagedDependencyDiscoveryHandoff>,
}

/// External discovery inputs must obey the same rule within and across generations.
pub(crate) fn dependency_external_reads_unchanged(evidence: &DependencyDiscoveryEvidence) -> bool {
    evidence
        .carry_eligible_external_reads()
        .is_some_and(|keys| keys.iter().all(|key| key.still_matches()))
}

impl DependencyPackActivationOutcome {
    pub fn complete(&self) -> bool {
        self.ecosystems.iter().all(|outcome| {
            dependency_discovery_preparation_complete(
                &outcome.discovery,
                outcome.preparation.as_ref(),
            )
        }) && self
            .runtime
            .as_ref()
            .is_some_and(|runtime| matches!(runtime, SemanticModelRuntimeOutcome::Ready { .. }))
            && self.approximate_standard_libraries_selected()
    }

    /// An approximate standard library counts as complete only where the pack
    /// it requests was selected (#13869). Discovery cannot know that, so it
    /// records the expectation and this reads the runtime's answer: a missing
    /// pack leaves the workspace's standard-library calls unmodeled, and
    /// reporting that as complete would hide the gap. A declared dependency
    /// can also select strictly (for example a target-free pack for the exact
    /// nightly); that satisfies its approximate fallback without weakening
    /// unpinned or other-release expectations.
    fn approximate_standard_libraries_selected(&self) -> bool {
        use crate::analyzer::semantic_model::dependency::StandardLibraryPackSelection;
        let Some(SemanticModelRuntimeOutcome::Ready { active, .. }) = self.runtime.as_ref() else {
            return false;
        };
        let selected_shards = active.shards();
        self.ecosystems.iter().all(|outcome| {
            outcome
                .discovery
                .standard_library_pack_expectations()
                .filter(|expectation| expectation.approximate())
                .all(|expectation| {
                    selected_shards.iter().any(|shard| {
                        shard.manifest.pack_id == expectation.pack_id
                            && (shard.approximate()
                                || matches!(
                                    &expectation.selection,
                                    StandardLibraryPackSelection::Declared { .. }
                                ))
                    })
                })
        })
    }

    /// Whether a fresh activation on unchanged inputs returns this outcome
    /// again, so that it may be reused without rerunning (#14705 Tier 1).
    /// That holds for a complete outcome, and for an incomplete one whose
    /// incompleteness follows only from recorded reads: the reuse decision
    /// re-checks those reads, and the key covers the rest. Cancelled and
    /// transient outcomes never qualify.
    pub(crate) fn reusable_for_unchanged_inputs(&self) -> bool {
        self.ecosystems
            .iter()
            .all(DependencyPackEcosystemOutcome::reusable_for_unchanged_inputs)
            && self
                .runtime
                .as_ref()
                .is_some_and(|runtime| matches!(runtime, SemanticModelRuntimeOutcome::Ready { .. }))
    }
}

impl DependencyPackEcosystemOutcome {
    /// The per-ecosystem half of
    /// [`DependencyPackActivationOutcome::reusable_for_unchanged_inputs`], and
    /// the rule for replaying one ecosystem while others run again.
    pub(crate) fn reusable_for_unchanged_inputs(&self) -> bool {
        ecosystem_outcome_reusable(&self.discovery, self.preparation.as_ref())
    }
}

///
/// Discovery qualifies when no diagnostic or reason is unrecorded (the
/// predicate carry uses) and, if it is incomplete, a diagnostic or a typed
/// reason names why. An incomplete discovery that names nothing is a defect,
/// so it fails closed.
/// Preparation qualifies only when complete: the carry gate
/// (`DependencyDiscoveryEvidence::with_retained_status`), which reuse also
/// checks through the evidence, refuses any incomplete preparation or one
/// with diagnostics, and reuse and carry keep one rule.
fn ecosystem_outcome_reusable(
    discovery: &DependencyDiscoveryOutcome,
    preparation: Option<&DependencyPackPreparationOutcome>,
) -> bool {
    !discovery.cancelled
        && !discovery.has_unrecorded_diagnostics()
        && (discovery.complete
            || discovery.incomplete_reason.is_some()
            || !discovery.diagnostics.is_empty())
        && preparation.is_some_and(|preparation| {
            preparation.complete && !preparation.cancelled && preparation.diagnostics.is_empty()
        })
}

impl PythonSemanticModelActivationOutcome {
    pub fn complete(&self) -> bool {
        dependency_discovery_preparation_complete(&self.discovery, self.preparation.as_ref())
            && self
                .runtime
                .as_ref()
                .is_some_and(|runtime| matches!(runtime, SemanticModelRuntimeOutcome::Ready { .. }))
    }
}

/// A Full activation's ecosystem outcomes, in its order, made of a Subset's
/// fresh outcomes and the base activation's outcomes for every other
/// ecosystem. `None` when the Subset refreshed an ecosystem the base does not
/// have, because then the result covers what no Full activation built.
fn compose_subset_with_base(
    base: &[DependencyPackEcosystemOutcome],
    refreshed: &[DependencyPackEcosystemOutcome],
) -> Option<Vec<DependencyPackEcosystemOutcome>> {
    refreshed
        .iter()
        .all(|fresh| {
            base.iter()
                .any(|outcome| outcome.ecosystem == fresh.ecosystem)
        })
        .then(|| {
            base.iter()
                .map(|outcome| {
                    refreshed
                        .iter()
                        .find(|fresh| fresh.ecosystem == outcome.ecosystem)
                        .unwrap_or(outcome)
                        .clone()
                })
                .collect()
        })
}

/// Label a republished retained activation as served from the cache.
fn mark_runtime_cached(outcome: &mut DependencyPackActivationOutcome) {
    if let Some(SemanticModelRuntimeOutcome::Ready { lifecycle, .. }) = &mut outcome.runtime {
        *lifecycle = crate::analyzer::semantic_model::SemanticModelRuntimeLifecycle::Cached;
    }
}

fn dependency_discovery_preparation_complete(
    discovery: &DependencyDiscoveryOutcome,
    preparation: Option<&DependencyPackPreparationOutcome>,
) -> bool {
    discovery.complete && preparation.is_some_and(|preparation| preparation.complete)
}

pub(crate) type PythonRuntimeReconciliation<'a> =
    Box<dyn FnOnce(&crate::CancellationToken) -> Result<(), StoreError> + 'a>;

/// A request-local provider digest with a single deferred Store and live commit.
#[doc(hidden)]
pub struct PreparedDependencyRuntime<'a> {
    pub selection: PythonRuntimeSelectionChange,
    pub store: Arc<crate::analyzer::store::AnalyzerStore>,
    pub snapshots: Arc<arc_swap::ArcSwap<crate::analyzer::store::WorkspaceSnapshots>>,
    pub base_snapshot: crate::analyzer::store::WorkspaceSnapshotId,
    pub incarnation: crate::analyzer::store::WorkspaceProjectionIncarnation,
    pub reconcile: PythonRuntimeReconciliation<'a>,
}

#[doc(hidden)]
pub enum PythonRuntimeSelectionChange {
    Select {
        evidence_digest: [u8; 32],
        configuration: crate::analyzer::store::workspace_inputs::WorkspaceConfigurationInput,
        environments: Vec<crate::analyzer::store::python_runtime::PythonRuntimeEnvironmentInput>,
    },
    Withdraw,
}

type PythonRuntimePublication =
    crate::analyzer::store::python_runtime::PythonRuntimeProviderPublication;

/// One rebuilt Store and selection verified against the retired provider.
#[doc(hidden)]
pub struct VerifiedPythonRuntimeRecovery {
    pub(crate) publication: PythonRuntimePublication,
    pub(crate) expected_source: Option<Arc<super::packs_document::SelectedCatalogSource>>,
    pub(crate) rebound_source: Option<Arc<super::packs_document::SelectedCatalogSource>>,
    pub(crate) rebuilt_store: Arc<crate::analyzer::store::AnalyzerStore>,
}

/// A privately built workspace update whose activation write handoff is
/// deferred until the caller commits it (#15006, #14377).
///
/// While uncommitted, the candidate's activation owner stays unarmed and the
/// source generation remains live and unretired. Calling [`Self::commit`]
/// performs the sole retirement/arming transition; dropping an uncommitted
/// candidate retires only the private candidate.
pub struct SpeculativeWorkspaceUpdate {
    next: Option<WorkspaceAnalyzer>,
    changes: BTreeSet<ProjectFile>,
    same_owner: bool,
}

impl SpeculativeWorkspaceUpdate {
    pub fn workspace(&self) -> &WorkspaceAnalyzer {
        self.next
            .as_ref()
            .expect("speculative workspace update has not been committed")
    }

    pub fn commit(mut self, source: &WorkspaceAnalyzer) -> WorkspaceAnalyzer {
        let next = self
            .next
            .take()
            .expect("speculative workspace update has not been committed");
        source.finish_public_update(next, &self.changes)
    }

    /// Commit a speculative candidate whose store fence has already committed
    /// and whose revision pins belong to `self.workspace()`.
    ///
    /// Performs the ordinary update handoff while `source` is armed. If a
    /// concurrent background runtime commit moved `source` to `Retiring` or
    /// `RetiredAfterRuntimeCommit` during the store fence commit, completes
    /// retirement via recovery without carrying `source`'s catalog selection so
    /// the committed candidate is installed alongside its matching pins.
    pub fn commit_installed(mut self, source: &WorkspaceAnalyzer) -> WorkspaceAnalyzer {
        let next = self
            .next
            .take()
            .expect("speculative workspace update has not been committed");
        source.finish_installed_update(next, &self.changes)
    }
}

impl Drop for SpeculativeWorkspaceUpdate {
    fn drop(&mut self) {
        if let Some(uncommitted) = self.next.take()
            && !self.same_owner
        {
            uncommitted.retire_semantic_model_activation();
        }
    }
}

/// Concrete operations allowed under the activation publication lock. All
/// language code, including dropping its deferred reconciliation, remains outside.
pub(crate) struct PreparedPythonStoreCommit {
    store: Arc<crate::analyzer::store::AnalyzerStore>,
    snapshots: Arc<arc_swap::ArcSwap<crate::analyzer::store::WorkspaceSnapshots>>,
    base_snapshot: crate::analyzer::store::WorkspaceSnapshotId,
    incarnation: crate::analyzer::store::WorkspaceProjectionIncarnation,
    selection: PythonRuntimeSelectionChange,
    admitted: crate::CancellationToken,
}

pub(crate) struct PythonStoreCommitFailure {
    pub(crate) publication: Option<PythonRuntimePublication>,
    pub(crate) error: StoreError,
}

impl PreparedPythonStoreCommit {
    pub(crate) fn commit(
        self,
        desired: Option<crate::analyzer::store::SemanticPackActiveSet>,
        not_after: Option<i64>,
    ) -> Result<
        (
            PythonRuntimePublication,
            Option<crate::analyzer::store::PublishedSemanticPackActiveSet>,
        ),
        Box<PythonStoreCommitFailure>,
    > {
        let (publication, published_active_set) = match self.selection {
            PythonRuntimeSelectionChange::Select {
                configuration,
                evidence_digest,
                environments,
            } => self.store.publish_python_runtime_providers_with_active_set(
                &self.base_snapshot,
                self.incarnation,
                Some(configuration),
                evidence_digest,
                environments,
                desired,
                not_after,
                &self.admitted,
            ),
            PythonRuntimeSelectionChange::Withdraw => self
                .store
                .withdraw_python_runtime_providers_with_active_set(
                    &self.base_snapshot,
                    self.incarnation,
                    desired,
                    not_after,
                    &self.admitted,
                ),
        }
        .map_err(|error| {
            Box::new(PythonStoreCommitFailure {
                publication: None,
                error,
            })
        })?;
        if let Err(error) =
            crate::analyzer::tree_sitter_analyzer::install_python_runtime_snapshot_on(
                &self.snapshots,
                &self.base_snapshot,
                publication.snapshot.clone(),
            )
        {
            return Err(Box::new(PythonStoreCommitFailure {
                publication: Some(publication),
                error,
            }));
        }
        Ok((publication, published_active_set))
    }
}

impl<'a> PreparedDependencyRuntime<'a> {
    fn publication(
        &self,
    ) -> crate::analyzer::semantic_model::runtime::PreparedPythonRuntimePublication {
        use crate::analyzer::semantic_model::runtime::PreparedPythonRuntimePublication;
        match self.selection {
            PythonRuntimeSelectionChange::Select {
                evidence_digest, ..
            } => PreparedPythonRuntimePublication::Select(evidence_digest),
            PythonRuntimeSelectionChange::Withdraw => PreparedPythonRuntimePublication::Withdraw,
        }
    }

    pub(crate) fn is_withdrawal(&self) -> bool {
        matches!(self.selection, PythonRuntimeSelectionChange::Withdraw)
    }

    pub(crate) fn split(
        self,
    ) -> (
        PreparedPythonStoreCommit,
        impl FnOnce(&PythonRuntimePublication) -> Result<(), StoreError> + 'a,
    ) {
        let admitted = crate::CancellationToken::default();
        let base_for_reconcile = self.base_snapshot.clone();
        let reconcile = self.reconcile;
        let reconcile_token = admitted.clone();
        let commit = PreparedPythonStoreCommit {
            store: self.store,
            snapshots: self.snapshots,
            base_snapshot: self.base_snapshot,
            incarnation: self.incarnation,
            selection: self.selection,
            admitted,
        };
        (commit, move |publication| {
            reconcile(&reconcile_token)?;
            if publication.snapshot != base_for_reconcile {
                brokk_bifrost_core::analyzer::project::advance_analyzer_input_epoch();
            }
            Ok(())
        })
    }
}

fn prepare_python_runtime<'a>(
    workspace: &'a WorkspaceAnalyzer,
    config: &AnalyzerConfig,
    activation: &mut SemanticModelActivationRequest,
    context: &DependencyPackWorkspaceContext<'_>,
) -> Result<Option<PreparedDependencyRuntime<'a>>, StoreError> {
    for support in crate::analyzer::languages::registered_language_supports() {
        if let Some(prepared) =
            support.prepare_dependency_runtime(workspace, config, activation, context)?
        {
            return Ok(Some(prepared));
        }
    }
    Ok(None)
}

struct PreviousRead(crate::analyzer::semantic_model::SemanticModelActivationRead);

#[derive(Debug)]
pub(crate) struct DependencyActivationRefusal {
    pub(crate) ecosystems: Vec<DependencyPackEcosystemOutcome>,
    pub(crate) error: crate::analyzer::semantic_model::CatalogError,
}

// This effect is held only for the activation call; keep the prepared runtime
// inline to preserve the publication path's allocation behavior.
#[allow(clippy::large_enum_variant)]
enum DependencyPublicationEffect<'a> {
    Acquiring(Option<PreviousRead>),
    Unchanged(PreviousRead),
    PreparedRuntime(PreparedDependencyRuntime<'a>),
}

/// Serializes one source selection from prelude through final publication.
/// Nested acquisition uses this producer token rather than reacquiring a lock.
pub struct SemanticModelActivationTransaction<'a> {
    owner: &'a WorkspaceAnalyzer,
    previous: Option<crate::analyzer::semantic_model::SemanticModelActivationRead>,
    context: SemanticModelActivationContext<'a>,
    _guard: Option<crate::analyzer::semantic_model::runtime::SemanticModelActivationGuard<'a>>,
}

/// A call-bounded view of the existing producer token for explicit host selection.
/// It exposes no workspace getter, conversion, or second producer.
///
/// ```compile_fail
/// use brokk_bifrost_analysis::analyzer::workspace::SemanticModelSelectionToken;
/// fn cannot_reacquire(token: SemanticModelSelectionToken<'_, '_>) {
///     token.workspace().activate_dependency_packs();
/// }
/// ```
/// A selection view is single-use, so it cannot publish one catalog while
/// retaining another selection's replay recipe.
///
/// ```compile_fail
/// use brokk_bifrost_analysis::analyzer::{workspace::SemanticModelSelectionToken,
///     semantic_model::{SemanticPackCatalog, SemanticModelActivationRequest}};
/// use brokk_bifrost_analysis::CancellationToken;
/// fn cannot_select_twice(token: SemanticModelSelectionToken<'_, '_>, catalog: std::sync::Arc<SemanticPackCatalog>,
///     request: &SemanticModelActivationRequest, cancel: &CancellationToken) {
///     token.acquire_active_semantic_models(std::sync::Arc::clone(&catalog), None, request, cancel);
///     token.acquire_active_semantic_models(catalog, None, request, cancel);
/// }
/// ```
pub struct SemanticModelSelectionToken<'activation, 'owner> {
    transaction: &'activation SemanticModelActivationTransaction<'owner>,
}

impl SemanticModelSelectionToken<'_, '_> {
    pub fn activate_dependency_packs(
        self,
        config: &AnalyzerConfig,
        ecosystems: &[DependencyPackEcosystem],
        context: DependencyPackWorkspaceContext<'_, Arc<SemanticPackCatalog>>,
    ) -> DependencyPackActivationOutcome {
        let DependencyPackWorkspaceContext {
            catalog,
            persistence,
            activation,
            limits,
            cancellation,
        } = context;
        if cancellation.is_cancelled() {
            let outcome = DependencyPackActivationOutcome::cancelled(ecosystems, activation.limits);
            self.transaction.complete_outcome(&outcome);
            return outcome;
        }
        let selected = self
            .transaction
            .ensure_direct_source(
                &catalog,
                activation.clone().into(),
                persistence,
                Some((
                    config,
                    ecosystems,
                    limits,
                    DependencyPackPublicationKind::Full,
                )),
            )
            .and_then(|()| self.transaction.retain_owned_catalog(Arc::clone(&catalog)));
        if let Err(error) = selected {
            return DependencyPackActivationOutcome {
                ecosystems: vec![],
                diagnostic_refresh_required: false,
                runtime: Some(
                    self.transaction
                        .complete_selection_error(activation.limits, error),
                ),
            };
        }
        self.transaction.activate_dependency_packs_with_inputs(
            config,
            ecosystems,
            DependencyPackWorkspaceContext {
                catalog: &catalog,
                persistence,
                activation,
                limits,
                cancellation,
            },
            None,
            DependencyPackPublicationKind::Full,
            None,
            None,
        )
    }

    pub fn acquire_active_semantic_models(
        self,
        catalog: Arc<crate::analyzer::semantic_model::SemanticPackCatalog>,
        persistence: Option<
            crate::analyzer::semantic_model::SemanticModelActivationPersistence<'_>,
        >,
        request: &crate::analyzer::semantic_model::SemanticModelActivationRequest,
        cancellation: &crate::CancellationToken,
    ) -> crate::analyzer::semantic_model::SemanticModelRuntimeOutcome {
        if !cancellation.is_cancelled() {
            let selected = self
                .transaction
                .ensure_direct_source(&catalog, request.clone().into(), persistence, None)
                .and_then(|()| self.transaction.retain_owned_catalog(Arc::clone(&catalog)));
            if let Err(error) = selected {
                return self
                    .transaction
                    .complete_selection_error(request.limits, error);
            }
        }
        self.transaction.acquire_active_semantic_models(
            &catalog,
            persistence,
            request,
            cancellation,
        )
    }
}

struct SemanticModelActivationContextState {
    /// Last admitted owner Read, used only to restore a cancelled attempt.
    completed:
        std::cell::RefCell<Option<crate::analyzer::semantic_model::SemanticModelActivationRead>>,
    /// Exact call-local result, including a refusal that is never published.
    result:
        std::cell::RefCell<Option<crate::analyzer::semantic_model::SemanticModelActivationRead>>,
    started: std::cell::Cell<bool>,
    source: std::cell::RefCell<Option<Arc<super::packs_document::SelectedCatalogSource>>>,
    bootstrap: std::cell::RefCell<Option<Arc<super::packs_document::WorkspaceBootstrapSelection>>>,
}
enum SemanticModelActivationContext<'a> {
    Owned(SemanticModelActivationContextState),
    Borrowed(&'a SemanticModelActivationContextState),
}
impl SemanticModelActivationContext<'_> {
    fn state(&self) -> &SemanticModelActivationContextState {
        match self {
            Self::Owned(state) => state,
            Self::Borrowed(state) => state,
        }
    }
}

impl<'a, 'owner: 'a> From<&'a SemanticModelActivationTransaction<'owner>>
    for SemanticModelActivationTransaction<'a>
{
    fn from(parent: &'a SemanticModelActivationTransaction<'owner>) -> Self {
        Self {
            owner: parent.owner,
            previous: parent.previous.clone(),
            context: SemanticModelActivationContext::Borrowed(parent.context.state()),
            _guard: None,
        }
    }
}

impl<'owner> SemanticModelActivationTransaction<'owner> {
    pub fn selection_token(&self) -> SemanticModelSelectionToken<'_, 'owner> {
        SemanticModelSelectionToken { transaction: self }
    }

    pub fn mark_explicit_selection(&self) {
        if let Some(caches) = self.owner.analyzer().snapshot_caches() {
            caches.semantic_models().mark_explicit_selection();
        }
    }

    pub(crate) fn remember_catalog_source(
        &self,
        source: Arc<super::packs_document::SelectedCatalogSource>,
    ) -> Result<(), crate::analyzer::semantic_model::CatalogError> {
        if let Some(committed) = self.context.state().source.borrow().as_ref() {
            committed.verify_reselection(&source)?;
        }
        // All transaction factories stage here, including workspace and Legacy
        // recipes whose bootstrap can fail before acquisition. Pin the actual
        // immutable authority before any such recipe becomes publication intent.
        crate::analyzer::semantic_model::runtime::bind_host_authority(
            self.owner.analyzer(),
            source.global_request(),
        )?;
        let valid = source.validation();
        let caches = self
            .owner
            .analyzer()
            .snapshot_caches()
            .ok_or(crate::analyzer::semantic_model::CatalogError::Cancelled)?;
        caches
            .semantic_models()
            .stage_catalog_source(Arc::clone(&source))?;
        *self.context.state().source.borrow_mut() = Some(source);
        *self.context.state().bootstrap.borrow_mut() = None;
        valid
    }

    fn ensure_direct_source(
        &self,
        catalog: &crate::analyzer::semantic_model::SemanticPackCatalog,
        inputs: ActivationInputs,
        persistence: Option<
            crate::analyzer::semantic_model::SemanticModelActivationPersistence<'_>,
        >,
        dependencies: Option<(
            &AnalyzerConfig,
            &[DependencyPackEcosystem],
            DependencyPackLimits,
            DependencyPackPublicationKind,
        )>,
    ) -> Result<(), crate::analyzer::semantic_model::CatalogError> {
        self.ensure_direct_inputs(catalog, inputs, persistence, dependencies, None)
    }

    fn ensure_direct_inputs(
        &self,
        catalog: &crate::analyzer::semantic_model::SemanticPackCatalog,
        inputs: ActivationInputs,
        persistence: Option<
            crate::analyzer::semantic_model::SemanticModelActivationPersistence<'_>,
        >,
        dependencies: Option<(
            &AnalyzerConfig,
            &[DependencyPackEcosystem],
            DependencyPackLimits,
            DependencyPackPublicationKind,
        )>,
        runtime_evidence: Option<&[crate::analyzer::semantic_model::DependencyEvidencePublication]>,
    ) -> Result<(), crate::analyzer::semantic_model::CatalogError> {
        crate::analyzer::semantic_model::runtime::validate_host_binding(
            self.owner.analyzer(),
            &inputs.request,
        )?;
        if let Some(source) = self.context.state().source.borrow().as_ref() {
            source.verify_direct_inputs(
                self,
                catalog,
                inputs,
                persistence,
                dependencies,
                runtime_evidence,
            )
        } else {
            self.remember_catalog_source(super::packs_document::SelectedCatalogSource::direct(
                self,
                catalog,
                inputs,
                persistence,
                dependencies,
                runtime_evidence,
            )?)
        }
    }

    fn ensure_pipeline_source(
        &self,
        catalog: &crate::analyzer::semantic_model::SemanticPackCatalog,
        inputs: ActivationInputs,
        persistence: Option<
            crate::analyzer::semantic_model::SemanticModelActivationPersistence<'_>,
        >,
        dependencies: Option<(
            &AnalyzerConfig,
            &[DependencyPackEcosystem],
            DependencyPackLimits,
            DependencyPackPublicationKind,
        )>,
    ) -> Result<(), crate::analyzer::semantic_model::CatalogError> {
        crate::analyzer::semantic_model::runtime::validate_host_binding(
            self.owner.analyzer(),
            &inputs.request,
        )?;
        if let Some(source) = self.context.state().source.borrow().as_ref() {
            source.verify_pipeline_inputs(self, catalog, inputs, persistence, dependencies)
        } else {
            self.ensure_direct_inputs(catalog, inputs, persistence, dependencies, None)
        }
    }

    pub(crate) fn with_workspace_operation<T>(
        &self,
        run: impl FnOnce(
            &AnalyzerConfig,
            super::packs_document::WorkspaceActivationSources<'_>,
            &[crate::analyzer::semantic_model::SemanticModelActivationEvidence],
        ) -> Result<T, super::packs_document::WorkspaceActivationError>,
    ) -> Result<T, super::packs_document::WorkspaceActivationError> {
        let source = self
            .context
            .state()
            .source
            .borrow()
            .clone()
            .ok_or_else(|| {
                crate::analyzer::semantic_model::CatalogError::Integrity(
                    "workspace operation has no staged source".into(),
                )
            })?;
        source.with_workspace_operation(run)
    }

    pub(crate) fn needs_python_runtime_publication(&self, config: &AnalyzerConfig) -> bool {
        let source = self.context.state().source.borrow();
        let config = source
            .as_ref()
            .and_then(|source| source.dependency_config_for(DependencyPackEcosystem::Python))
            .unwrap_or(config);
        !config.python.runtime_environments.is_empty() || self.owner.has_committed_python_runtime()
    }

    pub(crate) fn selected_source_ecosystems(
        &self,
        selected: &[DependencyPackEcosystem],
    ) -> Result<Vec<DependencyPackEcosystem>, crate::analyzer::semantic_model::CatalogError> {
        self.context
            .state()
            .source
            .borrow()
            .as_ref()
            .map(|source| {
                source
                    .ecosystems(self.owner)
                    .into_iter()
                    .filter(|ecosystem| selected.contains(ecosystem))
                    .collect()
            })
            .ok_or_else(|| {
                crate::analyzer::semantic_model::CatalogError::Integrity(
                    "workspace activation has no selected source before preparation".into(),
                )
            })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn ensure_workspace_source(
        &self,
        catalog: &crate::analyzer::semantic_model::SemanticPackCatalog,
        config: &AnalyzerConfig,
        sources: super::packs_document::WorkspaceActivationSources<'_>,
        additional_evidence: &[crate::analyzer::semantic_model::SemanticModelActivationEvidence],
        release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
        selected: &[DependencyPackEcosystem],
        kind: DependencyPackPublicationKind,
    ) -> Result<(), crate::analyzer::semantic_model::CatalogError> {
        self.remember_catalog_source(super::packs_document::SelectedCatalogSource::workspace(
            self,
            catalog,
            config,
            sources,
            additional_evidence,
            release_selection,
            selected,
            kind,
        )?)
    }

    /// Record the session's recomputation intent, not its derived bootstrap evidence.
    pub fn record_default_workspace_selection(
        &self,
        catalog: &crate::analyzer::semantic_model::SemanticPackCatalog,
        config: &AnalyzerConfig,
        sources: super::packs_document::WorkspaceActivationSources<'_>,
    ) -> Result<(), crate::analyzer::semantic_model::CatalogError> {
        self.remember_catalog_source(
            super::packs_document::SelectedCatalogSource::session_default(
                self, catalog, config, sources,
            ),
        )
    }

    pub fn record_explicit_workspace_selection(
        &self,
        catalog: &crate::analyzer::semantic_model::SemanticPackCatalog,
        sources: super::packs_document::WorkspaceActivationSources<'_>,
        explicit_evidence: &[crate::analyzer::semantic_model::SemanticModelActivationEvidence],
        request: &crate::analyzer::semantic_model::SemanticModelActivationRequest,
    ) -> Result<(), crate::analyzer::semantic_model::CatalogError> {
        crate::analyzer::semantic_model::runtime::validate_host_binding(
            self.owner.analyzer(),
            request,
        )?;
        self.remember_catalog_source(
            super::packs_document::SelectedCatalogSource::explicit_legacy(
                self,
                catalog,
                sources,
                explicit_evidence,
                request,
            ),
        )
    }

    pub(crate) fn selection_request(
        &self,
        evidence: Vec<crate::analyzer::semantic_model::SemanticModelActivationEvidence>,
        controls: Vec<crate::analyzer::semantic_model::SemanticModelActivationControl>,
        release_selection: crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    ) -> crate::analyzer::semantic_model::SemanticModelActivationRequest {
        match self.context.state().source.borrow().as_ref() {
            Some(source) => source.request(self.owner, evidence, controls, release_selection),
            None => super::packs_document::semantic_model_activation_request(
                self.owner,
                evidence,
                controls,
                release_selection,
            ),
        }
    }

    pub fn bootstrap_selection(
        &self,
        config: Option<&super::packs_document::WorkspacePacksConfig>,
    ) -> Arc<super::packs_document::WorkspaceBootstrapSelection> {
        if let Some(bootstrap) = self.context.state().bootstrap.borrow().as_ref() {
            return Arc::clone(bootstrap);
        }
        let evidence = super::packs_document::workspace_bootstrap_evidence(self.owner);
        let coverage = self.context.state().source.borrow().as_ref().map_or(
            super::packs_document::ReleaseCoverage::WholeRelease,
            |source| source.coverage(self.owner, config, &evidence),
        );
        let bootstrap = super::packs_document::WorkspaceBootstrapSelection::new(
            coverage,
            evidence,
            self.owner.retention_budget(),
        );
        *self.context.state().bootstrap.borrow_mut() = Some(Arc::clone(&bootstrap));
        bootstrap
    }

    pub(crate) fn computed_bootstrap(
        &self,
    ) -> Option<Arc<super::packs_document::WorkspaceBootstrapSelection>> {
        self.context.state().bootstrap.borrow().clone()
    }

    /// Prepare a consuming installed/full replay bound to this producer token.
    /// The consuming installed stage owns the verified catalog for its existing capability.
    pub fn prepare_selected_catalog_source<'activation>(
        &'activation self,
        selected: Option<&[DependencyPackEcosystem]>,
        previous_capability: Option<&super::packs_document::WorkspaceActivationUpdateSource>,
    ) -> Result<
        super::packs_document::PreparedSelectedCatalogRefresh<'activation, 'owner>,
        super::packs_document::WorkspaceActivationError,
    > {
        let source = self
            .owner
            .analyzer()
            .snapshot_caches()
            .and_then(|c| c.semantic_models().selected_catalog_source());
        let capability = self.owner.selected_catalog_capability();
        let result = match source {
            Some(source) => source.prepare(
                self,
                selected,
                capability
                    .as_deref()
                    .filter(|capability| source.matches_capability(capability))
                    .or_else(|| {
                        previous_capability
                            .filter(|capability| source.matches_capability(capability))
                    }),
            ),
            None => Err(crate::analyzer::semantic_model::CatalogError::Integrity(
                "no selected catalog source is available for refresh".into(),
            )
            .into()),
        };
        if let Err(error) = &result {
            self.setup_failed(error);
        }
        result
    }

    /// Replay the selection under the same token as its session capability.
    pub fn refresh_selected_catalog_source(
        &self,
        selected: Option<&[DependencyPackEcosystem]>,
        previous_capability: Option<&super::packs_document::WorkspaceActivationUpdateSource>,
    ) -> Result<
        super::packs_document::SelectedCatalogRefresh,
        super::packs_document::WorkspaceActivationError,
    > {
        let source = self
            .owner
            .analyzer()
            .snapshot_caches()
            .and_then(|c| c.semantic_models().selected_catalog_source());
        let capability = self.owner.selected_catalog_capability();
        let result = match source {
            Some(source) => source.refresh(
                self,
                selected,
                capability
                    .as_deref()
                    .filter(|capability| source.matches_capability(capability))
                    .or_else(|| {
                        previous_capability
                            .filter(|capability| source.matches_capability(capability))
                    }),
            ),
            None => Err(crate::analyzer::semantic_model::CatalogError::Integrity(
                "no selected catalog source is available for refresh".into(),
            )
            .into()),
        };
        if let Err(error) = &result {
            self.setup_failed(error);
        }
        result
    }
    pub fn workspace(&self) -> &WorkspaceAnalyzer {
        self.owner
    }

    /// The owner result observed after entering the producer transaction.
    /// A lazy default worker checks this before selecting any ambient source.
    pub fn previous_read(
        &self,
    ) -> Option<&crate::analyzer::semantic_model::SemanticModelActivationRead> {
        self.previous.as_ref()
    }

    pub fn begin_selection(&self) {
        if !self.context.state().started.replace(true) {
            self.record_semantic_model_activation_progress(
                crate::analyzer::semantic_model::SemanticModelWarmStage::SelectedNotPublished,
                &[],
                None,
            );
        }
    }

    pub(crate) fn staged_catalog_source(
        &self,
    ) -> Option<Arc<super::packs_document::SelectedCatalogSource>> {
        self.context.state().source.borrow().clone()
    }

    pub(crate) fn staged_catalog_capability(
        &self,
    ) -> Option<Arc<super::packs_document::WorkspaceActivationUpdateSource>> {
        self.owner
            .analyzer()
            .snapshot_caches()
            .and_then(|caches| caches.semantic_models().staged_catalog_capability())
    }

    /// The operational capability is staged beside its recipe and moves with
    /// the publication, including a terminal failure that remains repairable.
    pub fn retain_catalog_capability(
        &self,
        capability: Arc<super::packs_document::WorkspaceActivationUpdateSource>,
    ) -> Result<(), crate::analyzer::semantic_model::CatalogError> {
        self.owner
            .analyzer()
            .snapshot_caches()
            .ok_or(crate::analyzer::semantic_model::CatalogError::Cancelled)?
            .semantic_models()
            .stage_catalog_capability(capability)
    }

    fn retain_owned_catalog(
        &self,
        catalog: Arc<SemanticPackCatalog>,
    ) -> Result<(), crate::analyzer::semantic_model::CatalogError> {
        self.retain_catalog_capability(Arc::new(
            super::packs_document::WorkspaceActivationUpdateSource::new(
                catalog,
                vec![],
                None,
                self.owner.retention_budget(),
            )?,
        ))
    }

    pub(crate) fn retain_catalog_prelude(
        &self,
        evidence: &[crate::analyzer::semantic_model::SemanticModelActivationEvidence],
        release_selection: crate::analyzer::semantic_model::SemanticModelReleaseSelection,
        bundle_witness: Option<super::packs_document::ReleaseBundleWitness>,
    ) -> Result<(), crate::analyzer::semantic_model::CatalogError> {
        if let Some(capability) = self
            .owner
            .analyzer()
            .snapshot_caches()
            .and_then(|c| c.semantic_models().selected_operation_capability())
        {
            self.retain_catalog_capability(Arc::new(capability.with_activation_prelude(
                evidence.to_vec(),
                release_selection,
                bundle_witness,
                self.owner.retention_budget(),
            )))?;
        }
        Ok(())
    }

    /// Initial operation using the already-open verified catalog and captured
    /// configuration; completion never reopens or reselects these inputs.
    pub fn prepare_initial_catalog_source<'activation>(
        &'activation self,
        catalog: Arc<crate::analyzer::semantic_model::SemanticPackCatalog>,
        config: &AnalyzerConfig,
        sources: super::packs_document::WorkspaceActivationSources<'_>,
        selected: Option<&[DependencyPackEcosystem]>,
    ) -> Result<
        super::packs_document::PreparedSelectedCatalogRefresh<'activation, 'owner>,
        super::packs_document::WorkspaceActivationError,
    > {
        let result = super::packs_document::SelectedCatalogSource::prepare_initial(
            self, catalog, config, sources, selected,
        );
        if let Err(error) = &result {
            self.setup_failed(error);
        }
        result
    }

    pub fn cancellation(&self) -> crate::CancellationToken {
        self.owner
            .analyzer()
            .snapshot_caches()
            .map(|c| c.semantic_models().activation_cancellation())
            .unwrap_or_default()
    }

    pub fn record_semantic_model_activation_progress(
        &self,
        stage: crate::analyzer::semantic_model::SemanticModelWarmStage,
        pending: &[crate::analyzer::semantic_model::PendingDependencyPackAcquisition],
        shipped: Option<&str>,
    ) {
        use crate::analyzer::semantic_model::{
            SemanticModelActivationInput, SemanticModelActivationRead,
        };
        self.context.state().started.set(true);
        self.context.state().result.borrow_mut().take();
        if let Some(caches) = self.owner.analyzer().snapshot_caches() {
            caches.semantic_models().publish_activation_progress(
                SemanticModelActivationRead::reduce(SemanticModelActivationInput::Pending {
                    analyzer: self.owner.analyzer(),
                    stage,
                    pending_acquisitions: pending,
                    shipped_pack_acquisition: shipped,
                }),
            );
        }
    }

    pub fn record_semantic_model_activation_failure(&self, reason: String) {
        use crate::analyzer::semantic_model::{
            SemanticModelActivationInput, SemanticModelActivationRead,
        };
        self.complete_read(SemanticModelActivationRead::reduce(
            SemanticModelActivationInput::WarmFailed {
                analyzer: self.owner.analyzer(),
                cause: &reason,
            },
        ));
    }

    /// Existing runtime acquisition under this same source-selection guard.
    pub fn acquire_active_semantic_models(
        &self,
        catalog: &crate::analyzer::semantic_model::SemanticPackCatalog,
        persistence: Option<
            crate::analyzer::semantic_model::SemanticModelActivationPersistence<'_>,
        >,
        request: &crate::analyzer::semantic_model::SemanticModelActivationRequest,
        cancellation: &crate::CancellationToken,
    ) -> crate::analyzer::semantic_model::SemanticModelRuntimeOutcome {
        self.acquire_active_semantic_models_with_evidence(
            catalog,
            persistence,
            request,
            None,
            cancellation,
        )
    }

    fn complete_selection_error(
        &self,
        limits: crate::analyzer::semantic_model::SemanticModelRuntimeLimits,
        error: crate::analyzer::semantic_model::CatalogError,
    ) -> crate::analyzer::semantic_model::SemanticModelRuntimeOutcome {
        let refused = matches!(
            &error,
            crate::analyzer::semantic_model::CatalogError::ActivationBindingConflict { .. }
                | crate::analyzer::semantic_model::CatalogError::ConcurrentCatalogChange
                | crate::analyzer::semantic_model::CatalogError::CatalogChangeAfterPublication
        );
        let mut outcome = crate::analyzer::semantic_model::runtime::catalog_lifecycle_error(
            limits,
            "select catalog",
            error,
        );
        if refused {
            self.restore_committed_selection();
            self.retain_call_local_read(
                crate::analyzer::semantic_model::SemanticModelActivationRead::reduce(
                    crate::analyzer::semantic_model::SemanticModelActivationInput::Runtime {
                        ecosystems: &[],
                        runtime: Some(&outcome),
                    },
                ),
            );
        } else if !self.complete_runtime_outcome(&[], Some(&outcome)) {
            outcome = crate::analyzer::semantic_model::runtime::stale_generation_outcome(limits);
        }
        outcome
    }

    pub(crate) fn acquire_active_semantic_models_with_evidence(
        &self,
        catalog: &SemanticPackCatalog,
        persistence: Option<
            crate::analyzer::semantic_model::SemanticModelActivationPersistence<'_>,
        >,
        request: &crate::analyzer::semantic_model::SemanticModelActivationRequest,
        dependency_evidence: Option<
            &[crate::analyzer::semantic_model::DependencyEvidencePublication],
        >,
        cancellation: &crate::CancellationToken,
    ) -> crate::analyzer::semantic_model::SemanticModelRuntimeOutcome {
        let source = self.staged_catalog_source();
        let capability = self.staged_catalog_capability();
        let bootstrap = self.computed_bootstrap();
        for attempt in 0..3 {
            if cancellation.is_cancelled() || self.cancellation().is_cancelled() {
                return self.complete_selection_error(
                    request.limits,
                    crate::analyzer::semantic_model::CatalogError::Cancelled,
                );
            }
            self.begin_selection();
            if attempt > 0 {
                if let Some(source) = &source
                    && let Err(error) = self.remember_catalog_source(Arc::clone(source))
                {
                    return self.complete_selection_error(request.limits, error);
                }
                if let Some(capability) = &capability
                    && let Err(error) = self.retain_catalog_capability(Arc::clone(capability))
                {
                    return self.complete_selection_error(request.limits, error);
                }
                *self.context.state().bootstrap.borrow_mut() = bootstrap.clone();
            }
            let result = catalog
                .with_activation_publication(|receipt| {
                    self.acquire_active_semantic_models_staged(
                        receipt,
                        catalog,
                        persistence,
                        request,
                        dependency_evidence,
                        cancellation,
                    )
                })
                .and_then(|result| result);
            if result.is_err()
                && (cancellation.is_cancelled() || self.cancellation().is_cancelled())
            {
                return self.complete_selection_error(
                    request.limits,
                    crate::analyzer::semantic_model::CatalogError::Cancelled,
                );
            }
            match result {
                Ok(mut outcome) => {
                    if !self.complete_runtime_outcome(&[], Some(&outcome)) {
                        outcome =
                            crate::analyzer::semantic_model::runtime::stale_generation_outcome(
                                request.limits,
                            );
                    }
                    return outcome;
                }
                Err(crate::analyzer::semantic_model::CatalogError::ConcurrentCatalogChange)
                    if attempt < 2 =>
                {
                    if !self.restore_committed_selection() {
                        return crate::analyzer::semantic_model::runtime::stale_generation_outcome(
                            request.limits,
                        );
                    }
                }
                Err(error) => return self.complete_selection_error(request.limits, error),
            }
        }
        unreachable!("bounded activation loop returns on its final attempt")
    }

    pub(crate) fn acquire_active_semantic_models_validated(
        &self,
        catalog: &SemanticPackCatalog,
        request: &crate::analyzer::semantic_model::SemanticModelActivationRequest,
        cancellation: &crate::CancellationToken,
        validate: impl FnOnce(
            &crate::analyzer::semantic_model::SemanticModelRuntimeOutcome,
        ) -> Result<(), super::packs_document::WorkspaceActivationError>,
    ) -> Result<
        crate::analyzer::semantic_model::SemanticModelRuntimeOutcome,
        super::packs_document::WorkspaceActivationError,
    > {
        if cancellation.is_cancelled() {
            let outcome = crate::analyzer::semantic_model::runtime::catalog_lifecycle_error(
                request.limits,
                "activation cancelled before selection",
                crate::analyzer::semantic_model::CatalogError::Cancelled,
            );
            validate(&outcome)?;
            self.complete_runtime_outcome(&[], Some(&outcome));
            return Ok(outcome);
        }
        self.begin_selection();

        catalog
            .with_activation_publication(|receipt| {
                let mut outcome = self.acquire_active_semantic_models_staged_with_binding(
                    receipt,
                    catalog,
                    None,
                    request,
                    None,
                    cancellation,
                    || self.ensure_pipeline_source(catalog, request.clone().into(), None, None),
                )?;
                validate(&outcome)?;
                if !self.complete_runtime_outcome(&[], Some(&outcome)) {
                    outcome = crate::analyzer::semantic_model::runtime::stale_generation_outcome(
                        request.limits,
                    );
                }
                Ok(outcome)
            })
            .map_err(super::packs_document::WorkspaceActivationError::from)?
    }

    fn acquire_active_semantic_models_staged(
        &self,
        receipt: &ActivationPublicationReceipt<'_>,
        catalog: &SemanticPackCatalog,
        persistence: Option<
            crate::analyzer::semantic_model::SemanticModelActivationPersistence<'_>,
        >,
        request: &crate::analyzer::semantic_model::SemanticModelActivationRequest,
        dependency_evidence: Option<
            &[crate::analyzer::semantic_model::DependencyEvidencePublication],
        >,
        cancellation: &crate::CancellationToken,
    ) -> Result<
        crate::analyzer::semantic_model::SemanticModelRuntimeOutcome,
        crate::analyzer::semantic_model::CatalogError,
    > {
        self.acquire_active_semantic_models_staged_with_binding(
            receipt,
            catalog,
            persistence,
            request,
            dependency_evidence,
            cancellation,
            || {
                self.ensure_direct_inputs(
                    catalog,
                    request.clone().into(),
                    persistence,
                    None,
                    dependency_evidence,
                )
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn acquire_active_semantic_models_staged_with_binding(
        &self,
        receipt: &ActivationPublicationReceipt<'_>,
        catalog: &SemanticPackCatalog,
        persistence: Option<
            crate::analyzer::semantic_model::SemanticModelActivationPersistence<'_>,
        >,
        request: &crate::analyzer::semantic_model::SemanticModelActivationRequest,
        dependency_evidence: Option<
            &[crate::analyzer::semantic_model::DependencyEvidencePublication],
        >,
        cancellation: &crate::CancellationToken,
        bind: impl FnOnce() -> Result<(), crate::analyzer::semantic_model::CatalogError>,
    ) -> Result<
        crate::analyzer::semantic_model::SemanticModelRuntimeOutcome,
        crate::analyzer::semantic_model::CatalogError,
    > {
        if cancellation.is_cancelled() {
            return Ok(
                crate::analyzer::semantic_model::runtime::catalog_lifecycle_error(
                    request.limits,
                    "activation cancelled before selection",
                    crate::analyzer::semantic_model::CatalogError::Cancelled,
                ),
            );
        }
        bind()?;
        self.begin_selection();
        let cancellation = cancellation.combined_with(&self.cancellation());
        use crate::analyzer::semantic_model::runtime::{
            RuntimeArtifactPublication, acquire_active_semantic_models_with_runtime_artifacts,
        };
        acquire_active_semantic_models_with_runtime_artifacts(
            receipt,
            self.owner.analyzer(),
            catalog,
            persistence,
            request,
            dependency_evidence,
            RuntimeArtifactPublication::default(),
            &cancellation,
        )
    }

    pub fn read(&self) -> crate::analyzer::semantic_model::SemanticModelActivationRead {
        if let Some(read) = self.context.state().result.borrow().as_ref() {
            return read.clone();
        }
        self.owner.analyzer().snapshot_caches().map_or_else(
            || crate::analyzer::semantic_model::SemanticModelActivationRead::pending(None),
            |caches| caches.semantic_models().capture_activation_read(),
        )
    }

    fn retain_completed_result(
        &self,
        result: Result<
            crate::analyzer::semantic_model::SemanticModelActivationRead,
            crate::analyzer::semantic_model::SemanticModelActivationRead,
        >,
    ) -> bool {
        let committed = result.is_ok();
        let read = result.unwrap_or_else(|stale| stale);
        if committed {
            *self.context.state().completed.borrow_mut() = Some(read.clone());
        }
        *self.context.state().result.borrow_mut() = Some(read);
        committed
    }

    fn complete_read(
        &self,
        read: crate::analyzer::semantic_model::SemanticModelActivationRead,
    ) -> bool {
        match self.owner.analyzer().snapshot_caches() {
            Some(caches) => self
                .retain_completed_result(caches.semantic_models().complete_activation_result(read)),
            None => self.retain_completed_result(Err(read)),
        }
    }

    pub(crate) fn restore_committed_selection(&self) -> bool {
        let previous = self
            .context
            .state()
            .completed
            .borrow()
            .clone()
            .or_else(|| self.previous.clone());
        let current = self
            .owner
            .analyzer()
            .snapshot_caches()
            .is_some_and(|caches| {
                caches
                    .semantic_models()
                    .restore_cancelled_activation(previous)
            });
        // A cancelled uncommitted preparation is retryable. A selection this
        // transaction already committed remains pinned across later refusals.
        let selected = self
            .context
            .state()
            .completed
            .borrow()
            .is_some()
            .then(|| {
                self.owner
                    .analyzer()
                    .snapshot_caches()
                    .and_then(|caches| caches.semantic_models().selected_catalog_source())
            })
            .flatten();
        *self.context.state().source.borrow_mut() = selected;
        self.context.state().bootstrap.borrow_mut().take();
        self.context.state().started.set(false);
        current
    }

    fn retain_refusal_read(
        &self,
        refusal: crate::analyzer::semantic_model::SemanticModelActivationRead,
        current: bool,
    ) {
        let refusal = if current {
            refusal
        } else {
            crate::analyzer::semantic_model::SemanticModelActivationRead::unavailable(
                "analyzer binding changed during semantic-model activation".into(),
            )
        };
        self.retain_call_local_read(refusal);
    }

    fn retain_call_local_read(
        &self,
        refusal: crate::analyzer::semantic_model::SemanticModelActivationRead,
    ) {
        let refusal = self.owner.analyzer().snapshot_caches().map_or_else(
            || refusal.clone(),
            |caches| {
                caches
                    .semantic_models()
                    .charge_activation_read(refusal.clone())
            },
        );
        *self.context.state().result.borrow_mut() = Some(refusal);
    }

    fn restore_selection_after_refusal(
        &self,
        refusal: crate::analyzer::semantic_model::SemanticModelActivationRead,
    ) -> bool {
        let current = self.restore_committed_selection();
        self.retain_refusal_read(refusal, current);
        current
    }

    fn complete_runtime_outcome(
        &self,
        ecosystems: &[DependencyPackEcosystemOutcome],
        runtime: Option<&crate::analyzer::semantic_model::SemanticModelRuntimeOutcome>,
    ) -> bool {
        use crate::analyzer::semantic_model::{
            SemanticModelActivationInput, SemanticModelActivationRead, SemanticModelRuntimeOutcome,
        };
        if matches!(runtime, Some(SemanticModelRuntimeOutcome::Cancelled(_))) {
            return self.restore_selection_after_refusal(SemanticModelActivationRead::reduce(
                SemanticModelActivationInput::Runtime {
                    ecosystems,
                    runtime,
                },
            ));
        }
        self.complete_read(SemanticModelActivationRead::reduce(
            SemanticModelActivationInput::Runtime {
                ecosystems,
                runtime,
            },
        ))
    }

    fn complete_outcome(&self, outcome: &DependencyPackActivationOutcome) -> bool {
        self.complete_runtime_outcome(
            &self
                .owner
                .ecosystem_statuses_with_carried(&outcome.ecosystems),
            outcome.runtime.as_ref(),
        )
    }

    pub(crate) fn commit_dependency_python_runtime(
        &self,
        receipt: &ActivationPublicationReceipt<'_>,
        context: &DependencyPackWorkspaceContext<'_>,
        prepared: PreparedDependencyRuntime<'_>,
        read: crate::analyzer::semantic_model::SemanticModelActivationRead,
        entry_content: Option<crate::analyzer::content_identity::WorkspaceContentIdentity>,
        outcome: &mut DependencyPackActivationOutcome,
    ) -> Result<bool, crate::analyzer::semantic_model::CatalogError> {
        use crate::analyzer::semantic_model::{CatalogError, runtime};

        let mut prepared_attempt = None;
        let result = (|| {
            let Some(SemanticModelRuntimeOutcome::Ready {
                active, snapshot, ..
            }) = outcome.runtime.as_mut()
            else {
                return Err(runtime::PreparedPythonRuntimeFailure::Refused(
                    CatalogError::Cancelled,
                ));
            };
            let analyzer = self.owner.analyzer();
            let cache = analyzer
                .snapshot_caches()
                .ok_or(runtime::PreparedPythonRuntimeFailure::Refused(
                    CatalogError::Cancelled,
                ))?
                .semantic_models();
            let desired = context
                .persistence
                .map(|persistence| {
                    context.catalog.prepare_workspace_active_set(
                        persistence.scope_id,
                        persistence.store.as_ref(),
                        &runtime::active_model_members(active),
                    )
                })
                .transpose()
                .map_err(runtime::PreparedPythonRuntimeFailure::Refused)?;
            let attempt = match (context.persistence, desired.as_ref()) {
                (Some(persistence), Some(desired)) if !persistence.store.is_ephemeral() => Some(
                    context
                        .catalog
                        .prepare_activation_publication(persistence.scope_id, desired)
                        .map_err(runtime::PreparedPythonRuntimeFailure::Refused)?,
                ),
                _ => None,
            };
            prepared_attempt = attempt;
            if let Some(attempt) = attempt {
                attempt
                    .check_deadline()
                    .map_err(runtime::PreparedPythonRuntimeFailure::PreCommitRefused)?;
            }
            runtime::admit_model_publication(analyzer, context.cancellation)
                .map_err(runtime::PreparedPythonRuntimeFailure::PreCommitRefused)?;
            let post_commit = |admitted: &crate::CancellationToken,
                               token: Option<
                crate::analyzer::store::PublishedSemanticPackActiveSet,
            >| {
                runtime::publish_model_outputs(
                    analyzer,
                    context.persistence,
                    active,
                    &active.activation_report().publication_diagnostics,
                    admitted,
                )?;
                if let Some(persistence) = context.persistence {
                    if persistence.store.is_ephemeral() {
                        context.catalog.reconcile_workspace_active_set(
                            persistence.scope_id,
                            persistence.store.as_ref(),
                        )?;
                    } else {
                        let token = token.as_ref().ok_or_else(|| {
                            CatalogError::Integrity(
                                "Python store did not return its committed activation token".into(),
                            )
                        })?;
                        let mirrored = context.catalog.publish_mirror(
                            persistence.scope_id,
                            persistence.store.as_ref(),
                            attempt,
                        )?;
                        if mirrored.as_ref() != Some(token) {
                            return Err(CatalogError::ActivationGenerationPending);
                        }
                        if context
                            .catalog
                            .verified_workspace_activation_generation(
                                persistence.scope_id,
                                persistence.store.as_ref(),
                            )?
                            .as_ref()
                            != Some(token)
                        {
                            return Err(CatalogError::ActivationGenerationPending);
                        }
                    }
                }
                Ok(())
            };
            // Repeat both parts of acquisition currentness before publication.
            if analyzer.workspace_content_identity() != entry_content {
                return Err(runtime::PreparedPythonRuntimeFailure::StaleSource);
            }
            let (read, committed_snapshot) = cache.complete_prepared_python_runtime(
                receipt,
                context.catalog,
                prepared,
                snapshot,
                read,
                context.cancellation,
                desired,
                attempt.map(|attempt| attempt.not_after),
                post_commit,
            )?;
            *snapshot = committed_snapshot;
            Ok(read)
        })();
        // A refusal before the Store commit releases the prepared attempt.
        let release_refused_attempt = || {
            if let (Some(persistence), Some(attempt)) = (context.persistence, prepared_attempt)
                && let Err(cleanup) = context
                    .catalog
                    .release_activation_attempt(persistence.scope_id, attempt)
            {
                eprintln!(
                    "bifrost: failed to release refused Python activation preparation for {}: {cleanup}",
                    persistence.scope_id
                );
            }
        };
        match result {
            Ok(read) => Ok(self.retain_completed_result(Ok(read))),
            Err(runtime::PreparedPythonRuntimeFailure::StaleSource) => {
                // Before the Store commit, preserve the previous publication;
                // the stale refusal belongs only to this call.
                release_refused_attempt();
                outcome.runtime =
                    Some(runtime::stale_generation_outcome(context.activation.limits));
                outcome.diagnostic_refresh_required = false;
                self.restore_selection_after_refusal(
                    crate::analyzer::semantic_model::SemanticModelActivationRead::reduce(
                        crate::analyzer::semantic_model::SemanticModelActivationInput::Runtime {
                            ecosystems: &self
                                .owner
                                .ecosystem_statuses_with_carried(&outcome.ecosystems),
                            runtime: outcome.runtime.as_ref(),
                        },
                    ),
                );
                Ok(false)
            }
            Err(runtime::PreparedPythonRuntimeFailure::PreCommitRefused(error)) => {
                release_refused_attempt();
                if matches!(error, CatalogError::ConcurrentCatalogChange) {
                    Err(error)
                } else {
                    outcome.runtime =
                        Some(self.complete_selection_error(context.activation.limits, error));
                    outcome.diagnostic_refresh_required = false;
                    Ok(false)
                }
            }
            Err(runtime::PreparedPythonRuntimeFailure::Refused(
                CatalogError::ConcurrentCatalogChange,
            )) => Err(CatalogError::ConcurrentCatalogChange),
            Err(runtime::PreparedPythonRuntimeFailure::Refused(error)) => {
                outcome.runtime =
                    Some(self.complete_selection_error(context.activation.limits, error));
                outcome.diagnostic_refresh_required = false;
                Ok(false)
            }
            Err(runtime::PreparedPythonRuntimeFailure::Settled { read, error }) => {
                self.retain_completed_result(Ok(read));
                outcome.runtime = Some(runtime::catalog_lifecycle_error(
                    context.activation.limits,
                    "commit Python runtime provider",
                    CatalogError::Integrity(error.to_string()),
                ));
                outcome.diagnostic_refresh_required = false;
                Ok(false)
            }
        }
    }

    fn dependency_runtime_read(
        &self,
        outcome: &DependencyPackActivationOutcome,
    ) -> crate::analyzer::semantic_model::SemanticModelActivationRead {
        use crate::analyzer::semantic_model::{
            SemanticModelActivationInput, SemanticModelActivationRead,
        };
        SemanticModelActivationRead::reduce(SemanticModelActivationInput::Runtime {
            ecosystems: &self
                .owner
                .ecosystem_statuses_with_carried(&outcome.ecosystems),
            runtime: outcome.runtime.as_ref(),
        })
    }

    pub(crate) fn select_no_models(
        &self,
        cancellation: &crate::CancellationToken,
    ) -> Result<(), crate::analyzer::semantic_model::CatalogError> {
        let cancellation = cancellation.combined_with(&self.cancellation());
        if cancellation.is_cancelled() {
            return Err(crate::analyzer::semantic_model::CatalogError::Cancelled);
        }
        match self.owner.analyzer().snapshot_caches() {
            Some(caches) => {
                let committed = self.retain_completed_result(
                    caches
                        .semantic_models()
                        .select_no_models_in_activation(Some(&cancellation)),
                );
                committed
                    .then_some(())
                    .ok_or(crate::analyzer::semantic_model::CatalogError::Cancelled)
            }
            None => Err(crate::analyzer::semantic_model::CatalogError::Cancelled),
        }
    }

    /// A lazy default worker may preserve a selection only when this
    /// transaction actually observed one. None performs no publication.
    pub fn preserve_previous_selection(&self) -> Option<bool> {
        self.previous
            .as_ref()
            .map(|read| self.restore_previous_read(PreviousRead(read.clone())))
    }

    fn restore_previous_read(&self, previous: PreviousRead) -> bool {
        self.complete_read(previous.0)
    }

    pub(crate) fn setup_failed(&self, error: &super::packs_document::WorkspaceActivationError) {
        use crate::analyzer::semantic_model::{CatalogError, SemanticModelOverlayStatus};
        use crate::analyzer::semantic_model::{
            SemanticModelActivationInput, SemanticModelActivationRead, SemanticModelSetupFailure,
        };
        if matches!(
            error,
            super::packs_document::WorkspaceActivationError::Catalog(
                CatalogError::ConcurrentCatalogChange
            )
        ) {
            // A refused recipe must never be committed. Preserve a settled
            // owner, but leave a fresh warm with a terminal read.
            let current = self.restore_committed_selection();
            let refusal = SemanticModelActivationRead::unavailable(error.to_string());
            if current
                && self
                    .owner
                    .semantic_model_activation_observation()
                    .is_some_and(|observation| {
                        observation.read.is_none_or(|read| {
                            matches!(read.status(), SemanticModelOverlayStatus::Pending { .. })
                        })
                    })
            {
                self.complete_read(refusal);
            } else {
                self.retain_refusal_read(refusal, current);
            }
            return;
        }
        if matches!(error, super::packs_document::WorkspaceActivationError::Catalog(crate::analyzer::semantic_model::CatalogError::Cancelled | crate::analyzer::semantic_model::CatalogError::CatalogChangeAfterPublication | crate::analyzer::semantic_model::CatalogError::ActivationBindingConflict { .. })
            | super::packs_document::WorkspaceActivationError::WorkspaceModels(crate::analyzer::semantic_model::WorkspaceSemanticModelRegistrationError::RegistrationFailed { source: crate::analyzer::semantic_model::CatalogError::Cancelled, .. })) {
            self.restore_selection_after_refusal(SemanticModelActivationRead::reduce(SemanticModelActivationInput::SetupFailed(SemanticModelSetupFailure::Activation(error))));
            return;
        }
        self.complete_read(SemanticModelActivationRead::reduce(
            SemanticModelActivationInput::SetupFailed(SemanticModelSetupFailure::Activation(error)),
        ));
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn activate_dependency_packs_with_inputs(
        &self,
        config: &AnalyzerConfig,
        ecosystems: &[DependencyPackEcosystem],
        context: DependencyPackWorkspaceContext<'_>,
        inputs: Option<&ActivationInputs>,
        kind: DependencyPackPublicationKind,
        handoff: Option<StagedDependencyDiscoveryHandoff>,
        pre_discovery_request: Option<
            &crate::analyzer::semantic_model::SemanticModelActivationRequest,
        >,
    ) -> DependencyPackActivationOutcome {
        if context.cancellation.is_cancelled() {
            let outcome =
                DependencyPackActivationOutcome::cancelled(ecosystems, context.activation.limits);
            self.complete_outcome(&outcome);
            return outcome;
        }
        self.begin_selection();

        context
            .catalog
            .with_activation_publication(|receipt| {
                self.activate_dependency_packs_with_inputs_in_publication(
                    receipt,
                    config,
                    ecosystems,
                    context,
                    inputs,
                    kind,
                    handoff,
                    pre_discovery_request,
                )
            })
            .and_then(|result| result)
            .unwrap_or_else(|error| DependencyPackActivationOutcome {
                ecosystems: not_attempted_dependency_ecosystems(ecosystems),
                runtime: Some(self.complete_selection_error(context.activation.limits, error)),
                diagnostic_refresh_required: false,
            })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn activate_dependency_packs_with_inputs_in_publication(
        &self,
        receipt: &ActivationPublicationReceipt<'_>,
        config: &AnalyzerConfig,
        ecosystems: &[DependencyPackEcosystem],
        context: DependencyPackWorkspaceContext<'_>,
        inputs: Option<&ActivationInputs>,
        kind: DependencyPackPublicationKind,
        handoff: Option<StagedDependencyDiscoveryHandoff>,
        pre_discovery_request: Option<
            &crate::analyzer::semantic_model::SemanticModelActivationRequest,
        >,
    ) -> Result<DependencyPackActivationOutcome, crate::analyzer::semantic_model::CatalogError>
    {
        if context.cancellation.is_cancelled() {
            let outcome =
                DependencyPackActivationOutcome::cancelled(ecosystems, context.activation.limits);
            self.complete_outcome(&outcome);
            return Ok(outcome);
        }
        self.begin_selection();
        if let Err(error) = self.ensure_pipeline_source(
            context.catalog,
            inputs
                .cloned()
                .unwrap_or_else(|| context.activation.clone().into()),
            context.persistence,
            Some((config, ecosystems, context.limits, kind)),
        ) {
            if matches!(
                error,
                crate::analyzer::semantic_model::CatalogError::ConcurrentCatalogChange
            ) {
                return Err(error);
            }
            let refused = matches!(
                &error,
                crate::analyzer::semantic_model::CatalogError::ActivationBindingConflict { .. }
            );
            let mut outcome = DependencyPackActivationOutcome {
                ecosystems: not_attempted_dependency_ecosystems(ecosystems),
                runtime: Some(
                    crate::analyzer::semantic_model::runtime::catalog_lifecycle_error(
                        context.activation.limits,
                        "select catalog",
                        error,
                    ),
                ),
                diagnostic_refresh_required: false,
            };
            let completed = if refused {
                self.restore_selection_after_refusal(
                    crate::analyzer::semantic_model::SemanticModelActivationRead::reduce(
                        crate::analyzer::semantic_model::SemanticModelActivationInput::Runtime {
                            ecosystems: &[],
                            runtime: outcome.runtime.as_ref(),
                        },
                    ),
                )
            } else {
                self.complete_outcome(&outcome)
            };
            if !completed {
                outcome.runtime = Some(
                    crate::analyzer::semantic_model::runtime::stale_generation_outcome(
                        context.activation.limits,
                    ),
                );
            }
            return Ok(outcome);
        }
        let owner_cancellation = self
            .owner
            .analyzer()
            .snapshot_caches()
            .map(|c| c.semantic_models().activation_cancellation())
            .unwrap_or_default();
        let cancellation = context.cancellation.combined_with(&owner_cancellation);
        let selected_source = self.context.state().source.borrow().clone();
        let inputs = selected_source
            .as_ref()
            .and_then(|source| source.recipe_inputs())
            .or(inputs);
        let context = DependencyPackWorkspaceContext {
            activation: inputs.map_or(context.activation, |inputs| &inputs.request),
            persistence: selected_source
                .as_ref()
                .and_then(|source| source.persistence())
                .or(context.persistence),
            cancellation: &cancellation,
            ..context
        };
        let effect = std::cell::RefCell::new(DependencyPublicationEffect::Acquiring(
            self.previous
                .as_ref()
                .map(|read| PreviousRead(read.clone())),
        ));
        let entry_content = self.owner.analyzer().workspace_content_identity();
        let mut outcome = match self.owner.activate_owned_dependency_packs(
            receipt,
            config,
            ecosystems,
            context,
            inputs,
            kind,
            handoff,
            pre_discovery_request,
            &effect,
        ) {
            Ok(outcome) => outcome,
            Err(refusal) => {
                if matches!(
                    refusal.error,
                    crate::analyzer::semantic_model::CatalogError::ConcurrentCatalogChange
                        | crate::analyzer::semantic_model::CatalogError::CatalogChangeAfterPublication
                ) {
                    return Err(refusal.error);
                }
                return Ok(DependencyPackActivationOutcome {
                    ecosystems: refusal.ecosystems,
                    runtime: Some(
                        self.complete_selection_error(context.activation.limits, refusal.error),
                    ),
                    diagnostic_refresh_required: false,
                });
            }
        };
        match effect.into_inner() {
            DependencyPublicationEffect::Unchanged(previous) => {
                if !self.restore_previous_read(previous) {
                    outcome.runtime = Some(
                        crate::analyzer::semantic_model::runtime::stale_generation_outcome(
                            context.activation.limits,
                        ),
                    );
                }
            }
            DependencyPublicationEffect::PreparedRuntime(prepared) => {
                let read = self.dependency_runtime_read(&outcome);
                self.commit_dependency_python_runtime(
                    receipt,
                    &context,
                    prepared,
                    read,
                    entry_content,
                    &mut outcome,
                )?;
            }
            DependencyPublicationEffect::Acquiring(_) => {
                if !self.complete_outcome(&outcome) {
                    outcome.runtime = Some(
                        crate::analyzer::semantic_model::runtime::stale_generation_outcome(
                            context.activation.limits,
                        ),
                    );
                }
            }
        }
        Ok(outcome)
    }

    pub(crate) fn activate_installed_dependency_packs_with_inputs(
        &self,
        config: &AnalyzerConfig,
        ecosystems: &[DependencyPackEcosystem],
        context: DependencyPackWorkspaceContext<'_>,
        inputs: Option<&ActivationInputs>,
        kind: DependencyPackPublicationKind,
    ) -> InstalledDependencyPackActivationOutcome {
        if context.cancellation.is_cancelled() {
            let outcome =
                DependencyPackActivationOutcome::cancelled(ecosystems, context.activation.limits);
            self.complete_outcome(&outcome);
            return InstalledDependencyPackActivationOutcome {
                outcome,
                pending: vec![],
                discovery_handoff: None,
            };
        }
        self.begin_selection();

        context
            .catalog
            .with_activation_publication(|receipt| {
                self.activate_installed_dependency_packs_with_inputs_in_publication(
                    receipt, config, ecosystems, context, inputs, kind,
                )
            })
            .map_err(|error| DependencyActivationRefusal {
                ecosystems: not_attempted_dependency_ecosystems(ecosystems),
                error,
            })
            .and_then(|result| result)
            .unwrap_or_else(|refusal| {
                self.installed_refusal_outcome(context.activation.limits, refusal)
            })
    }

    /// The terminal outcome of a refused installed selection that its caller
    /// does not replay. The ecosystem outcomes discovery produced are kept.
    pub(crate) fn installed_refusal_outcome(
        &self,
        limits: crate::analyzer::semantic_model::SemanticModelRuntimeLimits,
        refusal: DependencyActivationRefusal,
    ) -> InstalledDependencyPackActivationOutcome {
        InstalledDependencyPackActivationOutcome {
            outcome: DependencyPackActivationOutcome {
                ecosystems: refusal.ecosystems,
                runtime: Some(self.complete_selection_error(limits, refusal.error)),
                diagnostic_refresh_required: false,
            },
            pending: vec![],
            discovery_handoff: None,
        }
    }

    pub(crate) fn activate_installed_dependency_packs_with_inputs_in_publication(
        &self,
        receipt: &ActivationPublicationReceipt<'_>,
        config: &AnalyzerConfig,
        ecosystems: &[DependencyPackEcosystem],
        context: DependencyPackWorkspaceContext<'_>,
        inputs: Option<&ActivationInputs>,
        kind: DependencyPackPublicationKind,
    ) -> Result<InstalledDependencyPackActivationOutcome, DependencyActivationRefusal> {
        if context.cancellation.is_cancelled() {
            let outcome =
                DependencyPackActivationOutcome::cancelled(ecosystems, context.activation.limits);
            self.complete_outcome(&outcome);
            return Ok(InstalledDependencyPackActivationOutcome {
                outcome,
                pending: vec![],
                discovery_handoff: None,
            });
        }
        self.begin_selection();
        if let Err(error) = self.ensure_pipeline_source(
            context.catalog,
            inputs
                .cloned()
                .unwrap_or_else(|| context.activation.clone().into()),
            context.persistence,
            Some((config, ecosystems, context.limits, kind)),
        ) {
            if matches!(
                error,
                crate::analyzer::semantic_model::CatalogError::ConcurrentCatalogChange
            ) {
                return Err(DependencyActivationRefusal {
                    ecosystems: not_attempted_dependency_ecosystems(ecosystems),
                    error,
                });
            }
            let refused = matches!(
                &error,
                crate::analyzer::semantic_model::CatalogError::ActivationBindingConflict { .. }
            );
            let mut outcome = DependencyPackActivationOutcome {
                ecosystems: not_attempted_dependency_ecosystems(ecosystems),
                runtime: Some(
                    crate::analyzer::semantic_model::runtime::catalog_lifecycle_error(
                        context.activation.limits,
                        "select catalog",
                        error,
                    ),
                ),
                diagnostic_refresh_required: false,
            };
            let completed = if refused {
                self.restore_selection_after_refusal(
                    crate::analyzer::semantic_model::SemanticModelActivationRead::reduce(
                        crate::analyzer::semantic_model::SemanticModelActivationInput::Runtime {
                            ecosystems: &[],
                            runtime: outcome.runtime.as_ref(),
                        },
                    ),
                )
            } else {
                self.complete_outcome(&outcome)
            };
            if !completed {
                outcome.runtime = Some(
                    crate::analyzer::semantic_model::runtime::stale_generation_outcome(
                        context.activation.limits,
                    ),
                );
            }
            return Ok(InstalledDependencyPackActivationOutcome {
                outcome,
                pending: vec![],
                discovery_handoff: None,
            });
        }
        let owner_cancellation = self
            .owner
            .analyzer()
            .snapshot_caches()
            .map(|c| c.semantic_models().activation_cancellation())
            .unwrap_or_default();
        let cancellation = context.cancellation.combined_with(&owner_cancellation);
        let selected_source = self.context.state().source.borrow().clone();
        let inputs = selected_source
            .as_ref()
            .and_then(|source| source.recipe_inputs())
            .or(inputs);
        let context = DependencyPackWorkspaceContext {
            activation: inputs.map_or(context.activation, |inputs| &inputs.request),
            persistence: selected_source
                .as_ref()
                .and_then(|source| source.persistence())
                .or(context.persistence),
            cancellation: &cancellation,
            ..context
        };
        let effect = std::cell::RefCell::new(DependencyPublicationEffect::Acquiring(
            self.previous
                .as_ref()
                .map(|read| PreviousRead(read.clone())),
        ));
        let entry_content = self.owner.analyzer().workspace_content_identity();
        let mut outcome = match self.owner.activate_owned_installed_dependency_packs(
            receipt, config, ecosystems, context, inputs, kind, &effect,
        ) {
            Ok(outcome) => outcome,
            Err(refusal) => {
                if matches!(
                    refusal.error,
                    crate::analyzer::semantic_model::CatalogError::ConcurrentCatalogChange
                ) {
                    return Err(refusal);
                }
                return Ok(self.installed_refusal_outcome(context.activation.limits, refusal));
            }
        };
        use crate::analyzer::semantic_model::{
            SemanticModelActivationInput, SemanticModelActivationRead, SemanticModelWarmStage,
        };
        let effect = effect.into_inner();
        if let DependencyPublicationEffect::PreparedRuntime(prepared) = effect {
            let read = if outcome.pending.is_empty() {
                self.dependency_runtime_read(&outcome.outcome)
            } else {
                SemanticModelActivationRead::reduce(SemanticModelActivationInput::Pending {
                    analyzer: self.owner.analyzer(),
                    stage: SemanticModelWarmStage::AcquisitionPending,
                    pending_acquisitions: &outcome.pending,
                    shipped_pack_acquisition: None,
                })
            };
            let committed = match self.commit_dependency_python_runtime(
                receipt,
                &context,
                prepared,
                read,
                entry_content,
                &mut outcome.outcome,
            ) {
                Ok(committed) => committed,
                Err(
                    error @ crate::analyzer::semantic_model::CatalogError::ConcurrentCatalogChange,
                ) => {
                    return Err(DependencyActivationRefusal {
                        ecosystems: outcome.outcome.ecosystems,
                        error,
                    });
                }
                Err(error) => {
                    outcome.outcome.runtime =
                        Some(self.complete_selection_error(context.activation.limits, error));
                    outcome.outcome.diagnostic_refresh_required = false;
                    false
                }
            };
            if !committed {
                outcome.pending.clear();
                outcome.discovery_handoff = None;
            }
        } else if let DependencyPublicationEffect::Unchanged(previous) = effect {
            if !self.restore_previous_read(previous) {
                outcome.outcome.runtime = Some(
                    crate::analyzer::semantic_model::runtime::stale_generation_outcome(
                        context.activation.limits,
                    ),
                );
            }
        } else if outcome.pending.is_empty()
            || matches!(
                outcome.outcome.runtime,
                Some(crate::analyzer::semantic_model::SemanticModelRuntimeOutcome::Cancelled(_))
            )
        {
            if !self.complete_outcome(&outcome.outcome) {
                outcome.outcome.runtime = Some(
                    crate::analyzer::semantic_model::runtime::stale_generation_outcome(
                        context.activation.limits,
                    ),
                );
            }
        } else {
            if !self.complete_read(SemanticModelActivationRead::reduce(
                SemanticModelActivationInput::Pending {
                    analyzer: self.owner.analyzer(),
                    stage: SemanticModelWarmStage::AcquisitionPending,
                    pending_acquisitions: &outcome.pending,
                    shipped_pack_acquisition: None,
                },
            )) {
                outcome.outcome.runtime = Some(
                    crate::analyzer::semantic_model::runtime::stale_generation_outcome(
                        context.activation.limits,
                    ),
                );
                outcome.pending.clear();
                outcome.discovery_handoff = None;
            }
        }
        Ok(outcome)
    }
}

/// Apply the language-specific project configuration used by workspace builds.
pub fn project_configured_config(
    mut config: AnalyzerConfig,
    project: &dyn Project,
) -> Result<AnalyzerConfig, StoreError> {
    for support in Language::ANALYZABLE
        .iter()
        .filter_map(|&language| crate::analyzer::languages::language_support(language))
    {
        support.configure_dependency_workspace(&mut config, project)?;
    }
    Ok(config)
}

impl WorkspaceAnalyzer {
    /// Stamp for negative Rust source proofs; model inputs are pinned separately.
    pub fn bounded_reachability_stamp(&self) -> (u64, Option<u64>) {
        (
            self.analyzer().project().analysis_generation(),
            self.store().map(|store| store.source_withdrawal_epoch()),
        )
    }

    /// Accept a proof only if no withdrawal was in flight at capture or since.
    pub fn bounded_reachability_stamp_is_current(&self, stamp: (u64, Option<u64>)) -> bool {
        stamp.1.is_none_or(|epoch| epoch % 2 == 0) && stamp == self.bounded_reachability_stamp()
    }

    /// Assign the immutable token captured when this snapshot is installed.
    #[doc(hidden)]
    pub fn set_generation_snapshot(
        &mut self,
        token: brokk_bifrost_core::budgeted_value_cache::GenerationSnapshot,
    ) {
        match self {
            Self::Empty(analyzer) => analyzer.generation_snapshot = Some(token),
            Self::Multi(analyzer) => analyzer.generation_snapshot = Some(token),
        }
    }

    /// The install token carried by this snapshot and its clones.
    #[doc(hidden)]
    pub fn generation_snapshot(
        &self,
    ) -> Option<&brokk_bifrost_core::budgeted_value_cache::GenerationSnapshot> {
        match self {
            Self::Empty(analyzer) => analyzer.generation_snapshot.as_ref(),
            Self::Multi(analyzer) => analyzer.generation_snapshot.as_ref(),
        }
    }
    // Carry the installed epoch through candidate construction and its workers.
    fn enter_generation(&self) -> Option<super::i_analyzer::ReadAttributionGuard> {
        let token = self.generation_snapshot()?.clone();
        // A build already running under this exact epoch (the full-refresh
        // fallback inside another update) must not enter a second context; a
        // different epoch is a genuinely different scope and still enters.
        if let Some(current) = super::i_analyzer::current_generation_snapshot()
            && current.lineage_id() == token.lineage_id()
            && current.epoch() == token.epoch()
        {
            return None;
        }
        let context =
            Arc::new(crate::analyzer::AnalyzerQueryContext::with_generation_snapshot(Some(token)));
        Some(context.enter())
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn semantic_model_activation_selections_for_test(&self) -> u64 {
        self.analyzer().snapshot_caches().map_or(0, |caches| {
            caches.semantic_models().activation_selections_for_test()
        })
    }

    /// Capture with the host's workspace binding before releasing its read lock.
    pub fn semantic_model_activation_revision(&self) -> u64 {
        self.analyzer()
            .snapshot_caches()
            .map_or(0, |caches| caches.semantic_models().activation_revision())
    }

    /// Retire producers before a host replaces this generation. Published reads
    /// and verified incremental inputs remain immutable and available for carry.
    pub fn retire_semantic_model_activation(&self) {
        if let Some(caches) = self.analyzer().snapshot_caches() {
            caches.semantic_models().retire_activation_producer();
        }
    }

    /// Transfer committed selection intent to a fresh, unexposed replacement
    /// built with this binding's budget. Call under the host binding write lock.
    pub fn retire_and_handoff_semantic_model_selection_to(&self, next: &Self) {
        match (
            self.analyzer().snapshot_caches(),
            next.analyzer().snapshot_caches(),
        ) {
            (Some(previous), Some(fresh)) => previous
                .semantic_models()
                .retire_and_handoff_catalog_selection_to(fresh.semantic_models()),
            _ => self.retire_semantic_model_activation(),
        }
    }

    /// Whether the prior owner needs the existing stale-generation recovery.
    #[doc(hidden)]
    pub fn semantic_model_runtime_recovery_required(&self) -> bool {
        self.analyzer().snapshot_caches().is_some_and(|caches| {
            caches
                .semantic_models()
                .pending_runtime_recovery()
                .is_some()
        })
    }

    /// Compare the retired candidate's provider identity with the rebuilt
    /// owner's durable head. Perform the Store read outside the session lock.
    #[doc(hidden)]
    pub fn verify_semantic_model_runtime_recovery_for(
        &self,
        rebuilt: &Self,
    ) -> Option<VerifiedPythonRuntimeRecovery> {
        let cache = self.analyzer().snapshot_caches()?.semantic_models();
        let publication = cache.pending_runtime_recovery()??;
        let rebuilt_store = rebuilt.store()?;
        if !rebuilt_store
            .matches_python_runtime_recovery(&publication)
            .ok()?
        {
            return None;
        }
        let expected_source = cache.selected_catalog_source();
        let rebound_source = expected_source.as_ref().map(|source| {
            source.with_rebuilt_runtime_store(rebuilt_store, rebuilt.retention_budget())
        });
        Some(VerifiedPythonRuntimeRecovery {
            publication,
            expected_source,
            rebound_source,
            rebuilt_store: Arc::clone(rebuilt_store),
        })
    }

    #[doc(hidden)]
    pub fn retire_and_handoff_semantic_model_runtime_recovery_to(
        &self,
        next: &Self,
        verified: Option<VerifiedPythonRuntimeRecovery>,
    ) {
        let verified = verified.filter(|proof| {
            next.store()
                .is_some_and(|store| Arc::ptr_eq(store, &proof.rebuilt_store))
        });
        match (
            self.analyzer().snapshot_caches(),
            next.analyzer().snapshot_caches(),
        ) {
            (Some(previous), Some(fresh)) => previous
                .semantic_models()
                .retire_and_handoff_catalog_selection_with_runtime_verification(
                    fresh.semantic_models(),
                    verified,
                ),
            _ => self.retire_semantic_model_activation(),
        }
    }

    pub(crate) fn begin_semantic_model_activation(&self) -> SemanticModelActivationTransaction<'_> {
        self.begin_semantic_model_activation_with_revision(None)
    }

    /// The same activation gate owns this generation's admitted worker slot.
    #[doc(hidden)]
    pub fn semantic_model_worker_slot(
        &self,
    ) -> super::semantic_model::runtime::SemanticModelWorkerSlot {
        self.analyzer()
            .snapshot_caches()
            .expect("workspace owns activation state")
            .semantic_models()
            .worker_slot()
    }

    /// Bind a producer, including one acquired after waiting, to the revision
    /// captured together with this generation under the host's binding lock.
    pub fn begin_semantic_model_activation_at_revision(
        &self,
        expected_revision: u64,
    ) -> SemanticModelActivationTransaction<'_> {
        self.begin_semantic_model_activation_with_revision(Some(expected_revision))
    }

    fn begin_semantic_model_activation_with_revision(
        &self,
        expected_revision: Option<u64>,
    ) -> SemanticModelActivationTransaction<'_> {
        self.begin_semantic_model_activation_with_wait(expected_revision, || {})
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn begin_semantic_model_activation_wait_for_test(
        &self,
        expected_revision: u64,
        registered: impl FnOnce(),
    ) -> SemanticModelActivationTransaction<'_> {
        self.begin_semantic_model_activation_with_wait(Some(expected_revision), registered)
    }

    fn begin_semantic_model_activation_with_wait(
        &self,
        expected_revision: Option<u64>,
        registered: impl FnOnce(),
    ) -> SemanticModelActivationTransaction<'_> {
        self.begin_semantic_model_activation_cancellable(expected_revision, None, registered)
            .expect("unbounded activation admission cannot be cancelled")
    }

    pub fn begin_semantic_model_activation_with_parent_cancellation(
        &self,
        expected_revision: u64,
        parent_cancellation: &crate::CancellationToken,
    ) -> SemanticModelActivationTransaction<'_> {
        let (guard, previous) = match self.analyzer().snapshot_caches() {
            Some(caches) => {
                let (guard, previous) = caches
                    .semantic_models()
                    .begin_activation_with_parent_cancellation(
                        false,
                        Some(expected_revision),
                        parent_cancellation,
                    );
                (Some(guard), previous)
            }
            None => (None, None),
        };
        SemanticModelActivationTransaction {
            owner: self,
            previous,
            context: SemanticModelActivationContext::Owned(SemanticModelActivationContextState {
                completed: std::cell::RefCell::new(None),
                result: std::cell::RefCell::new(None),
                started: std::cell::Cell::new(false),
                source: std::cell::RefCell::new(None),
                bootstrap: std::cell::RefCell::new(None),
            }),
            _guard: guard,
        }
    }

    pub(crate) fn begin_semantic_model_activation_cancellable(
        &self,
        expected_revision: Option<u64>,
        cancellation: Option<&crate::CancellationToken>,
        registered: impl FnOnce(),
    ) -> Result<SemanticModelActivationTransaction<'_>, crate::analyzer::semantic_model::CatalogError>
    {
        let (guard, previous) = match self.analyzer().snapshot_caches() {
            Some(caches) => {
                let (guard, previous) = caches.semantic_models().begin_activation_cancellable(
                    false,
                    expected_revision,
                    cancellation,
                    registered,
                )?;
                (Some(guard), previous)
            }
            None => (None, None),
        };
        Ok(SemanticModelActivationTransaction {
            owner: self,
            previous,
            context: SemanticModelActivationContext::Owned(SemanticModelActivationContextState {
                completed: std::cell::RefCell::new(None),
                result: std::cell::RefCell::new(None),
                started: std::cell::Cell::new(false),
                source: std::cell::RefCell::new(None),
                bootstrap: std::cell::RefCell::new(None),
            }),
            _guard: guard,
        })
    }

    pub fn refresh_selected_catalog_source(
        &self,
        selected: Option<&[DependencyPackEcosystem]>,
        previous_capability: Option<&super::packs_document::WorkspaceActivationUpdateSource>,
    ) -> Result<
        super::packs_document::SelectedCatalogRefresh,
        super::packs_document::WorkspaceActivationError,
    > {
        self.begin_semantic_model_activation()
            .refresh_selected_catalog_source(selected, previous_capability)
    }

    pub fn selected_catalog_capability(
        &self,
    ) -> Option<Arc<super::packs_document::WorkspaceActivationUpdateSource>> {
        self.analyzer()
            .snapshot_caches()
            .and_then(|c| c.semantic_models().selected_catalog_capability())
    }

    pub fn has_selected_catalog_source(&self) -> bool {
        self.analyzer()
            .snapshot_caches()
            .and_then(|c| c.semantic_models().selected_catalog_source())
            .is_some()
    }

    pub fn selected_catalog_ecosystems(&self) -> Option<Vec<DependencyPackEcosystem>> {
        self.analyzer()
            .snapshot_caches()
            .and_then(|c| c.semantic_models().selected_catalog_source())
            .map(|source| source.ecosystems(self))
    }

    pub fn bind_host_activation_context(
        &self,
        host: Arc<crate::analyzer::semantic_model::HostActivationContext>,
    ) -> Result<(), String> {
        crate::analyzer::semantic_model::runtime::bind_analyzer_host_activation(
            self.analyzer(),
            host,
        )
    }

    /// Atomically observe the publication and the existing producer revision.
    pub fn semantic_model_activation_observation(
        &self,
    ) -> Option<crate::analyzer::semantic_model::SemanticModelActivationObservation> {
        Some(
            self.analyzer()
                .snapshot_caches()?
                .semantic_models()
                .activation_observation(),
        )
    }

    pub fn notify_semantic_model_candidate_stage(&self) {
        if let Some(caches) = self.analyzer().snapshot_caches() {
            caches.semantic_models().notify_candidate_stage();
        }
    }

    pub fn explicit_selection_generation(&self) -> u64 {
        self.analyzer().snapshot_caches().map_or(0, |caches| {
            caches.semantic_models().explicit_selection_generation()
        })
    }

    /// Wait only on the publication owner's notification channel. The caller
    /// must release its session and warm locks before entering this wait.
    /// Retirement requires reacquiring the binding; notification alone never
    /// admits a Read.
    pub fn wait_for_semantic_model_activation_change(
        &self,
        observed: &crate::analyzer::semantic_model::SemanticModelActivationObservation,
        cancellation: Option<&crate::CancellationToken>,
    ) -> crate::analyzer::semantic_model::SemanticModelActivationWake {
        self.analyzer().snapshot_caches().map_or(
            crate::analyzer::semantic_model::SemanticModelActivationWake::Retired,
            |caches| {
                caches
                    .semantic_models()
                    .wait_for_activation_change(observed, cancellation)
            },
        )
    }

    /// The latest activation Read, which can itself be Pending. None is an
    /// unpublished owner, never a certificate of an empty model selection.
    /// Use the atomic observation when producer liveness also matters.
    pub fn current_semantic_model_activation_read(
        &self,
    ) -> Option<crate::analyzer::semantic_model::SemanticModelActivationRead> {
        self.analyzer()
            .snapshot_caches()?
            .semantic_models()
            .current_activation_read()
    }

    /// A host selected an activation route whose result is not known yet.
    pub fn request_semantic_model_activation(&self) {
        if let Some(caches) = self.analyzer().snapshot_caches() {
            caches.semantic_models().mark_activation_pending();
        }
    }

    /// Publish a host's actual activation stage. This only withholds
    /// completion; Ready and NoModels come from completed selections.
    pub fn record_semantic_model_activation_progress(
        &self,
        stage: crate::analyzer::semantic_model::SemanticModelWarmStage,
        pending: &[crate::analyzer::semantic_model::PendingDependencyPackAcquisition],
        shipped: Option<&str>,
    ) {
        self.begin_semantic_model_activation()
            .record_semantic_model_activation_progress(stage, pending, shipped);
    }

    #[cfg(test)]
    pub(crate) fn select_no_semantic_models(&self) {
        self.begin_semantic_model_activation()
            .select_no_models(&crate::CancellationToken::default())
            .unwrap();
    }

    /// Record host setup failure before an activation transaction could start.
    /// This can only refuse model-dependent completion, never grant it.
    pub fn record_semantic_model_activation_failure(&self, reason: String) {
        self.begin_semantic_model_activation()
            .record_semantic_model_activation_failure(reason);
    }

    #[cfg(test)]
    fn record_completed_semantic_activation(
        &self,
        outcome: &DependencyPackActivationOutcome,
    ) -> bool {
        use crate::analyzer::semantic_model::{
            SemanticModelActivationInput, SemanticModelActivationRead,
        };
        if let Some(caches) = self.analyzer().snapshot_caches() {
            caches
                .semantic_models()
                .complete_activation_result(SemanticModelActivationRead::reduce(
                    SemanticModelActivationInput::Runtime {
                        ecosystems: &self.ecosystem_statuses_with_carried(&outcome.ecosystems),
                        runtime: outcome.runtime.as_ref(),
                    },
                ))
                .is_ok()
        } else {
            false
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn test_record_semantic_model_runtime_outcome(
        &self,
        runtime: &crate::analyzer::semantic_model::SemanticModelRuntimeOutcome,
    ) {
        use crate::analyzer::semantic_model::{
            SemanticModelActivationInput, SemanticModelActivationRead,
        };
        if let Some(caches) = self.analyzer().snapshot_caches() {
            let cache = caches.semantic_models();
            let _activation = cache.begin_activation();
            cache.complete_activation(SemanticModelActivationRead::reduce(
                SemanticModelActivationInput::Runtime {
                    ecosystems: &[],
                    runtime: Some(runtime),
                },
            ));
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn test_pending_update_paths(&self) -> &BTreeSet<ProjectFile> {
        match self {
            Self::Multi(analyzer) => &analyzer.pending_updates,
            Self::Empty(analyzer) => &analyzer.pending_updates,
        }
    }

    /// The owner used by this workspace and any delegates it builds on update.
    #[doc(hidden)]
    pub fn retention_budget(&self) -> &brokk_bifrost_core::retention_budget::RetentionBudget {
        if let Some(caches) = self.analyzer().snapshot_caches() {
            caches.retention_budget()
        } else if let Some(store) = self.store() {
            store.retention_budget()
        } else {
            match self {
                Self::Empty(empty) => empty
                    .build_context
                    .as_deref()
                    .map_or(&empty.retain_nothing, |context| context.retention_budget()),
                _ => panic!("a workspace with analyzers has a store and its budget"),
            }
        }
    }

    fn from_updated_multi(analyzer: MultiAnalyzer) -> Self {
        if analyzer.delegates().is_empty()
            && let Some(build_context) = analyzer.workspace_build_context()
        {
            return Self::Empty(EmptyAnalyzer::new_for_workspace(build_context));
        }
        Self::Multi(Box::new(analyzer))
    }

    #[doc(hidden)]
    pub fn resolve_dependency_discovery(
        &self,
        ecosystem: DependencyPackEcosystem,
        config: &AnalyzerConfig,
        limits: &DependencyPackLimits,
        cancellation: &crate::CancellationToken,
    ) -> DependencyDiscoveryOutcome {
        if self.analyzer().generation_membership().listing().is_err() {
            return DependencyDiscoveryOutcome::generation_listing_unavailable(cancellation);
        }
        crate::analyzer::languages::language_support_for_hook(
            ecosystem.languages()[0],
            "resolve_workspace_dependencies",
        )
        .expect("dependency ecosystem primary language support")
        .resolve_workspace_dependencies(self, config, limits, cancellation)
    }

    /// Discovery membership is the generation's build/update record. Project
    /// reads already belong to that generation; external reads remain live and
    /// are verified by activation reuse. Never reconstruct membership here.
    #[doc(hidden)]
    pub fn dependency_discovery_project(
        &self,
    ) -> Result<Arc<dyn Project + '_>, super::tree_sitter_analyzer::GenerationListingUnavailable>
    {
        self.analyzer().generation_membership().listing()?;
        Ok(generation_dependency_discovery_project(self.analyzer()))
    }

    pub fn store_captured_dependency_discovery(
        &self,
        ecosystem: DependencyPackEcosystem,
        discovery: crate::analyzer::semantic_model::CapturedDependencyDiscovery,
    ) {
        self.analyzer()
            .snapshot_caches()
            .expect("updated snapshot has caches")
            .store_captured_dependency_discovery(ecosystem, discovery);
    }

    /// Whether this snapshot already holds a finished discovery of `ecosystem`
    /// for the activation stage, so a repeat discovery would only find every
    /// input reconciled and record none of the reads the first one made.
    pub fn captured_dependency_discovery_is_complete(
        &self,
        ecosystem: DependencyPackEcosystem,
    ) -> bool {
        self.analyzer()
            .snapshot_caches()
            .is_some_and(|caches| caches.captured_dependency_discovery_is_complete(ecosystem))
    }

    fn take_captured_dependency_discovery(
        &self,
        ecosystem: DependencyPackEcosystem,
    ) -> Option<crate::analyzer::semantic_model::CapturedDependencyDiscovery> {
        self.analyzer()
            .snapshot_caches()
            .and_then(|caches| caches.take_captured_dependency_discovery(ecosystem))
    }

    /// Whether a stored dependency discovery still describes the live
    /// workspace, so the activation stage may consume it.
    ///
    /// The capture's project reads were recorded on this generation, but a
    /// source, manifest, or membership change can happen after the build or
    /// update without another generation. Re-verifying the reads against the
    /// live project, through the same shared verifier the update carry and
    /// the staged handoff use, makes such a change discard the capture exactly
    /// as the fresh discovery's input observation would refuse it. No update
    /// delta certifies discovery membership between the capture and this
    /// activation, so a changed inventory or listing read also discards.
    fn captured_dependency_discovery_is_current(
        &self,
        captured: &crate::analyzer::semantic_model::CapturedDependencyDiscovery,
        config: &AnalyzerConfig,
        limits: DependencyPackLimits,
    ) -> bool {
        if self.analyzer().generation_membership().listing().is_err()
            || !captured.matches_activation_inputs(config, limits)
        {
            return false;
        }
        // A head-only comparison: no base exists between the capture and this
        // activation, so every file key is checked against the live project
        // rather than the generation's stored blob map. Index keys fail closed.
        let changed = super::read_verification::ChangedFacts::without_base();
        let empty = crate::analyzer::semantic::ids::StableDigest::sha256([]);
        let mut inputs = super::read_verification::HeadInputs {
            models: empty,
            policy_semantic_hash: empty,
            policy_source: empty,
            configuration: empty,
            epoch: empty,
        };
        let mut memo = super::read_verification::LookupMemo::default();
        brokk_bifrost_core::analyzer::carried_context::with_quiet_verification_listings(|| {
            verify_dependency_discovery_project_reads(
                self,
                &changed,
                &mut inputs,
                &mut memo,
                captured.project_read_identity,
                &captured.project_read_keys,
                false,
                #[cfg(any(test, feature = "test-support"))]
                None,
            )
        })
    }

    fn discover_dependency_pack_ecosystem(
        &self,
        ecosystem: DependencyPackEcosystem,
        config: &AnalyzerConfig,
        context: &DependencyPackWorkspaceContext<'_>,
    ) -> DependencyPackDiscoveryResult {
        let resolver = ecosystem.resolver();
        let mut limits = context.limits;
        resolver.adjust_limits(config, &mut limits);
        let discovery = self
            .take_captured_dependency_discovery(ecosystem)
            .filter(|captured| {
                // A cancelled request must reach a discovery checkpoint: the
                // activation loop stops on a cancelled ecosystem outcome, and a
                // reused capture carries the flag of the stage that produced it.
                !context.cancellation.is_cancelled()
                    && self.captured_dependency_discovery_is_current(captured, config, limits)
            })
            .unwrap_or_else(|| {
                let _scope = crate::profiling::scope_with(|| {
                    format!("semantic_pack.discover[{}]", ecosystem.label())
                });
                crate::analyzer::semantic_model::capture_dependency_discovery(
                    self.analyzer(),
                    config,
                    limits,
                    || {
                        self.resolve_dependency_discovery(
                            ecosystem,
                            config,
                            &limits,
                            context.cancellation,
                        )
                    },
                )
            });
        (resolver, limits, discovery)
    }

    fn missing_membership_ecosystem(
        &self,
        ecosystem: DependencyPackEcosystem,
        cancellation: &crate::CancellationToken,
    ) -> Option<DependencyPackEcosystemOutcome> {
        self.analyzer()
            .generation_membership()
            .listing()
            .err()
            .map(|_| DependencyPackEcosystemOutcome {
                ecosystem,
                discovery: DependencyDiscoveryOutcome::generation_listing_unavailable(cancellation),
                preparation: None,
            })
    }

    /// Discover, prepare, and publish exact local dependency packs as one
    /// analyzer-generation transaction. Diagnostic requests only read the
    /// published result and never call this host-owned method.
    ///
    /// Failure is per ecosystem (#2442). An incomplete preparation contributes
    /// the exact evidence of every pack it did prepare while the whole outcome
    /// remains incomplete. This lets a globally partial generated pack answer
    /// a scoped claim it proves (for example, one complete callable family)
    /// without turning an unprepared dependency or an omitted declaration into
    /// an absence proof. An incomplete preparation with no evidence still
    /// contributes nothing, and siblings continue to activate. Only
    /// cancellation stops the transaction, because a cancelled token says the
    /// caller is gone rather than that one ecosystem is unreadable.
    ///
    /// Discovery completeness is a fact about the dependency set, not a gate
    /// on preparing it (#2887). An incomplete discovery still prepares and
    /// activates the dependencies it did resolve with exact evidence, so one
    /// Maven coordinate missing from `~/.m2` no longer withholds the JDK
    /// standard-library pack whose toolchain evidence resolved exactly. The
    /// unresolved coordinates stay unindexed and the incompleteness travels
    /// on the outcome and on the published `DependencyDiscoveryEvidence`,
    /// whose `truncated` flag is what keeps a name an unresolved dependency
    /// would have answered unproven rather than proved absent.
    ///
    /// Publication still requires something to publish: when every requested
    /// ecosystem failed, nothing is acquired and no host is asked to refresh.
    pub fn activate_dependency_packs(
        &self,
        config: &AnalyzerConfig,
        ecosystems: &[DependencyPackEcosystem],
        context: DependencyPackWorkspaceContext<'_>,
    ) -> DependencyPackActivationOutcome {
        self.activate_dependency_packs_with_inputs(
            config,
            ecosystems,
            context,
            None,
            DependencyPackPublicationKind::Full,
            None,
            None,
        )
    }

    /// Refresh only the selected ecosystems, carrying all other contributions.
    pub fn refresh_selected_dependency_packs(
        &self,
        config: &AnalyzerConfig,
        selected: &[DependencyPackEcosystem],
        context: DependencyPackWorkspaceContext<'_>,
    ) -> DependencyPackActivationOutcome {
        self.activate_dependency_packs_with_inputs(
            config,
            selected,
            context,
            None,
            DependencyPackPublicationKind::Subset,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn activate_dependency_packs_with_inputs(
        &self,
        config: &AnalyzerConfig,
        ecosystems: &[DependencyPackEcosystem],
        context: DependencyPackWorkspaceContext<'_>,
        inputs: Option<&ActivationInputs>,
        kind: DependencyPackPublicationKind,
        handoff: Option<StagedDependencyDiscoveryHandoff>,
        pre_discovery_request: Option<
            &crate::analyzer::semantic_model::SemanticModelActivationRequest,
        >,
    ) -> DependencyPackActivationOutcome {
        if context.cancellation.is_cancelled() {
            return DependencyPackActivationOutcome::cancelled(
                ecosystems,
                context.activation.limits,
            );
        }
        let transaction = match self.begin_semantic_model_activation_cancellable(
            None,
            Some(context.cancellation),
            || {},
        ) {
            Ok(transaction) => transaction,
            Err(_) => {
                return DependencyPackActivationOutcome::cancelled(
                    ecosystems,
                    context.activation.limits,
                );
            }
        };
        transaction.activate_dependency_packs_with_inputs(
            config,
            ecosystems,
            context,
            inputs,
            kind,
            handoff,
            pre_discovery_request,
        )
    }

    fn durable_python_runtime_selected(&self) -> Result<bool, crate::analyzer::store::StoreError> {
        let Self::Multi(multi) = self else {
            return Ok(false);
        };
        let Some(delegate) = multi.delegates().get(&Language::Python) else {
            return Ok(false);
        };
        let Some(store) = self.store() else {
            return Ok(false);
        };
        let Some(selected) = delegate.analyzer().selected_workspace_snapshots_for_reads() else {
            return Ok(false);
        };
        let Some(snapshot) = selected.get("python") else {
            return Ok(false);
        };
        Ok(store
            .selected_configuration_source(
                snapshot,
                brokk_bifrost_store_api::python_runtime::PYTHON_RUNTIME_SELECTION_PATH,
            )?
            .is_some())
    }

    /// Whether a dependency operation can explicitly withdraw the current provider.
    #[doc(hidden)]
    pub fn has_committed_python_runtime(&self) -> bool {
        if self
            .analyzer()
            .snapshot_caches()
            .and_then(|cache| cache.semantic_models().snapshot())
            .is_some_and(|snapshot| snapshot.python_runtime().is_some())
        {
            return true;
        }
        // A reopened persisted workspace preserves the durable synthetic
        // `.bifrost/python-runtime-selection.json` row across input sync even
        // before this process publishes an in-memory provider snapshot. Fail
        // closed on store read errors so withdrawal preparation surfaces them.
        self.durable_python_runtime_selected().unwrap_or(true)
    }

    fn check_python_runtime_publication_bindings(
        &self,
        config: &AnalyzerConfig,
        ecosystems: &[DependencyPackEcosystem],
        kind: DependencyPackPublicationKind,
        context: &DependencyPackWorkspaceContext<'_>,
    ) -> Result<(), crate::analyzer::semantic_model::CatalogError> {
        let source = self
            .analyzer()
            .snapshot_caches()
            .and_then(|caches| caches.semantic_models().operation_catalog_source());
        let selected = source
            .as_ref()
            .and_then(|source| source.dependency_config_for(DependencyPackEcosystem::Python))
            .unwrap_or(config);
        let withdraw_requested = self.has_committed_python_runtime()
            && (kind == DependencyPackPublicationKind::Full
                || ecosystems.contains(&DependencyPackEcosystem::Python)
                || source.as_ref().is_some_and(|source| {
                    !source.retains_dependency_ecosystem(DependencyPackEcosystem::Python)
                }));
        if selected.python.runtime_environments.is_empty() && !withdraw_requested {
            return Ok(());
        }
        context.catalog.require_python_publication_mode()?;
        if let Some(persistence) = context.persistence
            && !self
                .store()
                .is_some_and(|store| Arc::ptr_eq(store, persistence.store))
        {
            return Err(
                crate::analyzer::semantic_model::CatalogError::ActivationBindingConflict {
                    field: "Python runtime persistence",
                    committed:
                        "split persistence stores are not supported; use the analyzer's Store"
                            .into(),
                },
            );
        }
        Ok(())
    }

    // This private producer boundary carries the request inputs and its
    // publication effect together; none can be recovered from ambient state.
    #[allow(clippy::too_many_arguments)]
    fn activate_owned_dependency_packs<'a>(
        &'a self,
        receipt: &ActivationPublicationReceipt<'_>,
        config: &AnalyzerConfig,
        ecosystems: &[DependencyPackEcosystem],
        context: DependencyPackWorkspaceContext<'_>,
        inputs: Option<&ActivationInputs>,
        kind: DependencyPackPublicationKind,
        handoff: Option<StagedDependencyDiscoveryHandoff>,
        pre_discovery_request: Option<
            &crate::analyzer::semantic_model::SemanticModelActivationRequest,
        >,
        publication_effect: &std::cell::RefCell<DependencyPublicationEffect<'a>>,
    ) -> Result<DependencyPackActivationOutcome, DependencyActivationRefusal> {
        self.check_python_runtime_publication_bindings(config, ecosystems, kind, &context)
            .map_err(|error| DependencyActivationRefusal {
                ecosystems: not_attempted_dependency_ecosystems(ecosystems),
                error,
            })?;
        if let Err(reason) =
            self.bind_host_activation_context(Arc::clone(&context.activation.host_activation))
        {
            let mut report = crate::analyzer::semantic_model::SemanticModelActivationReport {
                host_activation: context.activation.host_activation.metadata().map(Box::new),
                ..Default::default()
            };
            crate::analyzer::semantic_model::runtime::push_request_explanation(
                &mut report,
                context.activation.limits,
                reason,
            );
            return Ok(DependencyPackActivationOutcome {
                ecosystems: Vec::new(),
                runtime: Some(SemanticModelRuntimeOutcome::Unavailable(report)),
                diagnostic_refresh_required: false,
            });
        }

        self.activate_dependency_packs_in_publication(
            receipt,
            config,
            ecosystems,
            context,
            inputs,
            kind,
            handoff,
            pre_discovery_request,
            publication_effect,
        )
    }

    /// Publish the retained activation's snapshot again: the shared step of
    /// both reuse decisions, which skip resolution, acquisition and the overlay.
    fn republish_retained_activation(
        &self,
        receipt: &ActivationPublicationReceipt<'_>,
        context: &DependencyPackWorkspaceContext<'_>,
        outcome: &DependencyPackActivationOutcome,
    ) -> Result<bool, crate::analyzer::semantic_model::CatalogError> {
        if context.cancellation.is_cancelled() {
            return Err(crate::analyzer::semantic_model::CatalogError::Cancelled);
        }
        context
            .catalog
            .verify_selected_release_entries_available(&context.activation.release_selection)?;
        if let Some(persistence) = context.persistence {
            crate::analyzer::semantic_model::runtime::reconcile_active_models(
                receipt,
                self.analyzer(),
                context.catalog,
                persistence,
                context.cancellation,
            )?;
        }
        let Some(SemanticModelRuntimeOutcome::Ready { snapshot, .. }) = &outcome.runtime else {
            unreachable!("retained activation is Ready")
        };
        // The retained model backing can belong to a live predecessor. Any
        // new provider diagnostic invalidates reuse and must be produced by
        // the normal activation path on this analyzer instead.
        let diagnostics = crate::analyzer::store::active_models::PublicationDiagnostics::default();
        crate::analyzer::semantic_model::runtime::publish_active_models(
            receipt,
            self.analyzer(),
            context.catalog,
            context.persistence,
            snapshot.active_models(),
            &diagnostics,
            context.cancellation,
        )?;
        // A later catalog conflict cannot retry a Store publication that may
        // have sealed a JVM provider under a source-specific identity.
        receipt.mark_retained_republished();
        if context.cancellation.is_cancelled() {
            return Err(crate::analyzer::semantic_model::CatalogError::Cancelled);
        }
        let clean = diagnostics
            .lock()
            .expect("publication diagnostics lock")
            .is_empty();
        Ok(clean)
    }

    // This private producer boundary carries the request inputs and its
    // publication effect together; none can be recovered from ambient state.
    #[allow(clippy::too_many_arguments)]
    fn activate_dependency_packs_in_publication<'a>(
        &'a self,
        receipt: &ActivationPublicationReceipt<'_>,
        config: &AnalyzerConfig,
        ecosystems: &[DependencyPackEcosystem],
        context: DependencyPackWorkspaceContext<'_>,
        inputs: Option<&ActivationInputs>,
        kind: DependencyPackPublicationKind,
        handoff: Option<StagedDependencyDiscoveryHandoff>,
        pre_discovery_request: Option<
            &crate::analyzer::semantic_model::SemanticModelActivationRequest,
        >,
        publication_effect: &std::cell::RefCell<DependencyPublicationEffect<'a>>,
    ) -> Result<DependencyPackActivationOutcome, DependencyActivationRefusal> {
        let mut activation =
            self.dependency_pack_activation_inputs(ecosystems, &context, inputs, kind);
        let cache = self
            .analyzer()
            .snapshot_caches()
            .map(|caches| caches.semantic_models());
        let same_generation_key = cache.and_then(|cache| {
            crate::analyzer::semantic_model::runtime::DependencyActivationKey::current_operation(
                config,
                ecosystems,
                &context,
                &activation,
                cache,
            )
        });
        let subset_full_same_generation_key = (kind == DependencyPackPublicationKind::Subset)
            .then(|| {
                let cache = cache?;
                let base = cache.peek_subset_base()?;
                let full_ecosystems = base
                    .outcome
                    .ecosystems
                    .iter()
                    .map(|outcome| outcome.ecosystem)
                    .collect::<Vec<_>>();
                let full_context = DependencyPackWorkspaceContext {
                    activation: pre_discovery_request.unwrap_or(context.activation),
                    ..context
                };
                let full_activation = self.dependency_pack_activation_inputs(
                    &full_ecosystems,
                    &full_context,
                    None,
                    DependencyPackPublicationKind::Full,
                );
                crate::analyzer::semantic_model::runtime::DependencyActivationKey::current_operation(
                    config,
                    &full_ecosystems,
                    &full_context,
                    &full_activation,
                    cache,
                )
            })
            .flatten();
        // Check before discovery. The key covers the discovery inputs and the
        // retained entry revalidates every recorded external read (#11890).
        // Comparing after discovery would discard fresh completeness evidence,
        // so cross-generation carry keeps its separate finalized key (#12435).
        if kind == DependencyPackPublicationKind::Full
            && let Some(cache) = cache
            && let Some(outcome) = cache.reuse_dependency_activation(
                #[cfg(any(test, feature = "test-support"))]
                self.analyzer().project().root(),
                receipt,
                same_generation_key.as_ref(),
                context.cancellation,
                self.analyzer(),
                context.catalog,
                ecosystems,
                |mut outcome| {
                    match self.republish_retained_activation(receipt, &context, &outcome) {
                        Ok(true) => {}
                        Ok(false) => return None,
                        Err(error) => {
                            if matches!(
                                error,
                                crate::analyzer::semantic_model::CatalogError::ActivationBindingConflict { .. }
                                    | crate::analyzer::semantic_model::CatalogError::ConcurrentCatalogChange
                                    | crate::analyzer::semantic_model::CatalogError::CatalogChangeAfterPublication
                            ) {
                                return Some(Err(DependencyActivationRefusal {
                                    ecosystems: outcome.ecosystems,
                                    error,
                                }));
                            }
                            return Some(Ok(DependencyPackActivationOutcome {
                                ecosystems: outcome.ecosystems,
                                runtime: Some(
                                    crate::analyzer::semantic_model::runtime::catalog_lifecycle_error(
                                        activation.request.limits,
                                        "republish retained activation",
                                        error,
                                    ),
                                ),
                                diagnostic_refresh_required: false,
                            }));
                        }
                    }
                    // This invocation replayed evidence; it performed no
                    // discovery or dependency preparation work.
                    for ecosystem in &mut outcome.ecosystems {
                        ecosystem.clear_work_counters();
                    }
                    mark_runtime_cached(&mut outcome);
                    Some(Ok(outcome))
                },
            )
        {
            return outcome;
        }
        if kind == DependencyPackPublicationKind::Subset
            && let Some(cache) = cache
            && let Some(outcome) = cache.reuse_subset_dependency_activation(
                #[cfg(any(test, feature = "test-support"))]
                self.analyzer().project().root(),
                receipt,
                subset_full_same_generation_key.as_ref(),
                context.cancellation,
                self.analyzer(),
                context.catalog,
                ecosystems,
                |mut outcome| {
                    match self.republish_retained_activation(receipt, &context, &outcome) {
                        Ok(true) => {}
                        Ok(false) => return None,
                        Err(error) => {
                            if matches!(
                                error,
                                crate::analyzer::semantic_model::CatalogError::ActivationBindingConflict { .. }
                                    | crate::analyzer::semantic_model::CatalogError::ConcurrentCatalogChange
                                    | crate::analyzer::semantic_model::CatalogError::CatalogChangeAfterPublication
                            ) {
                                return Some(Err(DependencyActivationRefusal {
                                    ecosystems: outcome.ecosystems,
                                    error,
                                }));
                            }
                            return Some(Ok(DependencyPackActivationOutcome {
                                ecosystems: outcome.ecosystems,
                                runtime: Some(
                                    crate::analyzer::semantic_model::runtime::catalog_lifecycle_error(
                                        activation.request.limits,
                                        "republish retained activation",
                                        error,
                                    ),
                                ),
                                diagnostic_refresh_required: false,
                            }));
                        }
                    }
                    for ecosystem in &mut outcome.ecosystems {
                        ecosystem.clear_work_counters();
                    }
                    mark_runtime_cached(&mut outcome);
                    Some(Ok(outcome))
                },
            )
        {
            return outcome;
        }
        let mut outcomes = Vec::with_capacity(ecosystems.len());
        let mut publication_evidence = Vec::with_capacity(ecosystems.len());
        let mut withdrawn_languages = Vec::new();
        let mut cancelled = false;
        let mut handoff_verification = handoff.filter(|h| !h.is_empty()).map(|handoff| {
            let empty = crate::analyzer::semantic::ids::StableDigest::sha256([]);
            (
                handoff,
                None::<super::read_verification::ChangedFacts>,
                super::read_verification::HeadInputs {
                    models: empty,
                    policy_semantic_hash: empty,
                    policy_source: empty,
                    configuration: empty,
                    epoch: empty,
                },
                super::read_verification::LookupMemo::default(),
            )
        });

        // Dependency-pack work runs before the parse phase and is attributed to
        // the workspace as a whole, so a slow ecosystem looks like slow startup
        // with no further detail. The discover/prepare span pair is per
        // ecosystem on purpose: it names which resolver is spending the time and
        // separates discovery, which walks the workspace, from preparation,
        // which reads and generates packs.
        let selected_source = self
            .analyzer()
            .snapshot_caches()
            .and_then(|caches| caches.semantic_models().operation_catalog_source());
        for ecosystem in ecosystems.iter().copied() {
            let slice = selected_source
                .as_ref()
                .and_then(|source| source.dependency_slices())
                .and_then(|slices| slices.iter().find(|slice| slice.ecosystem == ecosystem));
            let config = slice.map_or(config, |slice| slice.config.as_ref());
            let context = DependencyPackWorkspaceContext {
                limits: slice.map_or(context.limits, |slice| slice.limits),
                ..context
            };
            // Missing dependency inputs do not suppress independent workspace
            // models or explicit evidence assembled before this transaction.
            if let Some(outcome) =
                self.missing_membership_ecosystem(ecosystem, context.cancellation)
            {
                cancelled = outcome.discovery.cancelled;
                outcomes.push(outcome);
                if cancelled {
                    break;
                }
                continue;
            }
            // Tier 1 for one ecosystem (#14705): replay it when its retained
            // outcome still holds, so only the others run again.
            let replay_key = if kind == DependencyPackPublicationKind::Full {
                same_generation_key.as_ref()
            } else {
                subset_full_same_generation_key.as_ref()
            };
            if let Some(cache) = cache
                && let Some(replayed) = cache.replay_ecosystem(
                    #[cfg(any(test, feature = "test-support"))]
                    self.analyzer().project().root(),
                    replay_key,
                    ecosystem,
                    self.analyzer(),
                )
            {
                let crate::analyzer::semantic_model::runtime::ReplayedEcosystem {
                    mut outcome,
                    evidence,
                    rust_cargo_graph,
                } = replayed;
                outcome.clear_work_counters();
                if ecosystem == DependencyPackEcosystem::Cargo {
                    activation.rust_cargo_graph = rust_cargo_graph;
                }
                activation.request.approximate_standard_libraries.extend(
                    outcome
                        .discovery
                        .approximate_standard_libraries(ecosystem.label()),
                );
                let preparation = outcome
                    .preparation
                    .as_ref()
                    .expect("a reusable ecosystem outcome prepared");
                debug_assert!(
                    preparation.failures.is_empty(),
                    "a complete preparation has no failures: {preparation:?}"
                );
                activation
                    .request
                    .evidence
                    .extend(preparation.evidence.iter().cloned());
                publication_evidence
                    .push((ecosystem.languages().to_vec().into_boxed_slice(), evidence));
                outcomes.push(outcome);
                continue;
            }
            let (resolver, limits, captured_discovery) =
                if let Some((handoff, changed_slot, inputs, memo)) = &mut handoff_verification
                    && let Some(entry) = handoff.take_ecosystem(ecosystem)
                {
                    let resolver = ecosystem.resolver();
                    let mut expected_limits = context.limits;
                    resolver.adjust_limits(config, &mut expected_limits);
                    let same_configuration =
                        entry.config == *config && entry.limits == expected_limits;
                    let membership_unchanged =
                        self.analyzer().generation_membership().listing().is_ok()
                            && self.analyzer().project().ignore_rules_digest().is_ok();
                    let external_eligible =
                        DependencyDiscoveryEvidence::carry_eligible_external_reads_for_parts(
                            entry.discovery.outcome.has_unrecorded_diagnostics(),
                            0,
                            entry.discovery.external_reads.complete,
                            &entry.discovery.external_reads.keys,
                        )
                        .is_some_and(|keys| keys.iter().all(|key| key.still_matches()));
                    let verified = external_eligible && same_configuration && {
                        let changed = changed_slot.get_or_insert_with(|| {
                            super::read_verification::ChangedFacts::between(self, self)
                        });
                        verify_dependency_discovery_project_reads(
                            self,
                            changed,
                            inputs,
                            memo,
                            entry.discovery.project_read_identity,
                            &entry.discovery.project_read_keys,
                            membership_unchanged,
                            #[cfg(any(test, feature = "test-support"))]
                            None,
                        )
                    };
                    if verified {
                        (resolver, entry.limits, entry.discovery)
                    } else {
                        self.discover_dependency_pack_ecosystem(ecosystem, config, &context)
                    }
                } else {
                    self.discover_dependency_pack_ecosystem(ecosystem, config, &context)
                };
            let crate::analyzer::semantic_model::CapturedDependencyDiscovery {
                outcome: discovery,
                rust_cargo_graph,
                project_read_keys: discovery_read_keys,
                project_read_identity: discovery_read_identity,
                external_reads,
                ..
            } = captured_discovery;
            if ecosystem == DependencyPackEcosystem::Cargo {
                activation.rust_cargo_graph = rust_cargo_graph;
            }
            activation
                .request
                .approximate_standard_libraries
                .extend(discovery.approximate_standard_libraries(ecosystem.label()));
            if discovery.cancelled {
                cancelled = true;
                outcomes.push(DependencyPackEcosystemOutcome {
                    ecosystem,
                    discovery,
                    preparation: None,
                });
                break;
            }
            let preparation_bindings =
                crate::analyzer::semantic_model::dependency::preparation_input_bindings(
                    &discovery.dependencies,
                    &limits,
                    Some(context.cancellation),
                );
            let preparation = {
                let _scope = crate::profiling::scope_with(|| {
                    format!(
                        "semantic_pack.prepare[{},{} deps]",
                        ecosystem.label(),
                        discovery.dependencies.len()
                    )
                });
                resolver.prepare(
                    config,
                    context.catalog,
                    &discovery.dependencies,
                    &limits,
                    Some(context.cancellation),
                    &context.activation.release_selection,
                )
            };
            if preparation.cancelled {
                cancelled = true;
                outcomes.push(DependencyPackEcosystemOutcome {
                    ecosystem,
                    discovery,
                    preparation: Some(preparation),
                });
                break;
            }
            if !preparation.complete && preparation.evidence.is_empty() {
                withdrawn_languages.extend_from_slice(ecosystem.languages());
            }
            {
                activation
                    .request
                    .evidence
                    .extend(preparation.evidence.iter().cloned());
                let retained_status =
                    crate::analyzer::semantic_model::RetainedEcosystemStatus::retain(
                        &discovery,
                        Some(&preparation),
                        self.retention_budget(),
                    );
                let mut failure_evidence = DependencyDiscoveryEvidence::from_outcome(&discovery)
                    .with_retained_status(retained_status)
                    .with_preparation_failures(
                        &discovery.dependencies,
                        &preparation.failures,
                        &preparation_bindings,
                    );
                activation
                    .preparation_failures
                    .append(&mut failure_evidence.preparation_failures);
                {
                    publication_evidence.push((
                        ecosystem.languages().to_vec().into_boxed_slice(),
                        failure_evidence
                            .with_project_reads(discovery_read_keys, discovery_read_identity)
                            .with_external_reads(external_reads.keys, external_reads.complete),
                    ));
                }
            }
            outcomes.push(DependencyPackEcosystemOutcome {
                ecosystem,
                discovery,
                preparation: Some(preparation),
            });
        }

        self.finalize_dependency_pack_activation(
            receipt,
            config,
            activation,
            publication_evidence,
            withdrawn_languages,
            Vec::new(),
            None,
            outcomes,
            cancelled,
            ecosystems,
            kind,
            &context,
            if kind == DependencyPackPublicationKind::Full {
                same_generation_key
            } else {
                subset_full_same_generation_key
            },
            publication_effect,
        )
    }

    /// The installed-pack stage of [`Self::activate_dependency_packs`]: run
    /// the same per-ecosystem discovery, resolve every discovered dependency
    /// against the packs already installed in the catalog, and publish that
    /// overlay, all without reading dependency artifacts or fetching,
    /// verifying, extracting, or generating anything (issue #3401, the #3372
    /// family).
    ///
    /// The outcome is the session's interim activation: its overlay is real,
    /// but every dependency the installed selection could not settle is
    /// returned in `pending` with its ecosystem, so the host can keep the
    /// expensive acquisition on a background stage and mark answers produced
    /// in the meantime. The full stage re-runs discovery and preparation from
    /// the same inputs, so what it publishes supersedes this stage exactly.
    pub fn activate_installed_dependency_packs(
        &self,
        config: &AnalyzerConfig,
        ecosystems: &[DependencyPackEcosystem],
        context: DependencyPackWorkspaceContext<'_>,
    ) -> InstalledDependencyPackActivationOutcome {
        self.activate_installed_dependency_packs_with_inputs(
            config,
            ecosystems,
            context,
            None,
            DependencyPackPublicationKind::Full,
        )
    }

    /// Refresh only the selected ecosystems, carrying all other contributions.
    pub fn refresh_selected_installed_dependency_packs(
        &self,
        config: &AnalyzerConfig,
        selected: &[DependencyPackEcosystem],
        context: DependencyPackWorkspaceContext<'_>,
    ) -> InstalledDependencyPackActivationOutcome {
        self.activate_installed_dependency_packs_with_inputs(
            config,
            selected,
            context,
            None,
            DependencyPackPublicationKind::Subset,
        )
    }

    pub(crate) fn activate_installed_dependency_packs_with_inputs(
        &self,
        config: &AnalyzerConfig,
        ecosystems: &[DependencyPackEcosystem],
        context: DependencyPackWorkspaceContext<'_>,
        inputs: Option<&ActivationInputs>,
        kind: DependencyPackPublicationKind,
    ) -> InstalledDependencyPackActivationOutcome {
        if context.cancellation.is_cancelled() {
            return InstalledDependencyPackActivationOutcome {
                outcome: DependencyPackActivationOutcome::cancelled(
                    ecosystems,
                    context.activation.limits,
                ),
                pending: vec![],
                discovery_handoff: None,
            };
        }
        let transaction = match self.begin_semantic_model_activation_cancellable(
            None,
            Some(context.cancellation),
            || {},
        ) {
            Ok(transaction) => transaction,
            Err(_) => {
                return InstalledDependencyPackActivationOutcome {
                    outcome: DependencyPackActivationOutcome::cancelled(
                        ecosystems,
                        context.activation.limits,
                    ),
                    pending: vec![],
                    discovery_handoff: None,
                };
            }
        };
        transaction.activate_installed_dependency_packs_with_inputs(
            config, ecosystems, context, inputs, kind,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn activate_owned_installed_dependency_packs<'a>(
        &'a self,
        receipt: &ActivationPublicationReceipt<'_>,
        config: &AnalyzerConfig,
        ecosystems: &[DependencyPackEcosystem],
        context: DependencyPackWorkspaceContext<'_>,
        inputs: Option<&ActivationInputs>,
        kind: DependencyPackPublicationKind,
        publication_effect: &std::cell::RefCell<DependencyPublicationEffect<'a>>,
    ) -> Result<InstalledDependencyPackActivationOutcome, DependencyActivationRefusal> {
        self.check_python_runtime_publication_bindings(config, ecosystems, kind, &context)
            .map_err(|error| DependencyActivationRefusal {
                ecosystems: not_attempted_dependency_ecosystems(ecosystems),
                error,
            })?;
        if let Err(reason) =
            self.bind_host_activation_context(Arc::clone(&context.activation.host_activation))
        {
            let mut report = crate::analyzer::semantic_model::SemanticModelActivationReport {
                host_activation: context.activation.host_activation.metadata().map(Box::new),
                ..Default::default()
            };
            crate::analyzer::semantic_model::runtime::push_request_explanation(
                &mut report,
                context.activation.limits,
                reason,
            );
            return Ok(InstalledDependencyPackActivationOutcome {
                outcome: DependencyPackActivationOutcome {
                    ecosystems: Vec::new(),
                    runtime: Some(SemanticModelRuntimeOutcome::Unavailable(report)),
                    diagnostic_refresh_required: false,
                },
                pending: Vec::new(),
                discovery_handoff: None,
            });
        }

        if let Some(caches) = self.analyzer().snapshot_caches() {
            caches.semantic_models().clear_dependency_activation();
        }
        let mut outcomes = Vec::with_capacity(ecosystems.len());
        let mut activation =
            self.dependency_pack_activation_inputs(ecosystems, &context, inputs, kind);
        let same_generation_key = (kind == DependencyPackPublicationKind::Full)
            .then(|| {
                self.analyzer()
                    .snapshot_caches()
                    .map(|caches| caches.semantic_models())
                    .and_then(|cache| {
                        crate::analyzer::semantic_model::runtime::DependencyActivationKey::current_operation(
                            config,
                            ecosystems,
                            &context,
                            &activation,
                            cache,
                        )
                    })
            })
            .flatten();
        let mut publication_evidence = Vec::with_capacity(ecosystems.len());
        let mut withdrawn_languages = Vec::new();
        let mut pending = Vec::new();
        let pending_previous = self
            .analyzer()
            .snapshot_caches()
            .map(|caches| caches.semantic_models().capture_pending_publication());
        let mut pending_languages = Vec::new();
        let mut staged_discoveries = Vec::with_capacity(ecosystems.len());
        let mut cancelled = false;

        let selected_source = self
            .analyzer()
            .snapshot_caches()
            .and_then(|caches| caches.semantic_models().operation_catalog_source());
        for ecosystem in ecosystems.iter().copied() {
            let slice = selected_source
                .as_ref()
                .and_then(|source| source.dependency_slices())
                .and_then(|slices| slices.iter().find(|slice| slice.ecosystem == ecosystem));
            let config = slice.map_or(config, |slice| slice.config.as_ref());
            let context = DependencyPackWorkspaceContext {
                limits: slice.map_or(context.limits, |slice| slice.limits),
                ..context
            };
            // Missing dependency inputs do not suppress independent workspace
            // models or explicit evidence assembled before this transaction.
            if let Some(outcome) =
                self.missing_membership_ecosystem(ecosystem, context.cancellation)
            {
                cancelled = outcome.discovery.cancelled;
                outcomes.push(outcome);
                if cancelled {
                    break;
                }
                continue;
            }
            let (resolver, limits, captured_discovery) =
                self.discover_dependency_pack_ecosystem(ecosystem, config, &context);
            if !captured_discovery.outcome.cancelled {
                staged_discoveries.push(StagedDependencyDiscoveryEntry {
                    ecosystem,
                    config: config.clone(),
                    limits,
                    discovery: captured_discovery.clone(),
                });
            }
            let crate::analyzer::semantic_model::CapturedDependencyDiscovery {
                outcome: discovery,
                rust_cargo_graph,
                project_read_keys: discovery_read_keys,
                project_read_identity: discovery_read_identity,
                external_reads,
                ..
            } = captured_discovery;
            if ecosystem == DependencyPackEcosystem::Cargo {
                activation.rust_cargo_graph = rust_cargo_graph;
            }
            activation
                .request
                .approximate_standard_libraries
                .extend(discovery.approximate_standard_libraries(ecosystem.label()));
            if discovery.cancelled {
                cancelled = true;
                outcomes.push(DependencyPackEcosystemOutcome {
                    ecosystem,
                    discovery,
                    preparation: None,
                });
                break;
            }
            let preparation_bindings =
                crate::analyzer::semantic_model::dependency::preparation_input_bindings(
                    &discovery.dependencies,
                    &limits,
                    Some(context.cancellation),
                );
            let preparation = {
                let _scope = crate::profiling::scope_with(|| {
                    format!(
                        "semantic_pack.prepare_installed[{},{} deps]",
                        ecosystem.label(),
                        discovery.dependencies.len()
                    )
                });
                prepare_installed_dependency_packs_for_release(
                    context.catalog,
                    resolver.adapter(),
                    &discovery.dependencies,
                    &limits,
                    Some(context.cancellation),
                    &context.activation.release_selection,
                )
            };
            if preparation.outcome.cancelled {
                cancelled = true;
                outcomes.push(DependencyPackEcosystemOutcome {
                    ecosystem,
                    discovery,
                    preparation: Some(preparation.outcome),
                });
                break;
            }
            let previous_evidence = pending_previous
                .as_ref()
                .and_then(|previous| previous.contributions.get(&ecosystem));
            if !preparation.pending.is_empty()
                && pending_previous.as_ref().is_some_and(|previous| {
                    ecosystem
                        .languages()
                        .iter()
                        .all(|language| previous.can_substitute(*language))
                })
                && let Some(evidence) = previous_evidence
            {
                pending_languages.extend_from_slice(ecosystem.languages());
                activation
                    .request
                    .evidence
                    .extend(evidence.evidence.clone());
                if let Some(previous) = pending_previous
                    .as_ref()
                    .and_then(|previous| previous.inputs.clone())
                {
                    activation.preparation_failures.extend(
                        previous.preparation_failures.into_iter().filter(|failure| {
                            ecosystem.languages().iter().any(|language| {
                                language.config_label() == failure.dependency.evidence.language
                            })
                        }),
                    );
                    if ecosystem == DependencyPackEcosystem::Cargo {
                        activation.rust_cargo_graph = previous.rust_cargo_graph;
                    }
                }
                pending.extend(preparation.pending.into_iter().map(|dependency_id| {
                    PendingDependencyPackAcquisition {
                        ecosystem,
                        dependency_id,
                    }
                }));
                outcomes.push(DependencyPackEcosystemOutcome {
                    ecosystem,
                    discovery,
                    preparation: Some(preparation.outcome),
                });
                continue;
            }
            if preparation.pending.is_empty()
                && !preparation.outcome.complete
                && preparation.outcome.evidence.is_empty()
            {
                withdrawn_languages.extend_from_slice(ecosystem.languages());
            }
            pending.extend(preparation.pending.into_iter().map(|dependency_id| {
                PendingDependencyPackAcquisition {
                    ecosystem,
                    dependency_id,
                }
            }));
            {
                activation
                    .request
                    .evidence
                    .extend(preparation.outcome.evidence.iter().cloned());
                let retained_status =
                    crate::analyzer::semantic_model::RetainedEcosystemStatus::retain(
                        &discovery,
                        Some(&preparation.outcome),
                        self.retention_budget(),
                    );
                let mut failure_evidence = DependencyDiscoveryEvidence::from_outcome(&discovery)
                    .with_retained_status(retained_status)
                    .with_preparation_failures(
                        &discovery.dependencies,
                        &preparation.outcome.failures,
                        &preparation_bindings,
                    );
                activation
                    .preparation_failures
                    .append(&mut failure_evidence.preparation_failures);
                {
                    publication_evidence.push((
                        ecosystem.languages().to_vec().into_boxed_slice(),
                        failure_evidence
                            .with_project_reads(discovery_read_keys, discovery_read_identity)
                            .with_external_reads(external_reads.keys, external_reads.complete),
                    ));
                }
            }
            outcomes.push(DependencyPackEcosystemOutcome {
                ecosystem,
                discovery,
                preparation: Some(preparation.outcome),
            });
        }

        let outcome = self.finalize_dependency_pack_activation(
            receipt,
            config,
            activation,
            publication_evidence,
            withdrawn_languages,
            pending_languages,
            pending_previous,
            outcomes,
            cancelled,
            ecosystems,
            kind,
            &context,
            same_generation_key.filter(|_| pending.is_empty()),
            publication_effect,
        )?;

        let discovery_handoff =
            (!pending.is_empty() && !cancelled).then_some(StagedDependencyDiscoveryHandoff {
                entries: staged_discoveries,
            });
        Ok(InstalledDependencyPackActivationOutcome {
            outcome,
            pending,
            discovery_handoff,
        })
    }

    fn dependency_pack_activation_inputs(
        &self,
        ecosystems: &[DependencyPackEcosystem],
        context: &DependencyPackWorkspaceContext<'_>,
        inputs: Option<&ActivationInputs>,
        kind: DependencyPackPublicationKind,
    ) -> ActivationInputs {
        let mut activation = inputs
            .cloned()
            .or_else(|| self.carried_activation_inputs())
            .unwrap_or_else(|| ActivationInputs {
                preparation_failures: Vec::new(),
                request: context.activation.clone(),
                rust_cargo_graph: None,
            });
        // Fresh workspace-source inputs carry current request controls, but
        // sibling terminal outcomes still belong to the retained publication.
        if kind == DependencyPackPublicationKind::Subset
            && let Some(carried) = self.carried_activation_inputs()
        {
            for failure in carried.preparation_failures {
                if !activation.preparation_failures.contains(&failure) {
                    activation.preparation_failures.push(failure);
                }
            }
        }
        let source = self
            .analyzer()
            .snapshot_caches()
            .and_then(|caches| caches.semantic_models().operation_catalog_source());
        let survives =
            |evidence: &crate::analyzer::semantic_model::SemanticModelActivationEvidence| {
                DependencyPackEcosystem::from_activation_evidence(
                    &evidence.language,
                    &evidence.ecosystem,
                )
                .is_none_or(|ecosystem| {
                    source
                        .as_ref()
                        .is_none_or(|source| source.retains_dependency_ecosystem(ecosystem))
                })
            };
        activation.preparation_failures.retain(|failure| {
            kind == DependencyPackPublicationKind::Subset
                && survives(&failure.dependency.evidence)
                && !ecosystems.iter().any(|ecosystem| {
                    ecosystem.languages().iter().any(|language| {
                        language.config_label() == failure.dependency.evidence.language
                    })
                })
        });
        activation.request = context.activation.clone();
        if kind == DependencyPackPublicationKind::Subset
            && let Some(caches) = self.analyzer().snapshot_caches()
        {
            for (ecosystem, evidence) in caches.semantic_models().dependency_request_evidence() {
                if !ecosystems.contains(&ecosystem)
                    && caches
                        .semantic_models()
                        .operation_catalog_source()
                        .is_none_or(|source| source.retains_dependency_ecosystem(ecosystem))
                {
                    activation.request.evidence.extend(evidence.evidence);
                }
            }
        }
        if kind == DependencyPackPublicationKind::Full
            || ecosystems.contains(&DependencyPackEcosystem::Cargo)
            || source.as_ref().is_some_and(|source| {
                !source.retains_dependency_ecosystem(DependencyPackEcosystem::Cargo)
            })
        {
            activation.rust_cargo_graph = None;
        }
        activation
    }

    // These are the distinct values consumed directly by the shared finalization tail.
    #[allow(clippy::too_many_arguments)]
    fn finalize_dependency_pack_activation<'a>(
        &'a self,
        receipt: &ActivationPublicationReceipt<'_>,
        config: &AnalyzerConfig,
        mut activation: ActivationInputs,
        dependencies: Vec<(Box<[Language]>, DependencyDiscoveryEvidence)>,
        withdrawn_languages: Vec<Language>,
        pending_languages: Vec<Language>,
        pending_previous: Option<
            crate::analyzer::semantic_model::runtime::PendingDependencyPublication,
        >,
        outcomes: Vec<DependencyPackEcosystemOutcome>,
        cancelled: bool,
        ecosystems: &[DependencyPackEcosystem],
        kind: DependencyPackPublicationKind,
        context: &DependencyPackWorkspaceContext<'_>,
        same_generation_key: Option<
            crate::analyzer::semantic_model::runtime::DependencyActivationKey,
        >,
        publication_effect: &std::cell::RefCell<DependencyPublicationEffect<'a>>,
    ) -> Result<DependencyPackActivationOutcome, DependencyActivationRefusal> {
        let cancelled_outcome = |ecosystems| DependencyPackActivationOutcome {
            ecosystems,
            runtime: Some(SemanticModelRuntimeOutcome::Cancelled(Default::default())),
            diagnostic_refresh_required: false,
        };
        if cancelled || context.cancellation.is_cancelled() {
            return Ok(cancelled_outcome(outcomes));
        }
        let selected_source = self
            .analyzer()
            .snapshot_caches()
            .and_then(|caches| caches.semantic_models().operation_catalog_source());
        let mut withdrawn_languages = withdrawn_languages;
        if kind == DependencyPackPublicationKind::Subset
            && let Some(source) = &selected_source
            && let Some(caches) = self.analyzer().snapshot_caches()
        {
            let cache = caches.semantic_models();
            let previous = cache.selected_catalog_source();
            let mut prior = cache.activated_dependency_ecosystems().unwrap_or_default();
            prior.extend(cache.dependency_request_evidence().keys().copied());
            if let Some(slices) = previous
                .as_ref()
                .and_then(|source| source.dependency_slices())
            {
                prior.extend(slices.iter().map(|slice| slice.ecosystem));
            }
            if let Some(snapshot) = cache.snapshot() {
                if snapshot.python_runtime().is_some() {
                    prior.push(DependencyPackEcosystem::Python);
                }
                if snapshot.rust_cargo_graph().is_some() {
                    prior.push(DependencyPackEcosystem::Cargo);
                }
            }
            for ecosystem in prior {
                if !source.retains_dependency_ecosystem(ecosystem) {
                    withdrawn_languages.extend(ecosystem.languages().iter().copied());
                }
            }
            withdrawn_languages.sort();
            withdrawn_languages.dedup();
        }
        let config_for = |ecosystem| {
            selected_source
                .as_ref()
                .and_then(|source| source.dependency_config_for(ecosystem))
                .unwrap_or(config)
        };
        let jdk_artifacts = prepared_jdk_artifacts_for_source_bindings_at(
            config_for(DependencyPackEcosystem::Jvm),
            crate::analyzer::dependency_support::host_external_root(self.analyzer().project()),
            &outcomes,
        )
        .filter(|_| !pending_languages.contains(&Language::Java));
        let python_limits = selected_source
            .as_ref()
            .and_then(|source| source.dependency_slices())
            .and_then(|slices| {
                slices
                    .iter()
                    .find(|slice| slice.ecosystem == DependencyPackEcosystem::Python)
            })
            .map(|slice| slice.limits)
            .or_else(|| {
                selected_source
                    .as_ref()
                    .and_then(|source| source.dependency_default_limits())
            })
            .unwrap_or(context.limits);
        let python_context = DependencyPackWorkspaceContext {
            limits: python_limits,
            ..*context
        };
        let python_config = config_for(DependencyPackEcosystem::Python);
        let withdraw_python_runtime = python_config.python.runtime_environments.is_empty()
            && self.has_committed_python_runtime()
            && (withdrawn_languages.contains(&Language::Python)
                || ((kind == DependencyPackPublicationKind::Full
                    || ecosystems.contains(&DependencyPackEcosystem::Python))
                    && !pending_languages.contains(&Language::Python)));
        let python_runtime = if !python_config.python.runtime_environments.is_empty()
            || withdraw_python_runtime
        {
            match prepare_python_runtime(
                self,
                python_config,
                &mut activation.request,
                &python_context,
            ) {
                Ok(publication) => publication,
                Err(error) => {
                    if context.cancellation.is_cancelled() {
                        return Ok(cancelled_outcome(outcomes));
                    }
                    if let Some(caches) = self.analyzer().snapshot_caches() {
                        caches
                            .semantic_models()
                            .withdraw_dependency_pack_state_in_activation(
                                DependencyPackEcosystem::Python.languages(),
                            );
                    }
                    return Ok(DependencyPackActivationOutcome {
                        ecosystems: outcomes,
                        runtime: Some(SemanticModelRuntimeOutcome::Unavailable(
                            crate::analyzer::semantic_model::SemanticModelActivationReport {
                                explanations: vec![crate::analyzer::semantic_model::SemanticModelActivationExplanation {
                                    manifest_digest: String::new(),
                                    pack_id: None,
                                    shard_id: String::new(),
                                    source_kind: crate::analyzer::semantic_model::CatalogPackSourceKind::Embedded,
                                    source_id: String::new(),
                                    status: crate::analyzer::semantic_model::SemanticModelActivationStatus::Unavailable,
                                    reason: format!("Python runtime provider publication failed: {error}"),
                                }],
                                ..Default::default()
                            },
                        )),
                        diagnostic_refresh_required: false,
                    });
                }
            }
        } else {
            None
        };
        self.publish_dependency_pack_activation(
            receipt,
            config,
            activation,
            DependencyPackPublicationEvidence {
                kind,
                pending_previous,
                dependencies,
                withdrawn_languages,
                pending_languages,
                jdk_artifacts,
                python_runtime,
            },
            outcomes,
            cancelled,
            ecosystems,
            context,
            same_generation_key,
            publication_effect,
        )
    }

    /// Publish one assembled dependency activation into this analyzer's
    /// overlay: the shared tail of [`Self::activate_dependency_packs`] and
    /// [`Self::activate_installed_dependency_packs`]. An activation with
    /// nothing to publish leaves any previous publication untouched.
    #[allow(clippy::too_many_arguments)]
    fn publish_dependency_pack_activation<'a>(
        &'a self,
        receipt: &ActivationPublicationReceipt<'_>,
        config: &AnalyzerConfig,
        mut activation: ActivationInputs,
        publication: DependencyPackPublicationEvidence<'a>,
        outcomes: Vec<DependencyPackEcosystemOutcome>,
        cancelled: bool,
        ecosystems: &[DependencyPackEcosystem],
        context: &DependencyPackWorkspaceContext<'_>,
        mut same_generation_key: Option<
            crate::analyzer::semantic_model::runtime::DependencyActivationKey,
        >,
        publication_effect: &std::cell::RefCell<DependencyPublicationEffect<'a>>,
    ) -> Result<DependencyPackActivationOutcome, DependencyActivationRefusal> {
        // A settled failure is not publication evidence. With no prior overlay
        // there is no runtime publication to report. Still retain discovery and
        // failure diagnostics through the atomic snapshot installation below.
        // A prior overlay must be withdrawn through that same installation.
        let failure_without_prior_overlay = !ecosystems.is_empty()
            && publication.pending_languages.is_empty()
            && activation.request.evidence.is_empty()
            && activation.request.approximate_standard_libraries.is_empty()
            && !outcomes.iter().any(|outcome| {
                outcome.preparation.as_ref().is_some_and(|preparation| {
                    preparation.complete || !preparation.evidence.is_empty()
                })
            })
            && self.analyzer().semantic_model_overlay().is_none();
        let unchanged = !cancelled
            && publication.kind == DependencyPackPublicationKind::Subset
            && publication.pending_languages.is_empty()
            && publication.python_runtime.is_none()
            && !ecosystems.is_empty()
            && publication.dependencies.is_empty()
            && publication.withdrawn_languages.is_empty()
            && activation.request.evidence.is_empty()
            && activation.request.approximate_standard_libraries.is_empty();
        let previous = if unchanged {
            match &mut *publication_effect.borrow_mut() {
                DependencyPublicationEffect::Acquiring(previous) => previous.take(),
                DependencyPublicationEffect::Unchanged(_)
                | DependencyPublicationEffect::PreparedRuntime(_) => None,
            }
        } else {
            None
        };
        let unchanged = if let Some(previous) = previous {
            *publication_effect.borrow_mut() = DependencyPublicationEffect::Unchanged(previous);
            true
        } else {
            false
        };
        // With no current predecessor, finish the acquisition already assembled
        // below. An invalidated Read can never be restored as Unchanged.
        if cancelled || unchanged {
            return Ok(DependencyPackActivationOutcome {
                ecosystems: outcomes,
                runtime: None,
                diagnostic_refresh_required: false,
            });
        }

        activation.request.evidence.sort();
        activation.request.evidence.dedup();
        if let Some(graph) = &mut activation.rust_cargo_graph {
            graph.retain_evidence(&activation.request.evidence);
        }
        debug_assert!(
            activation
                .rust_cargo_graph
                .as_ref()
                .is_none_or(|graph| graph
                    .validate_evidence(&activation.request.evidence)
                    .is_ok()),
            "retain_evidence leaves exactly the evidence the Cargo graph validates"
        );
        let mut dependency_request_evidence = self
            .analyzer()
            .snapshot_caches()
            .map(|caches| caches.semantic_models().dependency_request_evidence())
            .unwrap_or_default();
        if let Some(source) = self
            .analyzer()
            .snapshot_caches()
            .and_then(|caches| caches.semantic_models().operation_catalog_source())
        {
            dependency_request_evidence
                .retain(|ecosystem, _| source.retains_dependency_ecosystem(*ecosystem));
        }
        if publication.kind == DependencyPackPublicationKind::Full {
            dependency_request_evidence.retain(|ecosystem, _| {
                ecosystem
                    .languages()
                    .iter()
                    .any(|language| publication.pending_languages.contains(language))
            });
        }
        for outcome in &outcomes {
            if outcome
                .ecosystem
                .languages()
                .iter()
                .any(|language| publication.pending_languages.contains(language))
            {
                continue;
            }
            dependency_request_evidence.insert(
                outcome.ecosystem,
                crate::analyzer::semantic_model::DependencyRequestEvidence {
                    evidence: outcome
                        .preparation
                        .as_ref()
                        .map(|preparation| preparation.evidence.clone())
                        .unwrap_or_default(),
                    publication_eligible: outcome.preparation.as_ref().is_some_and(|preparation| {
                        preparation.complete || !preparation.evidence.is_empty()
                    }),
                },
            );
        }
        activation.finalize_request();
        let ecosystems = outcomes
            .iter()
            .map(|outcome| outcome.ecosystem)
            .collect::<Vec<_>>();
        let cache = self
            .analyzer()
            .snapshot_caches()
            .map(|cache| cache.semantic_models());
        let dependency_publication =
            crate::analyzer::semantic_model::runtime::SelectedDependencyPublication::new(
                self.analyzer(),
                context.catalog,
                &activation.request.release_selection,
                publication.kind,
                &ecosystems,
                &dependency_request_evidence,
            );
        if let Some(prepared) = publication.python_runtime.as_ref()
            && let Some(persistence) = context.persistence
            && !Arc::ptr_eq(&prepared.store, persistence.store)
        {
            return Err(DependencyActivationRefusal {
                ecosystems: outcomes,
                error: crate::analyzer::semantic_model::CatalogError::ActivationBindingConflict {
                    field: "Python runtime persistence",
                    committed:
                        "split persistence stores are not supported; use the analyzer's Store"
                            .into(),
                },
            });
        }
        let runtime_artifacts = RuntimeArtifactPublication {
            dependency_publication: Some(&dependency_publication),
            pending_previous: publication.pending_previous.as_ref(),
            pending_languages: &publication.pending_languages,
            jdk_artifacts_by_configured_home: publication.jdk_artifacts.as_ref(),
            python_runtime: None,
            prepared_python: publication
                .python_runtime
                .as_ref()
                .map(PreparedDependencyRuntime::publication),
            withdrawn_dependency_languages: &publication.withdrawn_languages,
        };
        // Tier 2 of #14705: discovery and preparation ran again. When they
        // produced the finalized key the retained activation was published
        // under, the key covers everything resolution, acquisition and the
        // overlay read, so they would build the published snapshot again.
        // Republish it instead.
        if publication.python_runtime.is_none()
            && let Some(cache) = cache
        {
            let tier2_key = if publication.kind == DependencyPackPublicationKind::Full {
                crate::analyzer::semantic_model::runtime::DependencyActivationKey::current_operation(
                    config,
                    &ecosystems,
                    context,
                    &activation,
                    cache,
                )
                .map(|key| key.with_outcomes(&outcomes))
            } else {
                cache
                    .peek_subset_base()
                    .and_then(|base| compose_subset_with_base(&base.outcome.ecosystems, &outcomes))
                    .and_then(|full| {
                        let full_ecosystems = full
                            .iter()
                            .map(|outcome| outcome.ecosystem)
                            .collect::<Vec<_>>();
                        crate::analyzer::semantic_model::runtime::DependencyActivationKey::current_operation(
                            config,
                            &full_ecosystems,
                            context,
                            &activation,
                            cache,
                        )
                        .map(|key| key.with_outcomes(&full))
                    })
            };
            let mut tier2_same_gen_key = same_generation_key.take();
            if let Some(outcome) = cache.republish_equal_activation(
                #[cfg(any(test, feature = "test-support"))]
                self.analyzer().project().root(),
                receipt,
                tier2_key.as_ref(),
                &mut tier2_same_gen_key,
                publication.kind == DependencyPackPublicationKind::Full,
                &ecosystems,
                &activation,
                &dependency_request_evidence,
                &publication.dependencies,
                context.cancellation,
                context.catalog,
                |retained| {
                    let outcomes = outcomes.clone();
                    match self.republish_retained_activation(receipt, context, &retained) {
                        Ok(true) => {}
                        Ok(false) => return None,
                        Err(error) => {
                            if matches!(
                                error,
                                crate::analyzer::semantic_model::CatalogError::ActivationBindingConflict { .. }
                                    | crate::analyzer::semantic_model::CatalogError::ConcurrentCatalogChange
                                    | crate::analyzer::semantic_model::CatalogError::CatalogChangeAfterPublication
                            ) {
                                return Some(Err(DependencyActivationRefusal {
                                    ecosystems: outcomes,
                                    error,
                                }));
                            }
                            return Some(Ok(DependencyPackActivationOutcome {
                                ecosystems: outcomes,
                                runtime: Some(
                                    crate::analyzer::semantic_model::runtime::catalog_lifecycle_error(
                                        activation.request.limits,
                                        "republish retained activation",
                                        error,
                                    ),
                                ),
                                diagnostic_refresh_required: false,
                            }));
                        }
                    }
                    // The fresh ecosystem outcomes are this run's evidence.
                    let mut outcome = DependencyPackActivationOutcome {
                        ecosystems: outcomes,
                        ..retained
                    };
                    mark_runtime_cached(&mut outcome);
                    Some(Ok(outcome))
                },
            ) {
                return outcome;
            }
            if publication.kind == DependencyPackPublicationKind::Full {
                same_generation_key = tier2_same_gen_key;
            }
        }
        // The base a Subset composes with, read before acquisition, whose
        // publication clears the retained activation (#14705 5d).
        let subset_base = (publication.kind == DependencyPackPublicationKind::Subset)
            .then(|| cache.and_then(|cache| cache.take_subset_base()))
            .flatten();
        let publication_catalog = context.catalog.cache_identity().ok();
        let runtime = {
            let _scope = crate::profiling::scope("semantic_pack.acquire_active");
            acquire_active_semantic_models_with_inputs(
                receipt,
                self.analyzer(),
                context.catalog,
                context.persistence,
                &activation,
                Some(&publication.dependencies),
                runtime_artifacts,
                context.cancellation,
            )
        };
        let runtime = match runtime {
            Ok(runtime) => runtime,
            Err(error) => {
                return Err(DependencyActivationRefusal {
                    ecosystems: outcomes,
                    error,
                });
            }
        };
        let ready = matches!(runtime, SemanticModelRuntimeOutcome::Ready { .. });
        let declared_runtime_ready = ready && publication.python_runtime.is_some();
        if ready && let Some(prepared) = publication.python_runtime {
            *publication_effect.borrow_mut() =
                DependencyPublicationEffect::PreparedRuntime(prepared);
        }
        let omit_empty_runtime = failure_without_prior_overlay && ready && !declared_runtime_ready;
        let diagnostic_refresh_required = !omit_empty_runtime && ready;
        let outcome = DependencyPackActivationOutcome {
            ecosystems: outcomes,
            runtime: (!omit_empty_runtime).then_some(runtime),
            diagnostic_refresh_required,
        };
        if let Some(cache) = cache {
            if matches!(
                &outcome.runtime,
                Some(SemanticModelRuntimeOutcome::Ready { .. })
            ) {
                let mut prepared = cache.prepared_dependency_evidence().unwrap_or_default();
                prepared.retain(|entry| {
                    !ecosystems
                        .iter()
                        .any(|ecosystem| entry.ecosystem == ecosystem.label())
                });
                prepared.extend(
                    outcome
                        .ecosystems
                        .iter()
                        .filter_map(|outcome| outcome.preparation.as_ref())
                        .flat_map(|preparation| preparation.evidence.iter().cloned()),
                );
                cache.record_prepared_dependency_evidence(prepared);
            }
            let finalized_key =
                crate::analyzer::semantic_model::runtime::DependencyActivationKey::current_operation(
                    config,
                    &ecosystems,
                    context,
                    &activation,
                    cache,
                )
                .map(|key| key.with_outcomes(&outcome.ecosystems));
            if publication.kind == DependencyPackPublicationKind::Full {
                cache.retain_dependency_activation(
                    receipt,
                    same_generation_key,
                    finalized_key,
                    &outcome,
                    context.catalog,
                    publication_catalog.as_ref(),
                );
            } else if let Some(full) = subset_base.and_then(|base| {
                compose_subset_with_base(&base.outcome.ecosystems, &outcome.ecosystems)
            }) {
                // A Subset whose result covers every ecosystem is a Full
                // activation's result, so it is retained under the key a Full
                // activation builds: all ecosystems, and their outcomes.
                let full_ecosystems = full
                    .iter()
                    .map(|outcome| outcome.ecosystem)
                    .collect::<Vec<_>>();
                let full_key =
                    crate::analyzer::semantic_model::runtime::DependencyActivationKey::current_operation(
                        config,
                        &full_ecosystems,
                        context,
                        &activation,
                        cache,
                    )
                    .map(|key| key.with_outcomes(&full));
                cache.retain_dependency_activation(
                    receipt,
                    None,
                    full_key,
                    &DependencyPackActivationOutcome {
                        ecosystems: full,
                        runtime: outcome.runtime.clone(),
                        diagnostic_refresh_required: outcome.diagnostic_refresh_required,
                    },
                    context.catalog,
                    publication_catalog.as_ref(),
                );
            }
        }
        Ok(outcome)
    }

    /// The ecosystem outcomes a status is reduced from after a scoped refresh.
    /// The refresh rediscovers only the selected ecosystems, so its outcome
    /// would show none of the carried ecosystems' diagnostics or incompleteness,
    /// which a cold activation reports. This returns the refreshed outcomes
    /// unchanged plus the retained status of every ecosystem the refresh did not
    /// touch, in canonical ecosystem order. The activation outcome itself keeps
    /// only what was refreshed, because its other consumers (the policy
    /// coordinator's pack decisions and standard-library expectations) read
    /// dependency lists and prepared packs that a retained status does not hold.
    pub fn ecosystem_statuses_with_carried(
        &self,
        refreshed: &[DependencyPackEcosystemOutcome],
    ) -> Vec<DependencyPackEcosystemOutcome> {
        let mut statuses = refreshed.to_vec();
        if let Some(caches) = self.analyzer().snapshot_caches() {
            statuses.extend(
                caches
                    .semantic_models()
                    .retained_ecosystem_statuses()
                    .into_iter()
                    .filter(|(ecosystem, _)| {
                        !refreshed.iter().any(|entry| entry.ecosystem == *ecosystem)
                    })
                    .map(|(ecosystem, status)| DependencyPackEcosystemOutcome {
                        ecosystem,
                        discovery: status.discovery.clone(),
                        preparation: status.preparation.clone(),
                    }),
            );
        }
        statuses.sort_by_key(|entry| entry.ecosystem);
        statuses
    }

    /// The sole cross-generation reuse decision. A pending generation has no
    /// published candidate, so a disqualifying edit cannot be forgotten by a
    /// later unrelated update. Successful republication advances that boundary.
    fn republish_unchanged_semantic_models(
        &self,
        next: &Self,
        paths: &brokk_bifrost_core::analyzer::changed_paths::ChangedPaths,
        changed_files: &BTreeSet<ProjectFile>,
        uncertain_languages: &BTreeMap<Language, super::read_verification::UpdateUncertainty>,
        context: Option<super::packs_document::WorkspaceUpdateActivationContext<'_>>,
    ) {
        let Some(context) = context else { return };
        let Some(old) = self.analyzer().snapshot_caches() else {
            return;
        };
        let Some(new) = next.analyzer().snapshot_caches() else {
            return;
        };
        if next.requires_whole_dependency_refresh() {
            return;
        }
        let Some(checked) = old.semantic_models().snapshot() else {
            return;
        };
        if !checked.publication_files_unchanged(
            paths,
            changed_files,
            uncertain_languages,
            self.analyzer(),
            next.analyzer(),
            context.cancellation,
        ) {
            return;
        }
        let ecosystems =
            super::packs_document::workspace_pack_ecosystems(next, context.sources.config);
        let config = context.activation_config(next);
        // The key the next generation's first Full activation computes before
        // discovery. When it equals the one the retained activation was
        // reused under, that activation (or its verified non-stale ecosystems)
        // reuses on the next generation too (#14705 C2): its project reads were
        // verified by the carry above, and reuse re-checks its external reads.
        let fresh = context.pre_discovery_inputs(next);
        let pre_discovery_context = DependencyPackWorkspaceContext {
            catalog: context.catalog,
            persistence: context.persistence,
            activation: &fresh.request,
            limits: DependencyPackLimits::default(),
            cancellation: context.cancellation,
        };
        let pre_discovery = next.dependency_pack_activation_inputs(
            &ecosystems,
            &pre_discovery_context,
            Some(&fresh),
            DependencyPackPublicationKind::Full,
        );
        let same_generation_key =
            crate::analyzer::semantic_model::runtime::DependencyActivationKey::new(
                &config,
                &ecosystems,
                &pre_discovery_context,
                &pre_discovery,
                new.semantic_models(),
            );
        if !next.stale_dependency_ecosystems().is_empty() {
            // The stale ecosystems are refreshed as a Subset (or a Full
            // activation replays the verified ecosystems and checks Tier 2
            // against this carried activation) (#14705 5d).
            old.semantic_models().carry_activation_for_subset_to(
                new.semantic_models(),
                &checked,
                same_generation_key,
            );
            return;
        }
        let Some(prepared_dependencies) = new.semantic_models().prepared_dependency_evidence()
        else {
            return;
        };
        let activation = context.prospective_inputs(next, &prepared_dependencies);
        let source = old.semantic_models().selected_catalog_source();
        let questions = source
            .as_ref()
            .and_then(|source| source.dependency_slices())
            .map(|slices| {
                slices
                    .iter()
                    .map(|slice| slice.ecosystem)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_else(|| {
                super::packs_document::workspace_pack_ecosystems(next, context.sources.config)
            });
        let discovery =
            super::packs_document::workspace_pack_ecosystems(next, context.sources.config)
                .into_iter()
                .filter(|ecosystem| questions.contains(ecosystem))
                .collect::<Vec<_>>();
        let slices = context.prospective_dependency_slices(next, &questions);
        let key =
            crate::analyzer::semantic_model::runtime::DependencyActivationKey::prospective_update(
                &config,
                &slices,
                &discovery,
                &DependencyPackWorkspaceContext {
                    catalog: context.catalog,
                    persistence: context.persistence,
                    activation: &activation.request,
                    limits: DependencyPackLimits::default(),
                    cancellation: context.cancellation,
                },
                &activation,
                old.semantic_models(),
            );
        old.semantic_models().republish_matching_activation(
            new.semantic_models(),
            &checked,
            key,
            same_generation_key,
            activation,
        );
    }

    /// Invalidate published proof after a host observes changed dependency inputs.
    pub fn invalidate_dependency_pack_state(&self, ecosystems: &[DependencyPackEcosystem]) -> bool {
        if ecosystems.is_empty() {
            return false;
        }
        let languages = ecosystems
            .iter()
            .flat_map(|ecosystem| ecosystem.languages().iter().copied())
            .collect::<Vec<_>>();
        self.analyzer()
            .snapshot_caches()
            .is_some_and(|caches| caches.invalidate_dependency_pack_state(&languages))
    }

    /// Ecosystems whose previous discovery could not be proved current after an update.
    pub fn requires_whole_dependency_refresh(&self) -> bool {
        self.analyzer()
            .snapshot_caches()
            .is_none_or(|caches| caches.requires_whole_dependency_refresh())
    }

    pub fn stale_dependency_ecosystems(&self) -> Vec<DependencyPackEcosystem> {
        self.analyzer()
            .snapshot_caches()
            .map(|caches| caches.stale_dependency_ecosystems())
            .unwrap_or_default()
    }

    pub fn has_carried_stale_activation_covering(
        &self,
        ecosystems: &[DependencyPackEcosystem],
    ) -> bool {
        self.analyzer().snapshot_caches().is_some_and(|caches| {
            caches
                .semantic_models()
                .has_carried_stale_activation_covering(ecosystems)
        })
    }

    pub fn carried_activation_request(
        &self,
    ) -> Option<crate::analyzer::semantic_model::SemanticModelActivationRequest> {
        self.analyzer()
            .snapshot_caches()
            .and_then(|caches| caches.carried_activation_request())
    }

    pub fn carried_activation_inputs(&self) -> Option<ActivationInputs> {
        self.analyzer()
            .snapshot_caches()
            .and_then(|caches| caches.carried_activation_inputs())
    }

    /// Discover, prepare, and publish Python environment facts into this
    /// workspace's existing snapshot. A disabled environment is a successful
    /// no-op; cancellation and unavailable preparation deliberately leave any
    /// previously published overlay unchanged.
    ///
    /// Deliberately Python-specific public workspace API, not a language
    /// capability: hosts call it by name to activate a Python interpreter's
    /// packs. Discovery dispatches through the language support registry.
    pub fn activate_python_environment_packs(
        &self,
        config: &AnalyzerConfig,
        context: PythonSemanticModelWorkspaceContext<'_>,
    ) -> PythonSemanticModelActivationOutcome {
        let outcome = self.refresh_selected_dependency_packs(
            config,
            &[DependencyPackEcosystem::Python],
            context,
        );
        let mut ecosystems = outcome.ecosystems.into_iter();
        let ecosystem = ecosystems
            .next()
            .expect("Python activation always records its ecosystem outcome");
        debug_assert!(ecosystems.next().is_none());
        PythonSemanticModelActivationOutcome {
            discovery: ecosystem.discovery,
            preparation: ecosystem.preparation,
            runtime: outcome.runtime,
        }
    }

    /// Test hook to retain a dependency-discovery summary for trace-boundary
    /// assertions without rerunning dependency discovery from a query.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn retain_dependency_discovery_evidence(
        &self,
        languages: &[Language],
        discovery: &DependencyDiscoveryOutcome,
    ) {
        if discovery.cancelled {
            return;
        }
        if let Some(caches) = self.analyzer().snapshot_caches() {
            caches.retain_dependency_discovery_evidence(
                languages,
                DependencyDiscoveryEvidence::from_outcome(discovery),
            );
        }
    }

    /// Activation may advance persisted selections through the candidate.
    /// Keep those writes out of the source snapshot and its session lease.
    #[doc(hidden)]
    pub fn clone_for_pack_activation(&self) -> Self {
        match self {
            Self::Empty(analyzer) => Self::Empty(analyzer.clone_for_pack_activation()),
            Self::Multi(analyzer) => Self::Multi(Box::new(analyzer.clone_for_pack_activation())),
        }
    }

    #[doc(hidden)]
    pub fn has_same_selected_revisions(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Empty(_), Self::Empty(_)) => true,
            (Self::Multi(left), Self::Multi(right)) => {
                left.delegate_selected_snapshots() == right.delegate_selected_snapshots()
            }
            _ => false,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    /// Language-restricted [`Self::build_ephemeral_footgun`], and a footgun for
    /// the same reason: read that function's doc before calling this one. The
    /// persisted equivalent is [`Self::build_persisted_for_languages`].
    pub fn build_ephemeral_for_languages_footgun(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        languages: &BTreeSet<Language>,
    ) -> Result<Self, StoreError> {
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
            config.retention_budget_bytes(),
        );
        Self::build_ephemeral_for_languages_footgun_with_budget(project, config, languages, &budget)
    }

    pub fn build_ephemeral_for_languages_footgun_with_budget(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        languages: &BTreeSet<Language>,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<Self, StoreError> {
        let store_context = super::tree_sitter_analyzer::ephemeral_store_context_with_budget(
            project.as_ref(),
            &config,
            budget,
        )?;
        Self::build_filtered(project, config, Some(languages), store_context, None)
    }

    #[cfg(any(test, feature = "test-support"))]
    /// Build an analyzer over a delete-on-drop temporary store, no matter what
    /// the project's [`Project::persistence_root`] says.
    ///
    /// Named a footgun because it usually is one. An ephemeral store forfeits
    /// all reuse: every run re-parses and re-persists the whole world into a
    /// database that is deleted when the analyzer drops, so the next run starts
    /// from nothing. [`Self::build_persisted`] and its siblings instead reuse
    /// content-addressed blobs across runs, and take the per-cache build lock
    /// across the whole reconciliation so concurrent builders on one database
    /// do not each parse the same missing set. A persisted request over a
    /// project with no [`Project::persistence_root`] is a hard error rather
    /// than a quiet downgrade, so this family of functions is the only door to
    /// a throwaway store and taking it is always a stated choice. Prefer
    /// persisted unless one of the following is your actual reason:
    ///
    /// - Session-only parse-error evidence. Tree-sitter ERROR nodes exist only
    ///   on a cold parse, so `IAnalyzer::parse_errors` is complete for the whole
    ///   workspace only when nothing was served from a warm cache.
    /// - An explicit do-not-write-here operator opt-out, for a checkout you do
    ///   not own and must leave byte-identical.
    /// - Deliberate cold-build measurement.
    ///
    /// Tests are fine: a hermetic small fixture wants no cache to survive it.
    ///
    /// An immutable revision image is no longer such a case, however few of the
    /// revision's files one request selected. It goes through
    /// [`Self::build_revision_image`] and shares the repository's
    /// content-addressed cache, because a fact keyed by blob id, language
    /// storage key and generation describes those bytes for every consumer, not
    /// just the request that parsed them, and a selection of files cannot make
    /// a blob's facts partial. The workspace rows such a build publishes name a
    /// self-deleting export directory and are removed by the caller's
    /// [`SharedAnalyzerCache::claim_revision_workspace`] lease, which is the
    /// part an ordinary persisted live build cannot have. A scoped live project
    /// instead uses [`Self::build_scoped_persisted`], whose unique session
    /// identity isolates its partial projection from the live workspace.
    /// Revision analysis that explicitly supplies no shared cache, including
    /// the current diff worktree-image path, still takes this ephemeral door.
    pub fn build_ephemeral_footgun(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
    ) -> Result<Self, StoreError> {
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::new(
            config.retention_budget_bytes(),
        );
        Self::build_ephemeral_footgun_with_budget(project, config, &budget)
    }

    pub fn build_ephemeral_footgun_with_budget(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<Self, StoreError> {
        let store_context = super::tree_sitter_analyzer::ephemeral_store_context_with_budget(
            project.as_ref(),
            &config,
            budget,
        )?;
        Self::build_filtered(project, config, None, store_context, None)
    }

    /// Build a private ephemeral projection for a revision worktree image.
    #[doc(hidden)]
    pub fn build_isolated_revision_with_budget(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        languages: Option<&BTreeSet<Language>>,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<Self, StoreError> {
        let mut store_context = super::tree_sitter_analyzer::ephemeral_store_context_with_budget(
            project.as_ref(),
            &config,
            budget,
        )?;
        store_context.allow_hosted_writes = true;
        Self::build_filtered(project, config, languages, store_context, None)
    }

    /// Build against an explicitly supplied store to exercise reader lifetimes.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn build_with_store_context_for_test(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        store_context: crate::analyzer::AnalyzerStoreContext,
    ) -> Result<Self, StoreError> {
        Self::build_filtered(project, config, None, store_context, None)
    }

    #[cfg(any(test, feature = "test-support"))]
    /// Share the rooted project's persistent blob cache while isolating its
    /// selected file set in a session projection. Cache location and build
    /// serialization are the same as for [`Self::build_persisted`], but the
    /// live workspace's identity is never used to publish this partial view.
    ///
    /// Every analyzer context, including clones and lazy language delegates,
    /// holds the projection lease. The final drop removes only session rows;
    /// complete blob facts remain reusable. Store errors propagate, and this
    /// does not change [`Project::persistence_root`] for a scoped project.
    pub fn build_scoped_persisted(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
    ) -> Result<Self, StoreError> {
        let store_context = super::tree_sitter_analyzer::scoped_store_context_with_config(
            project.as_ref(),
            &config,
        )?;
        Self::build_filtered(project, config, None, store_context, None)
    }

    pub fn build_scoped_persisted_with_budget(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        revision_blobs: Option<Arc<RevisionBlobIdentities>>,
    ) -> Result<Self, StoreError> {
        let mut store_context = super::tree_sitter_analyzer::scoped_store_context_with_budget(
            project.as_ref(),
            &config,
            budget,
        )?;
        store_context.revision_blobs = revision_blobs;
        Self::build_filtered(project, config, None, store_context, None)
    }

    #[cfg(any(test, feature = "test-support"))]
    /// Build an analyzer over one immutable revision image, publishing its
    /// parsed facts into the repository's shared content-addressed cache.
    ///
    /// The cache is keyed by Git blob id and language storage key, so the
    /// blobs of this revision that the cache has already seen are read rather
    /// than parsed, and the ones parsed here warm the cache for every later
    /// consumer. [`Self::build_filtered`] holds the per-cache build lock across
    /// the whole reconciliation, exactly as a worktree build does, so two
    /// builders never each parse the same missing set.
    ///
    /// `cache` of `None` means the caller deliberately wants this image kept
    /// out of the shared cache, not that the host lacks one: a cache that will
    /// not open is reported, never worked around. The case that reaches here is
    /// a worktree image, whose root is a live project root and whose file set
    /// is partial, so publishing under that workspace identity would replace
    /// the workspace's own picture of itself. The build then runs against an
    /// ephemeral store, which returns the same answers and differs only in
    /// having to parse every blob.
    ///
    /// `languages` of `Some` restricts which parsers run. A file graph has no
    /// edges between distinct usage ecosystems, so a caller that already knows
    /// the seed ecosystems retains the complete revision's files while skipping
    /// parsers whose facts cannot enter the requested reverse walk.
    ///
    /// `blobs` is the image's own inventory of Git blob ids, so identity
    /// resolution reads the ids the export's tree walk already produced instead
    /// of re-hashing the bytes it just wrote.
    ///
    /// With a cache, the caller must hold a
    /// [`SharedAnalyzerCache::claim_revision_workspace`] claim for `project`'s
    /// root for as long as the analyzer is used, so the workspace projection
    /// rows this build publishes for a temp-directory root do not outlive the
    /// request.
    #[doc(hidden)]
    pub fn build_revision_image(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        languages: Option<&BTreeSet<Language>>,
        cache: Option<&SharedAnalyzerCache>,
        blobs: Arc<RevisionBlobIdentities>,
    ) -> Result<Self, StoreError> {
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::new(
            config.retention_budget_bytes(),
        );
        Self::build_revision_image_with_cancellation(
            project,
            config,
            languages,
            cache,
            blobs,
            &budget,
            &crate::CancellationToken::default(),
        )
    }

    /// Build one immutable revision image under an explicit operation token.
    ///
    /// The token is the operation's own, never one remembered by the cache:
    /// the cache is shared by concurrent operations, so a deadline stored on it
    /// would let one operation's cancellation end another's build (#14874).
    /// The token is attached to the store context, where the cross-process
    /// build lock, the fan-out and every delegate's waits read it.
    #[allow(clippy::too_many_arguments)]
    pub fn build_revision_image_with_cancellation(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        languages: Option<&BTreeSet<Language>>,
        cache: Option<&SharedAnalyzerCache>,
        blobs: Arc<RevisionBlobIdentities>,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        cancellation: &crate::CancellationToken,
    ) -> Result<Self, StoreError> {
        let mut store_context = match cache {
            Some(cache) => {
                crate::analyzer::revision_image_store_context(project.as_ref(), cache.store())
            }
            None => super::tree_sitter_analyzer::ephemeral_store_context_with_budget(
                project.as_ref(),
                &config,
                budget,
            )?,
        };
        store_context.allow_hosted_writes = true;
        store_context.revision_blobs = Some(blobs);
        store_context.cancellation = cancellation.clone();
        Self::build_filtered(project, config, languages, store_context, None)
    }

    /// Producer identities of the actual delegates and selected storage languages.
    pub fn seed_epochs(
        &self,
    ) -> Result<Vec<brokk_bifrost_store_api::snapshot::SeedWorkspaceEpochs>, StoreError> {
        let selected = self.workspace_selected_snapshots();
        let mut epochs = BTreeMap::new();
        if let Self::Multi(analyzer) = self {
            for delegate in analyzer.delegates().values() {
                for epoch in delegate.seed_epochs() {
                    if selected.contains_key(&epoch.lang)
                        && let Some(previous) = epochs.insert(epoch.lang.clone(), epoch.clone())
                        && previous != epoch
                    {
                        return Err(StoreError::new("conflicting seed producer epochs"));
                    }
                }
            }
        }
        Ok(epochs.into_values().collect())
    }

    /// Derive a tree view from a pinned base when its projection is reusable.
    /// The head inherits the base's configured language scope, including on
    /// a cold fallback when seeding is refused.
    pub fn open_tree_view_from_base(
        base: &PinnedTreeView,
        head_project: Arc<dyn Project>,
        cache: &SharedAnalyzerCache,
        head_blobs: Option<Arc<RevisionBlobIdentities>>,
        cancellation: &crate::CancellationToken,
    ) -> Result<PinnedTreeView, StoreError> {
        use brokk_bifrost_store_api::snapshot::{SeedWorkspaceOutcome, WorkspaceId};
        let config = base.authority.config().clone();
        let languages = base.authority.requested_languages.as_ref();
        let budget = base.analyzer.retention_budget();
        let cold = || {
            Self::open_tree_view(
                Arc::clone(&head_project),
                config.clone(),
                languages,
                Some(cache),
                head_blobs.clone(),
                budget,
                cancellation,
            )
        };
        let Some(store) = base.store() else {
            return cold();
        };
        if !Arc::ptr_eq(store, &cache.store)
            || base.authority.host_external_context() != head_project.host_external_context()
        {
            return cold();
        }
        // Refuse an already-cancelled request before it queues for the writer.
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled(
                "opening a seeded tree view was cancelled",
            ));
        }
        let destination = WorkspaceId::for_session();
        let outcome = store.seed_workspace(
            base.snapshots(),
            &destination,
            &base.analyzer.seed_epochs()?,
            cancellation,
        )?;
        let SeedWorkspaceOutcome::Seeded {
            snapshots,
            pin: seed_pin,
        } = outcome
        else {
            return cold();
        };
        let head_lease = Arc::new(SessionHeadLease::new(
            Arc::clone(store),
            destination.clone(),
        )?);
        store
            .publish_workspace_heads(&snapshots)?
            .map_err(|refusal| {
                StoreError::new(format!(
                    "seeded workspace head publication refused: {refusal:?}"
                ))
            })?;
        let mut context =
            crate::analyzer::revision_image_store_context(head_project.as_ref(), Arc::clone(store));
        context.workspace_id = destination;
        context.revision_blobs = head_blobs;
        context.cancellation = cancellation.clone();
        // A full input partition comparison carries unchanged seeded rows and
        // closes only changed inputs. It also handles newly added languages.
        let view = Self::open_tree_view_in_workspace(
            head_project,
            config,
            languages,
            context,
            Some(head_lease),
            cancellation,
        )?;
        drop(seed_pin);
        Ok(view)
    }

    /// Retain the base while opening its derived head.
    pub fn open_paired_tree_views(
        base: PinnedTreeView,
        head_project: Arc<dyn Project>,
        cache: &SharedAnalyzerCache,
        head_blobs: Option<Arc<RevisionBlobIdentities>>,
        cancellation: &crate::CancellationToken,
    ) -> Result<PairedTreeViews, StoreError> {
        let head =
            Self::open_tree_view_from_base(&base, head_project, cache, head_blobs, cancellation)?;
        Ok(PairedTreeViews { base, head })
    }

    /// Build a pinned view of one project's current generation, with its own
    /// session projection and its own operation token.
    ///
    /// This is the concurrent multi-tree entry point. Two views of two trees
    /// of one repository share the same deterministic synthetic root (see
    /// `TreeLogicalRoot`), so neither may publish under
    /// `WorkspaceId::for_root`: a shared cache keys a projection by workspace
    /// id, generation and revision, and two trees at generation 1, revision 1
    /// under one root identity would overwrite each other's file listing and
    /// answer each other's queries. With a cache the view therefore publishes
    /// under `WorkspaceId::for_session()`. Its lease clears the heads on drop,
    /// leaving revision rows for lease-aware garbage collection.
    ///
    /// `cancellation` is this operation's own token. The cache is shared, so a
    /// token remembered by the cache would let one operation's cancellation
    /// stop another's build (#14874). Without a cache the build runs against an
    /// ephemeral store, which parses the same bytes and differs only in having
    /// to parse them cold.
    ///
    /// A tree-backed project supplies its inventory of Git blob ids in `blobs`.
    /// A live project may omit it.
    #[allow(clippy::too_many_arguments)]
    pub fn open_tree_view(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        languages: Option<&BTreeSet<Language>>,
        cache: Option<&SharedAnalyzerCache>,
        blobs: Option<Arc<RevisionBlobIdentities>>,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        cancellation: &crate::CancellationToken,
    ) -> Result<PinnedTreeView, StoreError> {
        let mut head_lease = None;
        let mut store_context = match cache {
            Some(cache) => {
                let mut context =
                    crate::analyzer::revision_image_store_context(project.as_ref(), cache.store());
                context.workspace_id =
                    brokk_bifrost_store_api::snapshot::WorkspaceId::for_session();
                head_lease = Some(Arc::new(SessionHeadLease::new(
                    Arc::clone(&context.store),
                    context.workspace_id.clone(),
                )?));
                context
            }
            None => super::tree_sitter_analyzer::ephemeral_store_context_with_budget(
                project.as_ref(),
                &config,
                budget,
            )?,
        };
        store_context.revision_blobs = blobs;
        store_context.cancellation = cancellation.clone();
        Self::open_tree_view_in_workspace(
            project,
            config,
            languages,
            store_context,
            head_lease,
            cancellation,
        )
    }

    fn open_tree_view_in_workspace(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        languages: Option<&BTreeSet<Language>>,
        store_context: crate::analyzer::AnalyzerStoreContext,
        head_lease: Option<Arc<SessionHeadLease>>,
        cancellation: &crate::CancellationToken,
    ) -> Result<PinnedTreeView, StoreError> {
        assert!(
            project.host_external_context().is_none() || store_context.revision_blobs.is_some(),
            "a tree-backed view requires its blob identity inventory"
        );
        let analyzer = Self::build_filtered(project, config, languages, store_context, None)?;
        let mut view = analyzer.finalize_pinned_view(cancellation, true)?;
        // Only a view whose opener allocated its projection freezes it; a
        // borrowed live workspace pinned by `pin_current_view` must keep
        // advancing under `update_paths`.
        if head_lease.is_some() {
            view.freeze_owned_projection();
        }
        view._head_lease = head_lease;
        Ok(view)
    }

    /// Freeze an already-built analyzer onto its current generation.
    ///
    /// A resident analyzer answers live queries while a watcher advances it.
    /// A caller that must hold one answer set still across those updates pins
    /// the current generation instead: the result shares only content-keyed
    /// products with the live analyzer, so a later `update_paths` cannot
    /// redirect its selected revisions, listings or source identities. Overlay
    /// bytes are captured at pin time. Other live bytes are filled on demand
    /// only when they match the selected OID; an edit before that read or after
    /// eviction can make the selected source unavailable.
    ///
    /// The selected revisions are pinned against cache collection for the
    /// lifetime of the returned view, and a session projection lease, when the
    /// workspace has one, moves to the view.
    ///
    /// `cancellation` stops pinning when the caller's operation is cancelled.
    pub fn pin_current_view(
        &self,
        cancellation: &crate::CancellationToken,
    ) -> Result<PinnedTreeView, StoreError> {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("pinning workspace view"));
        }
        self.clone_pinned_view(false)?
            .finalize_pinned_view(cancellation, false)
    }

    /// Pin a request view bound to the installed analyzer that owns preparation.
    #[doc(hidden)]
    pub fn pin_installed_request_view(
        owner: &Arc<Self>,
        cancellation: &crate::CancellationToken,
    ) -> Result<PinnedTreeView, StoreError> {
        let mut view = owner.pin_current_view(cancellation)?;
        if let Self::Multi(analyzer) = &mut view.analyzer {
            analyzer.preparation_owner = Some(Arc::downgrade(owner));
        }
        Ok(view)
    }

    /// Whether source reads are verified against a pinned generation.
    pub fn pins_source_against_live_disk(&self) -> bool {
        match self {
            Self::Empty(_) => false,
            Self::Multi(analyzer) => analyzer.pins_source_against_live_disk(),
        }
    }

    /// Source bytes this analyzer retained when pinned.
    pub fn pinned_source_bytes(
        &self,
    ) -> Option<&crate::analyzer::tree_sitter_analyzer::PinnedSourceBytes> {
        match self {
            Self::Empty(_) => None,
            Self::Multi(analyzer) => analyzer.pinned_source_bytes(),
        }
    }

    /// Clone this workspace with every mutable per-view cell detached. See
    /// `MultiAnalyzer::clone_pinned_view` and
    /// `TreeSitterAnalyzer::clone_pinned_view`.
    fn clone_pinned_view(&self, allow_resolution_backfill: bool) -> Result<Self, StoreError> {
        match self {
            Self::Empty(analyzer) => {
                if analyzer.build_context.is_none() {
                    return Err(StoreError::new(
                        "a workspace assembled without a build context has no store or generation to pin",
                    ));
                }
                let mut view = analyzer.clone();
                if let Some(context) = &mut view.build_context {
                    Arc::make_mut(context).set_read_only_view();
                }
                Ok(Self::Empty(view))
            }
            Self::Multi(analyzer) => {
                if analyzer.build_context().is_none() {
                    return Err(StoreError::new(
                        "a workspace assembled without a build context has no store or generation \
                         to pin",
                    ));
                }
                Ok(Self::Multi(Box::new(
                    analyzer.clone_pinned_view(allow_resolution_backfill),
                )))
            }
        }
    }

    /// The project this workspace was built over, when it retained one.
    fn pinned_project(&self) -> Option<Arc<dyn Project>> {
        match self {
            Self::Empty(analyzer) => Some(Arc::clone(&analyzer.project)),
            Self::Multi(analyzer) => analyzer
                .build_context()
                .map(|context| Arc::clone(context.project())),
        }
    }

    /// The session projection lease the build published under, if any.
    fn pinned_projection_lease(&self) -> Option<Arc<WorkspaceProjectionLease>> {
        let context = match self {
            Self::Empty(analyzer) => analyzer.build_context.as_deref(),
            Self::Multi(analyzer) => analyzer.build_context(),
        };
        context.and_then(|context| context.store_context()._projection_lease.clone())
    }

    /// Every storage language's selected revision across all present
    /// delegates, JVM siblings included.
    fn workspace_selected_snapshots(
        &self,
    ) -> brokk_bifrost_store_api::snapshot::WorkspaceSnapshots {
        let mut selected = brokk_bifrost_store_api::snapshot::WorkspaceSnapshots::default();
        if let Self::Multi(analyzer) = self {
            for selection in analyzer.delegate_selected_snapshots() {
                for (lang, snapshot) in selection.iter() {
                    selected.insert(lang.clone(), snapshot.clone());
                }
            }
        }
        selected
    }

    /// Complete the freeze: install the view's own generation-wide state,
    /// retain source bytes a live project cannot re-read, pin the selected
    /// revisions and capture their projection incarnations.
    fn finalize_pinned_view(
        mut self,
        cancellation: &crate::CancellationToken,
        allow_resolution_backfill: bool,
    ) -> Result<PinnedTreeView, StoreError> {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("pinning workspace view"));
        }
        self = self.clone_pinned_view(allow_resolution_backfill)?;
        if self.pinned_project().is_none() {
            return Err(StoreError::new(
                "a workspace assembled without a build context has no store or generation to pin",
            ));
        }
        if let Self::Multi(analyzer) = &mut self {
            // The view is the authority for its own JVM siblings, including
            // when it selects none: falling back to live heads would answer a
            // later generation.
            MultiAnalyzer::pin_jvm_workspace_snapshots_for_view(analyzer.delegates_mut());
        }
        // Each delegate decides from its own project whether it serves the
        // ambient working tree (and must pin bytes) or an immutable tree (and
        // must not). Asking here would duplicate that decision.
        let budget = self.retention_budget().clone();
        let mut paths = None;
        if let Self::Multi(analyzer) = &mut self {
            paths = Some(analyzer.pin_source_bytes_for_view(&budget, cancellation)?);
        }
        if let Self::Empty(analyzer) = &mut self
            && analyzer.project.host_external_context().is_none()
        {
            let (project, index) =
                super::project_read_facade::with_live_empty_pinned_sources_with_membership(
                    Arc::clone(&analyzer.project),
                    analyzer.generation_membership(),
                    &budget,
                    analyzer
                        .generation_membership()
                        .configuration_omissions_complete(),
                );
            analyzer.build_context = analyzer
                .build_context
                .as_ref()
                .map(|context| Arc::new(context.with_pinned_source_facade(Arc::clone(&project))));
            analyzer.project = project;
            paths = Some(index);
        }
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("pinning workspace view"));
        }
        // Read the project only after the pin: a pinned view's authority must
        // name the project view that answers its generation, not the live view
        // that can already see a successor.
        let project = self
            .pinned_project()
            .expect("the pin preserves the build context checked above");
        let snapshots = Arc::new(self.workspace_selected_snapshots());
        let revision_pins = self.pin_selected_revisions()?;
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("pinning workspace view"));
        }
        let incarnations = match self.store() {
            Some(store) => Arc::new(store.capture_workspace_projection_incarnations(&snapshots)?),
            None => Arc::new(Default::default()),
        };
        let membership = Some(Arc::clone(self.analyzer().generation_membership()));
        let config = self.config().cloned().unwrap_or_default();
        let requested_languages = match &self {
            Self::Empty(analyzer) => analyzer.build_context.as_deref(),
            Self::Multi(analyzer) => analyzer.build_context(),
        }
        .and_then(WorkspaceBuildContext::requested_languages)
        .cloned();
        let host_external_context = project.host_external_context().cloned();
        let projection_lease = self.pinned_projection_lease();
        let authority = Arc::new(TreeViewAuthority {
            project,
            membership,
            config,
            requested_languages,
            host_external_context,
            snapshots,
            incarnations,
        });
        Ok(PinnedTreeView {
            analyzer: self,
            authority,
            paths,
            _head_lease: None,
            _revision_pins: revision_pins,
            _projection_lease: projection_lease,
            _frozen_projection: None,
        })
    }

    /// Build an analyzer and retain the tier crossings paid while constructing
    /// it. The observer is finished before the result is returned, so later
    /// incremental work cannot contaminate the open report.
    ///
    /// A footgun for the reason given on [`Self::build_ephemeral_footgun`], with
    /// one narrowing: measuring the tier crossings of a cold build is itself a
    /// legitimate reason to want one. If you are measuring anything else, use
    /// [`Self::build_persisted_with_tier_access`].
    fn build_with_tier_access(
        build: impl FnOnce(&Arc<AnalyzerBuildTierAccess>) -> Result<Self, StoreError>,
    ) -> Result<(Self, Arc<AnalyzerBuildTierAccess>), StoreError> {
        let observer = Arc::new(AnalyzerBuildTierAccess::new_active());
        let workspace = build(&observer)?;
        observer.finish();
        Ok((workspace, observer))
    }

    #[doc(hidden)]
    pub fn build_ephemeral_with_tier_access_footgun(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        revision_blobs: Option<Arc<RevisionBlobIdentities>>,
    ) -> Result<(Self, Arc<AnalyzerBuildTierAccess>), StoreError> {
        Self::build_with_tier_access(|observer| {
            let mut store_context =
                super::tree_sitter_analyzer::ephemeral_store_context_with_budget(
                    project.as_ref(),
                    &config,
                    budget,
                )?;
            store_context.build_tier_access = Arc::clone(observer);
            store_context.revision_blobs = revision_blobs;
            Self::build_filtered(project, config, None, store_context, None)
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn build_persisted(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
    ) -> Result<Self, StoreError> {
        Self::build_persisted_inner(project, config, None, true, None)
    }

    pub fn build_persisted_with_budget(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<Self, StoreError> {
        Self::build_persisted_inner_with_budget(
            project, config, None, true, None, budget, None, None,
        )
    }

    pub fn build_persisted_with_budget_and_progress<F>(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        progress: F,
        cancellation: crate::CancellationToken,
    ) -> Result<Self, StoreError>
    where
        F: Fn(crate::analyzer::BuildProgressEvent) + Send + Sync + 'static,
    {
        Self::build_persisted_inner_with_budget(
            project,
            config,
            Some(Arc::new(progress)),
            true,
            None,
            budget,
            Some(cancellation),
            None,
        )
    }

    pub fn build_persisted_without_automatic_gc_with_budget(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<Self, StoreError> {
        Self::build_persisted_inner_with_budget(
            project, config, None, false, None, budget, None, None,
        )
    }

    pub fn build_persisted_without_automatic_gc_with_budget_and_progress<F>(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        progress: F,
        cancellation: crate::CancellationToken,
    ) -> Result<Self, StoreError>
    where
        F: Fn(crate::analyzer::BuildProgressEvent) + Send + Sync + 'static,
    {
        Self::build_persisted_inner_with_budget(
            project,
            config,
            Some(Arc::new(progress)),
            false,
            None,
            budget,
            Some(cancellation),
            None,
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    /// Language-restricted [`Self::build_persisted`]: the same shared
    /// content-addressed cache, with only the requested languages' parsers run.
    ///
    /// Restricting languages narrows which per-language delegates are built. It
    /// does not narrow what stays in the cache: garbage collection reaches from
    /// git refs and the uncommitted working set, which say nothing about
    /// language, so an unselected language's facts survive this build and a
    /// later whole-workspace build reuses them.
    pub fn build_persisted_for_languages(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        languages: &BTreeSet<Language>,
    ) -> Result<Self, StoreError> {
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
            config.retention_budget_bytes(),
        );
        Self::build_persisted_for_languages_with_budget(project, config, languages, &budget)
    }

    pub fn build_persisted_for_languages_with_budget(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        languages: &BTreeSet<Language>,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<Self, StoreError> {
        let store_context = super::tree_sitter_analyzer::persistent_store_context_with_budget(
            project.as_ref(),
            &config,
            true,
            budget,
        )?;
        Self::build_filtered(project, config, Some(languages), store_context, None)
    }

    #[cfg(any(test, feature = "test-support"))]
    /// Build a persisted analyzer whose cache is collected only when the host
    /// explicitly requests it.
    pub fn build_persisted_without_automatic_gc(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
    ) -> Result<Self, StoreError> {
        Self::build_persisted_inner(project, config, None, false, None)
    }

    #[cfg(any(test, feature = "test-support"))]
    /// Build a progress-reporting persisted analyzer whose cache is collected
    /// only when the host explicitly requests it.
    pub fn build_persisted_without_automatic_gc_with_progress<F>(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        progress: F,
    ) -> Result<Self, StoreError>
    where
        F: Fn(crate::analyzer::BuildProgressEvent) + Send + Sync + 'static,
    {
        Self::build_persisted_inner(project, config, Some(Arc::new(progress)), false, None)
    }

    /// Persisted counterpart of [`Self::build_ephemeral_with_tier_access_footgun`].
    #[doc(hidden)]
    pub fn build_persisted_with_tier_access(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        revision_blobs: Option<Arc<RevisionBlobIdentities>>,
    ) -> Result<(Self, Arc<AnalyzerBuildTierAccess>), StoreError> {
        Self::build_with_tier_access(|observer| {
            Self::build_persisted_inner_with_budget(
                project,
                config,
                None,
                true,
                Some(Arc::clone(observer)),
                budget,
                None,
                revision_blobs,
            )
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    /// Progress-reporting variant of `build_persisted`.
    pub fn build_persisted_with_progress<F>(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        progress: F,
    ) -> Result<Self, StoreError>
    where
        F: Fn(crate::analyzer::BuildProgressEvent) + Send + Sync + 'static,
    {
        Self::build_persisted_inner(project, config, Some(Arc::new(progress)), true, None)
    }

    #[cfg(any(test, feature = "test-support"))]
    fn build_persisted_inner(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        progress: Option<BuildProgress>,
        automatic_gc: bool,
        tier_access: Option<Arc<AnalyzerBuildTierAccess>>,
    ) -> Result<Self, StoreError> {
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
            config.retention_budget_bytes(),
        );
        Self::build_persisted_inner_with_budget(
            project,
            config,
            progress,
            automatic_gc,
            tier_access,
            &budget,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_persisted_inner_with_budget(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        progress: Option<BuildProgress>,
        automatic_gc: bool,
        tier_access: Option<Arc<AnalyzerBuildTierAccess>>,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        cancellation: Option<crate::CancellationToken>,
        revision_blobs: Option<Arc<RevisionBlobIdentities>>,
    ) -> Result<Self, StoreError> {
        let mut store_context = {
            let _scope = profiling::scope("WorkspaceAnalyzer::open_persistent_store");
            super::tree_sitter_analyzer::persistent_store_context_with_budget(
                project.as_ref(),
                &config,
                automatic_gc,
                budget,
            )?
        };
        store_context.revision_blobs = revision_blobs;
        if let Some(tier_access) = tier_access {
            store_context.build_tier_access = tier_access;
        }
        if let Some(cancellation) = cancellation {
            store_context.cancellation = cancellation;
        }
        Self::build_filtered(project, config, None, store_context, progress)
    }

    fn build_filtered(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        requested_languages: Option<&BTreeSet<Language>>,
        store_context: crate::analyzer::AnalyzerStoreContext,
        progress: Option<BuildProgress>,
    ) -> Result<Self, StoreError> {
        if store_context.read_only_view {
            return Err(StoreError::read_only_workspace());
        }
        super::generated_paths::refresh_project(project.as_ref());
        let project = super::project_read_facade::with_project_read_slot(project);
        let _scope = profiling::scope("WorkspaceAnalyzer::build");
        let config = project_configured_config(config, project.as_ref())?;
        // A fresh abort per fan-out. The caller's context may outlive this
        // build and go on to serve lazy per-language delegate builds, and those
        // must not inherit a flag this build set. Keep the caller's shared
        // file-cache slot so eager and lazy delegates use the same regions.
        let mut store_context = crate::analyzer::AnalyzerStoreContext {
            build_abort: Arc::new(crate::analyzer::BuildAbort::default()),
            ..store_context
        };
        // Persisted workspaces share parsed blobs, so serialize the complete
        // reconciliation, not just the first population. Otherwise concurrent
        // worktrees all snapshot the same missing set and each creates a full
        // analyzer pool before any of them can publish reusable results.
        //
        // Declare the lock after the store context so unwinding drops it before
        // the context joins any GC task that is waiting for this same lock.
        let build_lock = if let Some(db_path) = store_context.store.db_path() {
            profiling::note("workspace.store=persistent");
            let _scope = profiling::scope("WorkspaceAnalyzer::build_lock_wait");
            // Under the build's own cancellation: a request that runs out of
            // budget while another builder or a collection holds this lock
            // gets an error naming the lock, instead of a thread parked past
            // the deadline and a bare budget message (issue #3170). A build
            // with no request behind it carries a token that is never
            // cancelled and so waits as long as it takes.
            Some(
                brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock::acquire_cancellable_typed(
                    db_path,
                    &format!("building the analyzer for {}", project.root().display()),
                    &store_context.cancellation,
                )?,
            )
        } else {
            profiling::note("workspace.store=ephemeral");
            None
        };
        let mut delegates = BTreeMap::new();
        let project_languages = project.analyzer_languages();
        let selected_languages: Vec<_> = match requested_languages {
            Some(requested) if !requested.is_empty() => project_languages
                .into_iter()
                .filter(|language| requested.contains(language))
                .collect(),
            _ => project_languages.into_iter().collect(),
        };
        #[cfg(any(test, feature = "test-support"))]
        let startup_oid_batches = store_context
            .liveness
            .as_ref()
            .map(|liveness| liveness.startup_oid_batch_counter());
        // Capture one immutable listing and one startup identity projection
        // before the language fan-out. The snapshot is consumed by delegate
        // construction and cleared before the retained build context is made,
        // so watcher-driven updates never serve stale startup state.
        let membership = super::tree_sitter_analyzer::GenerationWorkspaceMembership::capture(
            project.as_ref(),
            store_context.store.retention_budget(),
        );
        if let (Some(blobs), Ok(listing)) = (&store_context.revision_blobs, membership.listing())
            && blobs.is_complete_tree()
        {
            assert!(
                listing
                    .files()
                    .iter()
                    .all(|file| blobs.oid_for(file).is_some()),
                "revision blob identities must cover every listed file"
            );
        }
        store_context.workspace_snapshot = membership.listing().ok().map(|listing| {
            WorkspaceBuildSnapshot::from_listing_with_revisions(
                project.as_ref(),
                store_context.liveness.as_deref(),
                &selected_languages,
                listing.clone(),
                store_context.revision_blobs.as_deref(),
            )
        });
        store_context.workspace_listing_complete = membership.listing().is_ok();
        store_context.membership = Some(membership);

        // One build thread per language: a single language with one pathological
        // file (a vendored million-line generated parser.c, say) otherwise
        // serializes ahead of every other language's build and dominates cold
        // start (issue #1309). Store writes stay safe because every language
        // shares the store's single writer connection behind its mutex.
        //
        // A worker panic is caught rather than unwound through the join, for two
        // reasons (issue #2359). `std::thread::scope` joins every spawned thread
        // before it returns, so unwinding out of the first join still waits for
        // the slowest sibling; catching lets the worker set the shared abort
        // first, which is what makes the siblings stop instead of running to
        // completion. And joining every handle before re-raising makes the
        // choice of which panic wins deterministic -- the first language in
        // selection order -- rather than whichever thread the join order
        // happened to reach while another was still running. The payload is
        // re-raised verbatim, so the original message and location survive.
        let context = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
        let mut panics: Vec<Box<dyn std::any::Any + Send>> = Vec::new();
        let built: Vec<(Language, Result<AnalyzerDelegate, StoreError>)> =
            std::thread::scope(|scope| {
                let handles: Vec<_> = selected_languages
                    .into_iter()
                    .filter(|language| *language != Language::None)
                    .map(|language| {
                        let project = Arc::clone(&project);
                        let cfg = config.clone();
                        let store_context = store_context.clone();
                        let progress = progress.as_ref().map(Arc::clone);
                        let context = context.clone();
                        let handle = std::thread::Builder::new()
                            .name(format!("bifrost-build-{language:?}"))
                            .spawn_scoped(scope, move || {
                                let abort = Arc::clone(&store_context.build_abort);
                                let built = std::panic::catch_unwind(AssertUnwindSafe(|| {
                                    context.run(|| {
                                        build_language_delegate(
                                            language,
                                            project,
                                            cfg,
                                            store_context,
                                            progress,
                                        )
                                    })
                                }));
                                if built.is_err() {
                                    abort.abort();
                                }
                                built
                            })
                            .expect("failed to spawn language build thread");
                        (language, handle)
                    })
                    .collect();
                handles
                    .into_iter()
                    .filter_map(|(language, handle)| {
                        match handle
                            .join()
                            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                        {
                            Ok(result) => Some((language, result)),
                            Err(payload) => {
                                panics.push(payload);
                                None
                            }
                        }
                    })
                    .collect()
            });
        if let Some(payload) = panics.into_iter().next() {
            std::panic::resume_unwind(payload);
        }
        for (language, delegate) in built {
            delegates.insert(language, delegate?);
        }

        store_context.workspace_snapshot = None;

        // Under the elected builder's lock, refresh all tables outside the
        // blob-count tolerance, otherwise only non-empty stale tables.
        // SQLite's dry-run optimize can take a write transaction even when
        // nothing is stale.
        if build_lock.is_some()
            && brokk_bifrost_core::cache_gc::planner_statistics_enabled()
            && let Some(evidence) = store_context.store.refresh_planner_statistics_if_stale()?
        {
            profiling::note_with(|| {
                format!(
                    "workspace.planner_statistics refreshed: {:.1} ms, {} sqlite_stat1 rows, tables {:?}",
                    evidence.elapsed.as_secs_f64() * 1000.0,
                    evidence.stat1_rows,
                    evidence.analyzed_tables
                )
            });
        }

        let fenced_publication = store_context
            .store
            .building_candidate_fence_id(&store_context.workspace_id)
            .is_some();
        let build_context = WorkspaceBuildContext::new(
            Arc::clone(&project),
            config,
            store_context,
            requested_languages.cloned(),
        );
        #[cfg(any(test, feature = "test-support"))]
        let build_context =
            build_context.with_startup_oid_batch_counter_for_test(startup_oid_batches);
        let build_context = Arc::new(build_context);

        let workspace = if delegates.is_empty() {
            Self::Empty(EmptyAnalyzer::new_for_workspace(build_context))
        } else {
            Self::Multi(Box::new(MultiAnalyzer::new_for_workspace(
                delegates,
                build_context,
            )))
        };
        drop(build_lock);
        if let Some(error) = workspace.source_publication_error() {
            if fenced_publication || error.is_busy() {
                return Err(error.clone());
            }
            // A directly constructed workspace can represent content refusal
            // alongside explicit models. It has no predecessor to replace.
            return Ok(workspace);
        }
        workspace.reconcile_workspace_build_context(None, |_, _| {})?;
        Ok(workspace)
    }

    pub fn analyzer(&self) -> &dyn IAnalyzer {
        match self {
            Self::Empty(analyzer) => analyzer,
            Self::Multi(analyzer) => analyzer.as_ref(),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn clear_retained_file_states_for_test(&mut self, language: crate::analyzer::Language) {
        let Self::Multi(analyzer) = self else {
            panic!("workspace has no language delegates")
        };
        analyzer
            .delegates_mut()
            .get_mut(&language)
            .expect("language delegate")
            .clear_retained_file_states_for_test();
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn python_runtime_recovery_pending_for_test(&self) -> bool {
        self.analyzer().snapshot_caches().is_some_and(|caches| {
            caches
                .semantic_models()
                .pending_runtime_recovery()
                .is_some()
        })
    }

    /// Verify a recorded derivation through its language owner. Acquisition
    /// remains in the caller's strict scope; only canonical output is quiet.
    pub(crate) fn replay_derivation_for_verification(
        &self,
        kind: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId,
        question: &brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationQuestion,
    ) -> crate::analyzer::derivation_host::VerifiedReplay {
        use crate::analyzer::derivation_host::{ReplayMissing, ReplayResult, VerifiedReplay};
        if kind.0 == "derivation:jvm_external_provider_inventory:v1" {
            return VerifiedReplay::Answer(match (self.store(), question.name.as_deref()) {
                (Some(store), Some(provider)) => {
                    match store.jvm_external_provider_inventory_digest(provider) {
                        Ok(digest) => ReplayResult::Identity(
                            brokk_bifrost_semantic::analyzer::semantic::derivation::OutputIdentity(
                                brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest::from_array(digest),
                            ),
                        ),
                        Err(_) => ReplayResult::Missing(ReplayMissing::NoRecipe),
                    }
                }
                _ => ReplayResult::Missing(ReplayMissing::NoRecipe),
            });
        }
        let Some(language) = question.language.as_ref() else {
            return VerifiedReplay::Answer(ReplayResult::Missing(ReplayMissing::NoRecipe));
        };
        let analyzer: &dyn IAnalyzer = match self {
            Self::Multi(multi) => match multi.delegates().get(language).map(|d| d.analyzer()) {
                Some(analyzer) => analyzer,
                None => {
                    return VerifiedReplay::Answer(ReplayResult::Missing(ReplayMissing::NoRecipe));
                }
            },
            Self::Empty(_) => {
                return VerifiedReplay::Answer(ReplayResult::Missing(ReplayMissing::NoRecipe));
            }
        };
        match analyzer.derivations() {
            Some(derivations) => derivations.replay_for_verification(analyzer, kind, question),
            None => VerifiedReplay::Answer(ReplayResult::Missing(ReplayMissing::NoRecipe)),
        }
    }

    pub(crate) fn activation_catalog_owner(
        &self,
    ) -> Option<
        &std::sync::Mutex<Option<crate::analyzer::packs_document::WorkspaceActivationCatalog>>,
    > {
        let context = match self {
            Self::Empty(analyzer) => analyzer.build_context.as_deref(),
            Self::Multi(analyzer) => analyzer.build_context(),
        };
        context.map(|context| context.activation_catalog.as_ref())
    }

    /// The [`AnalyzerConfig`] this workspace was built from, or `None` for a
    /// workspace assembled without a build context -- an empty analyzer, or one
    /// composed directly from delegates -- which was never built from a
    /// configuration and behaves as the defaults describe.
    ///
    /// A caller that must analyze a *second* snapshot the way this one was
    /// analyzed (the base revision of a `--diff-base` run) reads the
    /// configuration here instead of choosing one of its own, so both snapshots
    /// discover dependencies, dispatch, and per-language behavior identically
    /// and the facts they publish are comparable.
    pub fn config(&self) -> Option<&AnalyzerConfig> {
        let build_context = match self {
            Self::Empty(analyzer) => analyzer.build_context.as_deref(),
            Self::Multi(analyzer) => analyzer.build_context(),
        };
        build_context.map(WorkspaceBuildContext::config)
    }

    /// Project view used by a second build, or the analyzer's project when
    /// this workspace was assembled without a build context.
    pub fn rebuild_project(&self) -> &dyn Project {
        let context = match self {
            Self::Empty(analyzer) => analyzer.build_context.as_deref(),
            Self::Multi(analyzer) => analyzer.build_context(),
        };
        context.map_or_else(
            || self.analyzer().project(),
            |context| context.project().as_ref(),
        )
    }

    /// Build a second workspace over this one's project, languages and store,
    /// analyzed under `config`.
    ///
    /// A host session analyzes its project under the configuration its own
    /// tools need. A caller that must answer under another configuration --
    /// policy evaluation, which uses one configuration whatever the host --
    /// builds this instead of a workspace of its own over the root, so it sees
    /// the same files and overlays the session sees and reads the facts the
    /// session already parsed. The second workspace reconciles its own
    /// projection and never changes the session's.
    pub fn rebuild_with_config(&self, config: AnalyzerConfig) -> Result<Self, StoreError> {
        let build_context = match self {
            Self::Empty(analyzer) => analyzer.build_context.as_deref(),
            Self::Multi(analyzer) => analyzer.build_context(),
        }
        .ok_or_else(|| {
            StoreError::new(
                "a workspace assembled without a build context has no project, languages or \
                 store to build again",
            )
        })?;
        if build_context.store_context().read_only_view {
            return Err(StoreError::read_only_workspace());
        }
        let project = Arc::clone(build_context.project());
        let store_context = build_context
            .store_context()
            .for_second_build(project.as_ref());
        Self::build_filtered(
            project,
            config,
            build_context.requested_languages(),
            store_context,
            None,
        )
    }

    /// Build a policy workspace in its own isolated projection.
    pub fn rebuild_with_config_read_only(
        &self,
        config: AnalyzerConfig,
    ) -> Result<Self, StoreError> {
        let context = match self {
            Self::Empty(analyzer) => analyzer.build_context.as_deref(),
            Self::Multi(analyzer) => analyzer.build_context(),
        }
        .ok_or_else(|| StoreError::new("a workspace without a build context cannot be rebuilt"))?;
        let project = Arc::clone(context.project());
        let mut store_context = context
            .store_context()
            .for_read_only_second_build(project.as_ref());
        if let Self::Multi(analyzer) = self {
            store_context.revision_blobs = analyzer.pinned_revision_blobs().map(Arc::new);
        }
        Self::build_filtered(
            project,
            config,
            context.requested_languages(),
            store_context,
            None,
        )
    }

    #[doc(hidden)]
    pub fn require_matching_root_epochs(&self) -> Result<(), StoreError> {
        if let Self::Multi(analyzer) = self {
            for delegate in analyzer.delegates().values() {
                delegate.require_matching_build_epochs()?;
            }
        }
        Ok(())
    }

    /// Rebuild the existing durable root after an externally completed epoch
    /// cutover. Speculative epoch replacement is handled separately (#15510).
    #[doc(hidden)]
    pub fn rebuild_current_root(&self) -> Result<Self, StoreError> {
        let _generation = self.enter_generation();
        let Self::Multi(analyzer) = self else {
            return Err(StoreError::new("workspace has no live root delegates"));
        };
        let context = analyzer
            .build_context()
            .ok_or_else(|| StoreError::new("workspace has no build context"))?;
        self.require_matching_root_epochs()?;
        let project = Arc::clone(context.project());
        Self::build_filtered(
            project,
            context.config().clone(),
            context.requested_languages(),
            context.store_context().for_root_rebuild(),
            None,
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn startup_oid_batch_count_for_test(&self) -> usize {
        match self {
            Self::Empty(analyzer) => analyzer
                .build_context
                .as_deref()
                .map_or(0, WorkspaceBuildContext::startup_oid_batch_count_for_test),
            Self::Multi(analyzer) => analyzer
                .build_context()
                .map_or(0, WorkspaceBuildContext::startup_oid_batch_count_for_test),
        }
    }

    /// The on-disk path of the analyzer store this workspace persists to, or
    /// `None` when the store has no persistent workspace identity, which now
    /// means exactly one thing: this was an ephemeral build. A persisted build
    /// over a project with no [`Project::persistence_root`] fails rather than
    /// degrading, so a workspace from a persisted build always reports a path.
    /// `None` does not mean the store has no file. An ephemeral store is a
    /// delete-on-drop temporary database rather than `:memory:`, so the reader
    /// pool can share it; what it lacks is an identity that outlives the build.
    ///
    /// This reports what the build actually produced, not what the caller
    /// requested, so hosts that must surface their persistence decision as
    /// evidence (the extension workspace description) can read it here instead
    /// of re-deriving the cache location and guessing.
    pub fn persisted_store_path(&self) -> Option<std::path::PathBuf> {
        let build_context = match self {
            Self::Empty(analyzer) => analyzer.build_context.as_deref(),
            Self::Multi(analyzer) => analyzer.build_context(),
        };
        build_context
            .and_then(WorkspaceBuildContext::store_db_path)
            .map(std::path::Path::to_path_buf)
    }

    /// Pin every revision this workspace's analyzers currently select against
    /// cache collection, until the returned pins drop (#13570). Empty for a
    /// workspace with no store.
    ///
    /// The `update_paths` fence takes this before it publishes the next
    /// revision, so a request still reading the old analyzer keeps its
    /// revisions until the next fence.
    pub fn pin_selected_revisions(
        &self,
    ) -> Result<Vec<crate::analyzer::store::RevisionPin>, brokk_bifrost_store_api::error::StoreError>
    {
        let Some(store) = self.store() else {
            return Ok(Vec::new());
        };
        let selections = match self {
            Self::Empty(_) => Vec::new(),
            Self::Multi(analyzer) => analyzer.delegate_selected_snapshots(),
        };
        selections
            .iter()
            .map(|snapshots| store.pin_revisions(snapshots))
            .collect()
    }

    /// Lease and generation-fence one installation of this snapshot.
    #[doc(hidden)]
    pub fn pin_selected_revisions_for_install(
        &self,
    ) -> Result<Vec<crate::analyzer::store::RevisionPin>, brokk_bifrost_store_api::error::StoreError>
    {
        let (Self::Multi(analyzer), Some(store)) = (self, self.store()) else {
            return Ok(Vec::new());
        };
        use brokk_bifrost_resolution_api::store_declaration_api::AnalyzerStoreDeclarationIndexApi;
        let selections = analyzer.delegate_selected_snapshots();
        let snapshots = selections
            .iter()
            .flat_map(|selection| selection.values())
            .collect::<Vec<_>>();
        Ok(vec![
            AnalyzerStoreDeclarationIndexApi::pin_current_revision_selection(
                store.as_ref(),
                &snapshots,
            )?,
        ])
    }

    /// An incremental candidate that could not persist source facts cannot
    /// replace its predecessor or acknowledge the changed paths.
    #[doc(hidden)]
    pub fn source_publication_error(&self) -> Option<&brokk_bifrost_store_api::error::StoreError> {
        let analyzer = match self {
            Self::Empty(analyzer) => return analyzer.update_error.as_ref(),
            Self::Multi(analyzer) => analyzer,
        };
        analyzer.source_publication_error()
    }

    /// Check the expected languages from the generation's admitted listing
    /// independently of the delegates that returned fact indexes.
    #[doc(hidden)]
    pub fn require_expected_source_roster(&self) -> Result<(), StoreError> {
        let context = match self {
            Self::Multi(analyzer) => analyzer.build_context(),
            Self::Empty(analyzer) => analyzer.build_context.as_deref(),
        };
        let Some(context) = context else {
            return Ok(());
        };
        let membership = self.analyzer().generation_membership();
        let listing = membership
            .listing()
            .map_err(|_| membership.listing_failure())?;
        let expected = context.allowed_languages_for_files(listing.files().iter());
        let indexed: BTreeSet<_> = self
            .analyzer()
            .workspace_fact_indexes()
            .into_iter()
            .map(|index| index.fact_index_language())
            .collect();
        if !expected.is_subset(&indexed) {
            return Err(StoreError::new(format!(
                "missing workspace fact indexes for {:?}",
                expected.difference(&indexed).collect::<Vec<_>>(),
            )));
        }
        Ok(())
    }

    /// The analyzer store this workspace reads from and publishes to.
    ///
    /// `None` for a workspace assembled without a build context, which has no
    /// store at all. A caller that derives something of its own from this
    /// workspace -- a policy evaluation unit, which is keyed by the content it
    /// read -- publishes it here, into the same content-addressed database the
    /// analyzer's own facts live in, and reads it back on a later run through
    /// [`Self::persisted_store_path`], which is what says whether "a later
    /// run" can exist at all.
    pub fn store(&self) -> Option<&Arc<crate::analyzer::store::AnalyzerStore>> {
        let build_context = match self {
            Self::Empty(analyzer) => analyzer.build_context.as_deref(),
            Self::Multi(analyzer) => analyzer.build_context(),
        };
        build_context.map(WorkspaceBuildContext::store)
    }

    /// Whether this workspace can publish new semantic IR. A hosted resident
    /// read and a policy read-only second build must never write SQLite; they
    /// verify completeness and fail closed instead.
    fn semantic_ir_cannot_write(&self) -> bool {
        if self.store().is_none() {
            return true;
        }
        if brokk_bifrost_core::hosted_resident::enabled() {
            return true;
        }
        match self {
            Self::Empty(_) => true,
            Self::Multi(analyzer) => analyzer
                .build_context()
                .is_some_and(|context| context.store_context().read_only_view),
        }
    }

    /// Ensure resolution publications before opening resolution readers.
    #[doc(hidden)]
    pub fn ensure_resolution_for_languages(
        &self,
        languages: &[Language],
        build_cancellation: &crate::CancellationToken,
        wait_cancellation: &crate::CancellationToken,
    ) -> Result<super::resolution_backfill::ResolutionEnsureOutcome, StoreError> {
        if self.store().is_none()
            && let Self::Multi(analyzer) = self
        {
            return analyzer.ensure_storeless_resolution(
                languages,
                build_cancellation,
                wait_cancellation,
            );
        }
        let can_write = self.resolution_can_write();

        if !can_write {
            if let Self::Multi(analyzer) = self
                && let Some(owner) = &analyzer.preparation_owner
            {
                use super::resolution_backfill::ResolutionEnsureOutcome as Outcome;
                let Some(owner) = owner.upgrade() else {
                    return Ok(Outcome::StillPreparing {
                        completed: 0,
                        total: 1,
                    });
                };
                if !owner.has_same_selected_revisions(self) {
                    return Ok(Outcome::StillPreparing {
                        completed: 0,
                        total: 1,
                    });
                }
                let result = owner.ensure_resolution_for_languages(
                    languages,
                    build_cancellation,
                    wait_cancellation,
                )?;
                if !matches!(result, Outcome::Ready(_)) {
                    return Ok(result);
                }
                if !owner.has_same_selected_revisions(self) {
                    return Ok(Outcome::StillPreparing {
                        completed: 0,
                        total: 1,
                    });
                }
                if build_cancellation.is_cancelled() || wait_cancellation.is_cancelled() {
                    return Ok(Outcome::Cancelled);
                }
                if let Self::Multi(owner_analyzer) = owner.as_ref() {
                    // A request pin is cloned from this exact preparation
                    // owner. Pair only delegates included in the ensure above;
                    // another analyzer at the same revision proves nothing.
                    for (language, delegate) in analyzer.delegates() {
                        if languages.contains(language)
                            && let Some(owner_delegate) = owner_analyzer.delegates().get(language)
                        {
                            delegate.inherit_owner_preparation(owner_delegate);
                        }
                    }
                }
            }
            let result = super::resolution_backfill::verify_resolution_for_languages(
                self,
                languages,
                build_cancellation,
                wait_cancellation,
            )?;
            if build_cancellation.is_cancelled() || wait_cancellation.is_cancelled() {
                return Ok(super::resolution_backfill::ResolutionEnsureOutcome::Cancelled);
            }
            return Ok(result);
        }
        super::resolution_backfill::ensure_resolution_for_languages(
            self,
            languages,
            build_cancellation,
            wait_cancellation,
        )
    }

    fn resolution_can_write(&self) -> bool {
        match self {
            Self::Empty(_) => false,
            Self::Multi(analyzer) => analyzer
                .build_context()
                .is_some_and(|context| context.store_context().can_write_resolution()),
        }
    }

    /// Install resolution during writable hosted activation.
    #[doc(hidden)]
    pub fn ensure_resolution_for_languages_writable(
        &self,
        languages: &[Language],
        build_cancellation: &crate::CancellationToken,
        wait_cancellation: &crate::CancellationToken,
    ) -> Result<super::resolution_backfill::ResolutionEnsureOutcome, StoreError> {
        if self.store().is_none()
            && let Self::Multi(analyzer) = self
        {
            return analyzer.ensure_storeless_resolution(
                languages,
                build_cancellation,
                wait_cancellation,
            );
        }
        let read_only = match self {
            Self::Empty(_) => true,
            Self::Multi(analyzer) => analyzer.build_context().is_some_and(|context| {
                context.store_context().read_only_view
                    && !context.store_context().allow_pinned_resolution_backfill
            }),
        };
        if read_only {
            return super::resolution_backfill::verify_resolution_for_languages(
                self,
                languages,
                build_cancellation,
                wait_cancellation,
            );
        }
        super::resolution_backfill::ensure_resolution_for_languages(
            self,
            languages,
            build_cancellation,
            wait_cancellation,
        )
    }

    /// Ensure persisted semantic IR for every analyzed file in `languages`.
    ///
    /// Lowering runs outside `AnalyzerCacheBuildLock` on the dedicated parse
    /// pool; each publish batch takes the lock and releases it before the next
    /// batch, and a publish briefly takes it once more to refresh planner
    /// statistics. `build_cancellation` drives lowering and SQLite commits;
    /// `wait_cancellation` is the caller's deadline. When the deadline expires
    /// first this returns `SemanticIrEnsureOutcome::StillPreparing` while the
    /// background ensure keeps running and commits durably.
    ///
    /// Callers must await this before pinning a read snapshot or minting a
    /// reader binding. A caller that cannot write (read-only store or hosted
    /// resident read) gets `SemanticIrEnsureOutcome::NotPrepared` when any
    /// evaluated file lacks an active-epoch head, so it fails closed instead of
    /// evaluating without rows.
    #[doc(hidden)]
    pub fn ensure_semantic_ir_for_languages(
        &self,
        languages: &[Language],
        build_cancellation: &crate::CancellationToken,
        wait_cancellation: &crate::CancellationToken,
    ) -> Result<super::semantic_ir_backfill::SemanticIrEnsureOutcome, StoreError> {
        if self.semantic_ir_cannot_write() {
            use super::semantic_ir_backfill::SemanticIrEnsureOutcome as Outcome;
            if let Self::Multi(analyzer) = self
                && let Some(owner) = &analyzer.preparation_owner
            {
                let Some(owner) = owner.upgrade() else {
                    return Ok(Outcome::StillPreparing {
                        completed: 0,
                        total: 1,
                    });
                };
                if !owner.has_same_selected_revisions(self) {
                    return Ok(Outcome::StillPreparing {
                        completed: 0,
                        total: 1,
                    });
                }
                let result = owner.ensure_semantic_ir_for_languages(
                    languages,
                    build_cancellation,
                    wait_cancellation,
                )?;
                if !matches!(result, Outcome::Ready(_)) {
                    return Ok(result);
                }
                if !owner.has_same_selected_revisions(self) {
                    return Ok(Outcome::StillPreparing {
                        completed: 0,
                        total: 1,
                    });
                }
                if build_cancellation.is_cancelled() || wait_cancellation.is_cancelled() {
                    return Ok(Outcome::Cancelled);
                }
            }
            let result =
                super::semantic_ir_backfill::verify_semantic_ir_for_languages(self, languages)?;
            if build_cancellation.is_cancelled() || wait_cancellation.is_cancelled() {
                return Ok(Outcome::Cancelled);
            }
            return Ok(result);
        }
        super::semantic_ir_backfill::ensure_semantic_ir_for_languages(
            self,
            languages,
            build_cancellation,
            wait_cancellation,
        )
    }

    /// The build-phase writable arm of
    /// [`Self::ensure_semantic_ir_for_languages`], for a host that installs
    /// semantic IR before it begins serving reads (a hosted-resident
    /// activation). The public method refuses to write in hosted mode.
    #[doc(hidden)]
    pub fn ensure_semantic_ir_for_languages_writable(
        &self,
        languages: &[Language],
        build_cancellation: &crate::CancellationToken,
        wait_cancellation: &crate::CancellationToken,
    ) -> Result<super::semantic_ir_backfill::SemanticIrEnsureOutcome, StoreError> {
        if self.store().is_none() {
            super::semantic_ir_backfill::mark_storeless_language_delegates(self, languages);
            return Ok(super::semantic_ir_backfill::SemanticIrEnsureOutcome::Ready(
                super::semantic_ir_backfill::SemanticIrEnsureReport::default(),
            ));
        }
        let read_only = match self {
            Self::Empty(_) => true,
            Self::Multi(analyzer) => analyzer
                .build_context()
                .is_some_and(|context| context.store_context().read_only_view),
        };
        if read_only {
            return super::semantic_ir_backfill::verify_semantic_ir_for_languages(self, languages);
        }
        super::semantic_ir_backfill::ensure_semantic_ir_for_languages(
            self,
            languages,
            build_cancellation,
            wait_cancellation,
        )
    }

    /// The size of the index this workspace reads, per storage language, over
    /// every language delegate's selected snapshot. `None` for a workspace
    /// with no store, whose index cannot be measured.
    pub fn index_counts(
        &self,
    ) -> Result<Option<Vec<crate::analyzer::store::IndexedLanguageCounts>>, StoreError> {
        let Some(store) = self.store() else {
            return Ok(None);
        };
        let mut selected = brokk_bifrost_store_api::snapshot::WorkspaceSnapshots::default();
        if let Self::Multi(analyzer) = self {
            for selection in analyzer.delegate_selected_snapshots() {
                for (lang, snapshot) in selection.iter() {
                    selected.insert(lang.clone(), snapshot.clone());
                }
            }
        }
        store.workspace_index_counts(&selected).map(Some)
    }

    /// Arm a crash-safe store candidate fence for this workspace's store and
    /// currently published language snapshots (#15006).
    #[doc(hidden)]
    pub fn begin_pending_candidate_fence(
        &self,
    ) -> brokk_bifrost_store_api::error::Result<Option<Box<dyn PendingCandidateFence>>> {
        let build_context = match self {
            Self::Empty(analyzer) => analyzer.build_context.as_deref(),
            Self::Multi(analyzer) => analyzer.build_context(),
        };
        let Some(build_context) = build_context else {
            return Ok(None);
        };
        if build_context.store_context().read_only_view {
            return Err(StoreError::read_only_workspace());
        }
        let mut published = brokk_bifrost_store_api::snapshot::WorkspaceSnapshots::default();
        if let Self::Multi(analyzer) = self {
            for delegate in analyzer.delegates().values() {
                if let Some(selected) = delegate.analyzer().selected_workspace_snapshots_for_reads()
                {
                    for (lang, snap) in selected.iter() {
                        published.insert(lang.clone(), snap.clone());
                    }
                }
            }
        }
        Arc::clone(build_context.store())
            .begin_pending_candidate_fence_boxed(
                &build_context.store_context().workspace_id,
                &published,
            )
            .map(Some)
    }

    /// Verify the installed snapshot is still the store's public source head.
    #[doc(hidden)]
    pub fn require_current_source_heads(&self) -> Result<(), StoreError> {
        let Self::Multi(analyzer) = self else {
            return Ok(());
        };
        let Some(context) = analyzer.build_context() else {
            return Ok(());
        };
        let selections = analyzer.delegate_selected_snapshots();
        let languages = selections
            .iter()
            .flat_map(|selection| selection.keys().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let public = context.store().workspace_snapshots_for_current_languages(
            &context.store_context().workspace_id,
            &languages,
        )?;
        if selections
            .iter()
            .flat_map(|selection| selection.iter())
            .any(|(lang, pinned)| public.get(lang) != Some(pinned))
        {
            return Err(StoreError::stale_generation(
                "the installed source is no longer the public head",
            ));
        }
        Ok(())
    }

    /// Fence a durable root after a compatible generation was moved by another
    /// writer. The opening transaction compares these newly observed heads.
    #[doc(hidden)]
    pub fn begin_current_root_fence(
        &self,
    ) -> Result<Option<Box<dyn PendingCandidateFence>>, StoreError> {
        let Self::Multi(analyzer) = self else {
            return self.begin_pending_candidate_fence();
        };
        let Some(context) = analyzer.build_context() else {
            return Ok(None);
        };
        if context.store_context().read_only_view {
            return Err(StoreError::read_only_workspace());
        }
        for delegate in analyzer.delegates().values() {
            delegate.require_matching_build_epochs()?;
        }
        let languages = analyzer
            .delegate_selected_snapshots()
            .iter()
            .flat_map(|selection| selection.keys().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let root = &context.store_context().workspace_id;
        let published = context
            .store()
            .workspace_snapshots_for_current_languages(root, &languages)?;
        Arc::clone(context.store())
            .begin_pending_candidate_fence_boxed(root, &published)
            .map(Some)
    }

    /// Resolve one current disk-backed semantic artifact to the durable blob
    /// identity used by analyzer-store derived rows.
    ///
    /// The source snapshot is captured once and checked against `key` before
    /// hashing. Overlay artifacts deliberately return `None`: their ephemeral
    /// revision must never be attached to, or later replayed from, a disk blob
    /// row that happens to have the same workspace path.
    pub fn semantic_artifact_store_attachment(
        &self,
        key: &crate::analyzer::semantic::SemanticArtifactKey,
    ) -> Result<
        Option<crate::analyzer::store::class_set_summaries::ClassSetSummaryAttachment>,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        if !matches!(
            key.revision(),
            crate::analyzer::semantic::SourceRevision::Disk { .. }
        ) {
            return Ok(None);
        }
        let root = self.analyzer().project().root();
        if key.mount() != crate::analyzer::semantic::WorkspaceMountId::from_root(root) {
            return Ok(None);
        }
        let file = crate::analyzer::ProjectFile::new(root.to_path_buf(), key.path().as_path());
        let Some(storage_language_key) = self.semantic_artifact_storage_language_key(key) else {
            return Ok(None);
        };
        let Some(snapshot) = self
            .current_program_semantics_artifact_source(&file, usize::MAX)?
            .held_or_refused()?
        else {
            return Ok(None);
        };
        if snapshot.key() != key {
            return Ok(None);
        }
        let blob_oid = git2::Oid::hash_object(git2::ObjectType::Blob, snapshot.source().as_bytes())
            .map_err(|error| {
                crate::analyzer::semantic::SemanticProviderError::internal(format!(
                    "failed to derive analyzer-store blob identity for {}: {error}",
                    key.path()
                ))
            })?;
        Ok(Some(
            crate::analyzer::store::class_set_summaries::ClassSetSummaryAttachment {
                rel_path: key.path().as_str().to_owned(),
                blob_oid: blob_oid.to_string(),
                // The attachment names the served bytes' OID and variant.
                // When no complete blob row exists for that key (for example,
                // overlay bytes never persisted), the product is stored unattached.
                parse_variant: self
                    .analyzer()
                    .selected_parse_variant(&file)
                    .ok_or_else(|| {
                        crate::analyzer::semantic::SemanticProviderError::internal(
                            "selected parse variant unreadable",
                        )
                    })?,
                storage_language_key,
                language: key.language().language(),
            },
        ))
    }

    /// Return the exact storage namespace selected by the same per-file
    /// semantic provider that owns `key`. This is a path/adapter identity
    /// lookup only; callers that need a current disk owner still use
    /// [`Self::semantic_artifact_store_attachment`] to bind the key to a
    /// verified source snapshot and blob identity.
    pub fn semantic_artifact_storage_language_key(
        &self,
        key: &crate::analyzer::semantic::SemanticArtifactKey,
    ) -> Option<crate::analyzer::semantic::StorageLanguageKey> {
        let root = self.analyzer().project().root();
        if key.mount() != crate::analyzer::semantic::WorkspaceMountId::from_root(root) {
            return None;
        }
        let file = crate::analyzer::ProjectFile::new(root.to_path_buf(), key.path().as_path());
        let activation =
            crate::analyzer::semantic_model::SemanticModelInput::capture(self.analyzer());
        let (delegate, provider) = self.program_semantics_provider_context_for_file(&file)?;
        let _scope =
            crate::analyzer::AnalyzerQueryScope::with_semantic_model_input(delegate, activation);
        provider.storage_language_key_for_file(&file)
    }

    /// Number of files in the project, i.e. an upper bound on the distinct
    /// files any demand-cached analysis can materialize.
    ///
    /// A whole-workspace analysis such as a policy compile legitimately touches
    /// every relevant file once; the content-keyed materialization cache makes
    /// that cost proportional to distinct files, never more than this count. A
    /// caller can therefore size a materialization budget to this value instead
    /// of a fixed per-query cap that a large corpus would exceed by construction.
    /// Returns `0` when the file listing is unavailable, which callers fold into
    /// their existing lower bound with `max`.
    pub fn project_file_count(&self) -> usize {
        self.analyzer()
            .project()
            .all_files_shared()
            .map(|files| files.len())
            .unwrap_or(0)
    }

    /// Count the pinned project listing only to size a work budget. A result
    /// stopped by that budget must be execution dependent, rather than reuse
    /// this count as an answer dependency.
    pub fn budget_sizing_project_file_count(&self) -> usize {
        if let Some(listing) = crate::analyzer::i_analyzer::current_outer_request()
            .and_then(|request| request.manual_listing())
        {
            return listing.files().len();
        }
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            self.analyzer()
                .project()
                .all_files_shared()
                .map(|files| files.len())
                .unwrap_or(0)
        })
    }

    /// Bring the persisted per-file Rust usage facts up to date ahead of the
    /// first query that reads them.
    ///
    /// This is the whole of the startup usage warm. It replaced a
    /// workspace-wide index build (issues #1416, #1757, #1758): under usage v2
    /// there is nothing to build, and the warm's only job is to find the live
    /// blobs analysis did not persist rows for and repair them off the request
    /// path. A no-op for workspaces without Rust.
    ///
    /// The per-language `warm_usage_analysis` dispatch beside it is gone. It
    /// had one implementor, the Rust incumbent, and the native engine builds no
    /// whole-workspace index to warm, so the dispatch became twelve calls to an
    /// empty default. The repair below is what still earns the startup thread:
    /// an unpublished live blob is exactly what makes a native graph report
    /// `unavailable_canonical_facts`.
    pub fn warm_rust_usage_facts(&self) {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            for support in Language::ANALYZABLE
                .iter()
                .filter_map(|&language| crate::analyzer::languages::language_support(language))
            {
                support.warm_usage_facts(self.analyzer());
            }
        })
    }

    /// Whether a Rust usage query would wait for a fact catch-up batch.
    ///
    /// Under usage v2 nothing is built, and the only wait a query can inherit
    /// is an above-threshold batch of live blobs whose facts are being
    /// persisted in the background. Answers without blocking behind that batch,
    /// which is the point (#1757). Always true for a workspace with no Rust.
    pub fn rust_usage_facts_ready(&self) -> bool {
        Language::ANALYZABLE
            .iter()
            .filter_map(|&language| crate::analyzer::languages::language_support(language))
            .all(|support| support.usage_facts_ready(self.analyzer()))
    }

    /// Whether the Rust fact catch-up has run for this generation. The
    /// warm-ness question, as distinct from the wait question
    /// [`Self::rust_usage_facts_ready`] answers: a session that never warms and
    /// never queries is ready but not warm.
    pub fn rust_usage_facts_warm(&self) -> bool {
        Language::ANALYZABLE
            .iter()
            .filter_map(|&language| crate::analyzer::languages::language_support(language))
            .all(|support| support.usage_facts_warm(self.analyzer()))
    }

    /// Select the execution-semantics provider for the requested file without
    /// widening the monolithic [`IAnalyzer`] surface.
    pub fn program_semantics_provider_for_file(
        &self,
        file: &crate::analyzer::ProjectFile,
    ) -> Option<&dyn crate::analyzer::semantic::ProgramSemanticsProvider> {
        match self {
            Self::Empty(_) => None,
            Self::Multi(analyzer) => analyzer.program_semantics_provider_for_file(file),
        }
    }

    /// Active lowering identity for policy persistence, in language order.
    /// The caller supplies the model snapshot pinned for this evaluation.
    #[doc(hidden)]
    pub fn policy_lowering_identity(
        &self,
        models: Option<&crate::analyzer::semantic_model::ActiveSemanticModelSnapshot>,
    ) -> crate::analyzer::semantic::ids::StableDigest {
        let mut identities = Vec::new();
        for language in Language::ALL {
            let Some(support) = crate::analyzer::languages::language_support(language) else {
                continue;
            };
            let identity = support
                .policy_lowering_identity(models)
                .expect("registered language must declare a policy lowering identity");
            let type_flow = crate::analyzer::semantic::type_flow::type_flow_adapter(language)
                .map(|adapter| adapter.semantics_version());
            identities.push((language, identity, type_flow));
        }
        policy_lowering_identity_from_adapters(identities)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn selected_receiver_proofs_after_transfer_batch_for_test(
        &self,
        file: &crate::analyzer::ProjectFile,
        questions: &[crate::analyzer::semantic::read_ledger::SelectedReceiverProofQuestion],
        cancellation: &crate::CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<
        Vec<Option<crate::analyzer::semantic::read_ledger::SelectedReceiverProofAnswer>>,
    > {
        self.analyzer()
            .selected_receiver_proofs_after_transfer_batch_for_test(file, questions, cancellation)
    }

    /// Replay a selected source proof without activating a conditional seed.
    #[doc(hidden)]
    pub fn selected_receiver_proof_read(
        &self,
        file: &crate::analyzer::ProjectFile,
        question: &crate::analyzer::semantic::read_ledger::SelectedReceiverProofQuestion,
        cancellation: &crate::CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<
        Option<crate::analyzer::semantic::read_ledger::SelectedReceiverProofAnswer>,
    > {
        self.analyzer()
            .selected_receiver_proof_read(file, question, cancellation)
    }

    /// Read one selected publication through its language provider.
    pub fn stored_semantic_ir_publication_read(
        &self,
        file: &crate::analyzer::ProjectFile,
        subject: [u8; 32],
        source_byte_cap: Option<usize>,
        cancellation: &crate::analyzer::semantic::CancellationToken,
    ) -> Result<
        crate::analyzer::semantic::StoredSemanticIrRead,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        let Some(provider) = self.program_semantics_provider_for_file(file) else {
            self.analyzer().refuse_read_reuse();
            return Ok(crate::analyzer::semantic::StoredSemanticIrRead::Refused);
        };
        provider.stored_semantic_ir_publication_read(file, subject, source_byte_cap, cancellation)
    }

    /// The prepared syntax the analysis walk holds for `file`, for the
    /// host differential. Empty workspaces hold none.
    #[cfg(any(test, feature = "test-support"))]
    pub fn prepared_syntax_for_test(
        &self,
        file: &crate::analyzer::ProjectFile,
    ) -> Option<std::sync::Arc<crate::analyzer::tree_sitter_analyzer::PreparedSyntaxTree>> {
        match self {
            Self::Empty(_) => None,
            Self::Multi(analyzer) => analyzer.prepared_syntax_for_test(file),
        }
    }

    fn program_semantics_provider_context_for_file(
        &self,
        file: &crate::analyzer::ProjectFile,
    ) -> Option<(
        &dyn crate::analyzer::IAnalyzer,
        &dyn crate::analyzer::semantic::ProgramSemanticsProvider,
    )> {
        let Self::Multi(analyzer) = self else {
            return None;
        };
        analyzer.program_semantics_provider_context_for_file(file)
    }

    #[doc(hidden)]
    pub fn current_program_semantics_artifact_source(
        &self,
        file: &crate::analyzer::ProjectFile,
        max_source_bytes: usize,
    ) -> Result<
        SemanticArtifactSourceOutcome<crate::analyzer::semantic::SemanticArtifactSourceSnapshot>,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        let activation =
            crate::analyzer::semantic_model::SemanticModelInput::capture(self.analyzer());
        let Some((delegate, provider)) = self.program_semantics_provider_context_for_file(file)
        else {
            return Ok(SemanticArtifactSourceOutcome::Unavailable);
        };
        let _scope =
            crate::analyzer::AnalyzerQueryScope::with_semantic_model_input(delegate, activation);
        provider.current_artifact_source(file, max_source_bytes)
    }

    /// Load and hold a selected proof's source while its caller uses it.
    /// Parsing and traversal are charged as work separately by the caller.
    /// Each acquisition is conservatively held independently, even when an
    /// overlay shares its backing buffer with a dispatch session. File or key
    /// equality does not imply that two acquisitions share an allocation.
    #[doc(hidden)]
    pub fn held_program_semantics_artifact_source(
        &self,
        file: &ProjectFile,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        SemanticArtifactSourceOutcome<HeldSemanticArtifactSourceSnapshot>,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        let snapshot = match self
            .current_program_semantics_artifact_source(file, request.budget.limits().source_bytes)?
        {
            SemanticArtifactSourceOutcome::Held(snapshot) => snapshot,
            SemanticArtifactSourceOutcome::Refused(exceeded) => {
                request.budget.note_admission_refusal(exceeded);
                return Ok(SemanticArtifactSourceOutcome::Refused(exceeded));
            }
            SemanticArtifactSourceOutcome::Unavailable => {
                return Ok(SemanticArtifactSourceOutcome::Unavailable);
            }
        };
        let snapshot = Arc::new(snapshot);
        // Only an overlay file whose buffer dispatch's session already holds
        // is counted twice; conservative per-acquisition accounting fails closed.
        if let Err(exceeded) = request
            .budget
            .hold_source(&snapshot, snapshot.source().len())
        {
            return Ok(SemanticArtifactSourceOutcome::Refused(exceeded));
        }
        Ok(SemanticArtifactSourceOutcome::Held(
            HeldSemanticArtifactSourceSnapshot { snapshot },
        ))
    }

    /// The public fingerprint of the semantic artifact this workspace would
    /// derive for `file` right now, without materializing it.
    ///
    /// Read-set verification asks exactly this: a unit that consumed an
    /// artifact is reusable only while the head would derive the same one, and
    /// the public fingerprint is the identity that says so without folding the
    /// workspace mount.
    pub(crate) fn current_semantic_artifact_fingerprint(
        &self,
        file: &crate::analyzer::ProjectFile,
        max_source_bytes: usize,
    ) -> Result<
        Option<crate::analyzer::semantic::ids::StableDigest>,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        Ok(
            match self.current_program_semantics_artifact_source(file, max_source_bytes)? {
                SemanticArtifactSourceOutcome::Held(current) => {
                    Some(current.key().public_fingerprint())
                }
                SemanticArtifactSourceOutcome::Refused(_)
                | SemanticArtifactSourceOutcome::Unavailable => None,
            },
        )
    }

    /// Check a retained semantic handle against the complete identity of the
    /// file's current analyzer generation without rematerializing its IR.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn semantic_artifact_key_is_current(
        &self,
        key: &crate::analyzer::semantic::SemanticArtifactKey,
        max_source_bytes: usize,
    ) -> Result<Option<bool>, crate::analyzer::semantic::SemanticProviderError> {
        self.semantic_artifact_key_is_current_with_source_bytes(key, max_source_bytes)
            .map(|current| current.map(|(is_current, _)| is_current))
    }

    /// Check one retained semantic identity and report the exact source bytes
    /// read so callers can enforce an aggregate validation budget.
    pub fn semantic_artifact_key_is_current_with_source_bytes(
        &self,
        key: &crate::analyzer::semantic::SemanticArtifactKey,
        max_source_bytes: usize,
    ) -> Result<Option<(bool, usize)>, crate::analyzer::semantic::SemanticProviderError> {
        let root = self.analyzer().project().root();
        if key.mount() != crate::analyzer::semantic::WorkspaceMountId::from_root(root) {
            return Ok(Some((false, 0)));
        }
        let file = crate::analyzer::ProjectFile::new(root.to_path_buf(), key.path().as_path());
        if self.program_semantics_provider_for_file(&file).is_none() {
            return Ok(Some((false, 0)));
        }
        Ok(
            match self.current_program_semantics_artifact_source(&file, max_source_bytes)? {
                SemanticArtifactSourceOutcome::Held(current) => {
                    Some((current.key() == key, current.source().len()))
                }
                SemanticArtifactSourceOutcome::Refused(_)
                | SemanticArtifactSourceOutcome::Unavailable => None,
            },
        )
    }

    /// File-aware semantic materialization routed through the concrete
    /// language analyzer. Unknown extensions remain explicitly unsupported.
    pub fn materialize_program_semantics(
        &self,
        file: &crate::analyzer::ProjectFile,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        crate::analyzer::semantic::SemanticOutcome<
            Arc<crate::analyzer::semantic::SemanticArtifact>,
        >,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        let activation =
            crate::analyzer::semantic_model::SemanticModelInput::capture(self.analyzer());
        let Some((delegate, provider)) = self.program_semantics_provider_context_for_file(file)
        else {
            return Ok(crate::analyzer::semantic::SemanticOutcome::Unsupported {
                capability: crate::analyzer::semantic::SemanticCapability::Procedures,
                partial: None,
                work: crate::analyzer::semantic::SemanticWork::default(),
            });
        };
        let _scope =
            crate::analyzer::AnalyzerQueryScope::with_semantic_model_input(delegate, activation);
        let result = provider.materialize(file, request);
        // A budget outcome follows a refusal the ledger already recorded, so
        // its dependence carries the budget cause; an error or a cancellation
        // does not.
        let budget_outcome = match &result {
            Err(_) => false,
            Ok(outcome) => {
                matches!(
                    outcome,
                    crate::analyzer::semantic::SemanticOutcome::ExceededBudget { .. }
                ) || outcome.available_value().is_some_and(|artifact| {
                    artifact.procedures().iter().any(|procedure| {
                        procedure.gaps().iter().any(|gap| {
                            gap.kind == crate::analyzer::semantic::SemanticGapKind::ExceededBudget
                        })
                    })
                })
            }
        };
        let cancelled = matches!(
            &result,
            Ok(crate::analyzer::semantic::SemanticOutcome::Cancelled { .. })
        );
        if result.is_err() || cancelled || budget_outcome {
            brokk_bifrost_core::profiling::note_with(|| {
                format!(
                    "policy.units unbounded origin={}:{} cause=budget:semantic_artifact",
                    file!(),
                    line!()
                )
            });
            self.analyzer().mark_execution_dependent();
            if budget_outcome {
                self.analyzer().record_budget_dependences(1);
            }
            // `SemanticOutcome` cannot carry a verdict yet, so the verdict
            // joins the current captures beside the ambient marks.
            self.analyzer().join_reuse_verdict(
                crate::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
                    if budget_outcome {
                        crate::analyzer::reuse_verdict::ExecutionCause::BudgetRefusal
                    } else {
                        crate::analyzer::reuse_verdict::ExecutionCause::Other
                    },
                ),
            );
        }
        result
    }

    /// Whether no same-package declaration shadows `builtin`, a Go predeclared
    /// identifier that the lowering of `procedure`'s artifact read with its
    /// universe meaning. Only an authoritative bounded package declaration
    /// lookup proves it; the lookup records its own read, so a sibling file
    /// that later declares the name invalidates the answer.
    #[doc(hidden)]
    pub fn go_predeclared_scope_absent(
        &self,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        builtin: crate::analyzer::semantic::GoPredeclaredBuiltin,
        limit: usize,
        staged: &mut crate::analyzer::semantic::workspace_oracle::common::WorkStager,
        cancellation: &crate::CancellationToken,
    ) -> Result<bool, crate::analyzer::semantic::workspace_oracle::common::Interruption> {
        use crate::analyzer::semantic::workspace_oracle::common::Interruption;
        // The workspace index answers only for an artifact the workspace's
        // own lowerer produced from a file of this workspace. An exact
        // dependency artifact (a pinned Go package file lowered under its own
        // configuration) names a path relative to the same mount, and that
        // path may also exist in the workspace in an unrelated package; its
        // remaining readings stay unproven.
        let key = procedure.artifact().key();
        let root = self.analyzer().project().root();
        let workspace_lowered = key.mount()
            == crate::analyzer::semantic::WorkspaceMountId::from_root(root)
            && self
                .program_semantics_provider_for_file(&crate::analyzer::ProjectFile::new(
                    root.to_path_buf(),
                    key.path().as_path(),
                ))
                .and_then(|provider| provider.lowering_identity())
                .is_some_and(|identity| {
                    identity.configuration == key.configuration()
                        && identity.dependencies == key.dependencies()
                });
        if !workspace_lowered {
            return Ok(false);
        }
        let Some(support) = crate::analyzer::languages::language_support_for_hook(
            key.language().language(),
            "predeclared_builtin_shadow_status_limited",
        ) else {
            return Ok(false);
        };
        let mut interrupted = None;
        // Every step, including the one before the first candidate, observes
        // cancellation, so a cancelled request proves nothing even when the
        // index has no candidate for the name. Candidate visits are work,
        // which never refuses; the lookup's own bound is `limit`.
        let mut query_step = |_step| {
            if cancellation.is_cancelled() {
                interrupted = Some(Interruption::Cancelled);
                return false;
            }
            staged.charge_work(crate::analyzer::semantic::SemanticWork {
                nested_entries: 1,
                ..crate::analyzer::semantic::SemanticWork::default()
            });
            true
        };
        // The package index can replay a refused sibling's structural gap.
        // Attribute that read to this consumer, rather than making an unrelated
        // language's findings incomplete when the query has several families.
        let (status, receipt) = crate::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(
            self.analyzer(),
            || {
                support.predeclared_builtin_shadow_status_limited(
                    self.analyzer(),
                    key.path().as_str(),
                    builtin.name(),
                    limit,
                    &mut query_step,
                )
            },
        );
        receipt.replay_with_lookup_provenance(
            self.analyzer(),
            &crate::analyzer::i_analyzer::QueryLookupProvenance {
                file: crate::analyzer::ProjectFile::new(root, key.path().as_path()),
                byte_span: 0..0,
                name: builtin.name().into(),
                tier: "predeclared-builtin-shadow",
            },
        );
        if let Some(stop) = interrupted {
            return Err(stop);
        }
        Ok(status == Some(false))
    }

    /// A stored footprint or call/control claim is complete only under the
    /// universe meaning of every Go predeclared identifier its lowering read:
    /// a struct literal whose field type is `int` claims no boxing row, which
    /// is wrong when another file of the package declares
    /// `type int interface{ M() }`. Refuse the admission unless the package
    /// declaration lookup proves every such name unshadowed (#10626).
    fn admit_go_predeclared_readings(
        &self,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        admission: crate::analyzer::semantic::FootprintAdmission,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> crate::analyzer::semantic::FootprintAdmission {
        use crate::analyzer::semantic::{FootprintAdmission, FootprintAdmissionRefusal};
        let assumptions = procedure.semantics().go_predeclared_builtin_assumptions();
        if assumptions.is_empty() || !matches!(admission, FootprintAdmission::Admitted { .. }) {
            return admission;
        }
        let mut staged =
            crate::analyzer::semantic::workspace_oracle::common::WorkStager::new(request);
        let limit = crate::analyzer::semantic::OracleLimits::default().dispatch_targets();
        let mut proven = true;
        for builtin in assumptions {
            // An interrupted lookup proves nothing, so the claim is refused;
            // the caller observes the cancellation through its own token.
            if !matches!(
                self.go_predeclared_scope_absent(
                    procedure,
                    *builtin,
                    limit,
                    &mut staged,
                    request.cancellation,
                ),
                Ok(true)
            ) {
                proven = false;
                break;
            }
        }
        *request.budget = staged.budget;
        if proven {
            admission
        } else {
            FootprintAdmission::Refused(FootprintAdmissionRefusal::PredeclaredNameUnproven)
        }
    }

    /// Select evidence for an invocation argument before looking at coverage.
    /// A provider with a publication contract must answer from its store even
    /// when the row is missing or refused. For a live-only provider both the
    /// body and its claim come from the handle held by the running solve.
    #[doc(hidden)]
    pub fn invocation_input_coverage(
        &self,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        fresh: bool,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        crate::analyzer::semantic::FootprintAdmission,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        use crate::analyzer::semantic::{
            FootprintAdmission, FootprintAdmissionRefusal, ProcedureInterpretation,
            WorkspaceMountId,
        };
        let unavailable = || {
            self.analyzer().refuse_read_reuse();
            FootprintAdmission::Refused(FootprintAdmissionRefusal::CoverageUnavailable)
        };
        let key = procedure.artifact().key();
        let root = self.analyzer().project().root();
        if request.stop_observed() || key.mount() != WorkspaceMountId::from_root(root) {
            return Ok(unavailable());
        }
        let file = ProjectFile::new(root.to_path_buf(), key.path().as_path());
        let Some(provider) = self.program_semantics_provider_for_file(&file) else {
            return Ok(unavailable());
        };
        if provider.parse_time_semantic_lowerer().is_some() {
            return if fresh {
                self.stored_footprint_coverage(procedure, request)
            } else {
                self.stored_call_control_coverage(procedure, request)
            };
        }
        if procedure.interpretation() != ProcedureInterpretation::Base
            || procedure.artifact().base_publication().is_some()
        {
            return Ok(unavailable());
        }
        let Some(coverage) = procedure.semantics().live_invocation_coverage() else {
            return Ok(unavailable());
        };
        let SemanticArtifactSourceOutcome::Held(current) =
            self.held_program_semantics_artifact_source(&file, request)?
        else {
            return Ok(unavailable());
        };
        // The snapshot hold pays for residency. Account for the read and
        // generation comparison separately, including a stale generation.
        request
            .budget
            .charge_work(crate::analyzer::semantic::SemanticWork {
                source_bytes: current.source().len(),
                ..Default::default()
            });
        if current.key() != key || request.stop_observed() {
            return Ok(unavailable());
        }
        self.analyzer()
            .record_read(crate::analyzer::ReadKey::semantic_artifact(key));
        coverage.admission(fresh, request)
    }

    /// Admit the selected procedure's stored footprint through its file provider.
    pub fn stored_footprint_coverage(
        &self,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        crate::analyzer::semantic::FootprintAdmission,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        use crate::analyzer::semantic::{FootprintAdmission, FootprintAdmissionRefusal};
        let key = procedure.artifact().key();
        let root = self.analyzer().project().root();
        if key.mount() != crate::analyzer::semantic::WorkspaceMountId::from_root(root) {
            self.analyzer().refuse_read_reuse();
            return Ok(FootprintAdmission::Refused(
                FootprintAdmissionRefusal::CoverageUnavailable,
            ));
        }
        let file = crate::analyzer::ProjectFile::new(root.to_path_buf(), key.path().as_path());
        let Some(provider) = self.program_semantics_provider_for_file(&file) else {
            self.analyzer().refuse_read_reuse();
            return Ok(FootprintAdmission::Refused(
                FootprintAdmissionRefusal::CoverageUnavailable,
            ));
        };
        let admission = provider.stored_footprint_coverage(procedure, request)?;
        Ok(self.admit_go_predeclared_readings(procedure, admission, request))
    }

    /// Admit the selected procedure's stored call/control coverage through its file provider.
    pub fn stored_call_control_coverage(
        &self,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        crate::analyzer::semantic::FootprintAdmission,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        use crate::analyzer::semantic::{FootprintAdmission, FootprintAdmissionRefusal};
        let key = procedure.artifact().key();
        let root = self.analyzer().project().root();
        if key.mount() != crate::analyzer::semantic::WorkspaceMountId::from_root(root) {
            return Ok(FootprintAdmission::Refused(
                FootprintAdmissionRefusal::CoverageUnavailable,
            ));
        }
        let file = crate::analyzer::ProjectFile::new(root.to_path_buf(), key.path().as_path());
        let Some(provider) = self.program_semantics_provider_for_file(&file) else {
            return Ok(FootprintAdmission::Refused(
                FootprintAdmissionRefusal::CoverageUnavailable,
            ));
        };
        let admission = provider.stored_call_control_coverage(procedure, request)?;
        Ok(self.admit_go_predeclared_readings(procedure, admission, request))
    }

    /// The stored partial flows of one procedure, when the procedure's file has
    /// a complete publication for exactly this artifact. `None`
    /// means the caller must compute them from the procedure's relations.
    pub fn stored_partial_flows(
        &self,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
    ) -> Result<
        Option<crate::analyzer::semantic::partial_flow::ProcedurePartialFlows>,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        let key = procedure.artifact().key();
        let root = self.analyzer().project().root();
        if key.mount() != crate::analyzer::semantic::WorkspaceMountId::from_root(root) {
            self.analyzer().refuse_read_reuse();
            return Ok(None);
        }
        let file = crate::analyzer::ProjectFile::new(root.to_path_buf(), key.path().as_path());
        let Some((_, provider)) = self.program_semantics_provider_context_for_file(&file) else {
            self.analyzer().refuse_read_reuse();
            return Ok(None);
        };
        provider.stored_partial_flows(&file, key, procedure.id())
    }

    /// Read stored flows for this exact selected interpretation without
    /// asking the language's admission owner to select the procedure again.
    #[doc(hidden)]
    pub fn stored_flows_for_selected_procedure(
        &self,
        selected: &crate::analyzer::semantic::service::SelectedProcedureHandle,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        crate::analyzer::semantic::SemanticOutcome<
            Option<crate::analyzer::semantic::partial_flow::ProcedurePartialFlows>,
        >,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        use crate::analyzer::semantic::service::CandidateProcedureSide;
        use crate::analyzer::semantic::{ProcedureInterpretation, SemanticOutcome, SemanticWork};
        if request.cancellation.is_cancelled() {
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: SemanticWork::default(),
            });
        }
        let procedure = &selected.handle;
        let (flows, work) = match procedure.interpretation() {
            ProcedureInterpretation::Base => {
                assert_eq!(selected.side, CandidateProcedureSide::Base);
                let flows = self.stored_partial_flows(procedure)?;
                if !crate::analyzer::languages::language_support(
                    procedure.artifact().key().language().language(),
                )
                .is_some_and(|support| support.publishes_candidate_macro_alternates())
                {
                    // Match the existing non-candidate pair owner: this
                    // lookup adds no new flow admission on that path.
                    return Ok(SemanticOutcome::Complete {
                        value: flows,
                        work: SemanticWork::default(),
                    });
                }
                (flows, SemanticWork::default())
            }
            ProcedureInterpretation::CandidateAlternate => {
                assert_eq!(selected.side, CandidateProcedureSide::Alternate);
                let key = procedure.artifact().key();
                let file = crate::analyzer::ProjectFile::new(
                    self.analyzer().project().root().to_path_buf(),
                    key.path().as_path(),
                );
                let Some((analyzer, provider)) =
                    self.program_semantics_provider_context_for_file(&file)
                else {
                    return Err(crate::analyzer::semantic::SemanticProviderError::internal(
                        "selected candidate provider is unavailable".to_owned(),
                    ));
                };
                let (outcome, receipt) =
                    crate::analyzer::i_analyzer::QueryReadReceipt::capture(analyzer, || {
                        provider.selected_candidate_alternate_flows(&file, procedure, request)
                    });
                receipt.replay(self.analyzer());
                return outcome;
            }
            // A model-refined body cannot consume either native publication.
            ProcedureInterpretation::ExecutableAlternate => (None, SemanticWork::default()),
        };
        if let Some(flows) = &flows
            && let Err(exceeded) = request.budget.admit(flows.semantic_work())
        {
            return Ok(SemanticOutcome::ExceededBudget {
                partial: None,
                exceeded,
                work,
            });
        }
        if request.cancellation.is_cancelled() {
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work,
            });
        }
        Ok(SemanticOutcome::Complete { value: flows, work })
    }

    pub fn selected_procedure_handle(
        &self,
        base: &crate::analyzer::semantic::ProcedureHandle,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        crate::analyzer::semantic::SemanticOutcome<
            crate::analyzer::semantic::service::SelectedProcedureHandle,
        >,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        let base_handle = base.base_interpretation();
        let base = &base_handle;
        let key = base.artifact().key();
        let root = self.analyzer().project().root();
        assert_eq!(
            key.mount(),
            crate::analyzer::semantic::WorkspaceMountId::from_root(root)
        );
        if !crate::analyzer::languages::language_support(key.language().language())
            .is_some_and(|support| support.publishes_candidate_macro_alternates())
        {
            return Ok(if request.cancellation.is_cancelled() {
                crate::analyzer::semantic::SemanticOutcome::Cancelled {
                    partial: None,
                    work: Default::default(),
                }
            } else {
                crate::analyzer::semantic::SemanticOutcome::Complete {
                    value: crate::analyzer::semantic::service::SelectedProcedureHandle {
                        handle: base.clone(),
                        side: crate::analyzer::semantic::service::CandidateProcedureSide::Base,
                        refusals: Vec::new(),
                    },
                    work: Default::default(),
                }
            });
        }
        let file = crate::analyzer::ProjectFile::new(root.to_path_buf(), key.path().as_path());
        let (analyzer, provider) = self
            .program_semantics_provider_context_for_file(&file)
            .expect("selected handle provider");
        let (outcome, receipt) =
            crate::analyzer::i_analyzer::QueryReadReceipt::capture(analyzer, || {
                // Join the provider's refusals while this capture is open, so
                // its ledger sees their verdict beside their ambient marks.
                let judged = request
                    .judged(|request| provider.selected_procedure_handle(&file, base, request));
                analyzer.join_reuse_verdict(judged.reuse);
                judged.value
            });
        receipt.replay(self.analyzer());
        outcome
    }

    /// Acquire ownership refinements only for a pointer/heap consumer. The
    /// request-local interpretation is never published as native semantic IR.
    pub fn ownership_procedure_handle(
        &self,
        base: &crate::analyzer::semantic::ProcedureHandle,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        crate::analyzer::semantic::SemanticOutcome<
            crate::analyzer::semantic::service::SelectedProcedureHandle,
        >,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        crate::analyzer::semantic::service::ownership_procedure_handle(self, base, request)
    }

    /// Acquire a certified executable body without acquiring a lexical
    /// macro view. An unavailable optional proof keeps the ordinary selection
    /// and its incomplete coverage; required evidence and operational stops
    /// remain failures. The interpretation is never published as native IR.
    pub fn executable_procedure_handle(
        &self,
        base: &crate::analyzer::semantic::ProcedureHandle,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        crate::analyzer::semantic::SemanticOutcome<
            crate::analyzer::semantic::service::SelectedProcedureHandle,
        >,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        crate::analyzer::semantic::service::executable_procedure_handle(self, base, request)
    }

    /// Transport an exact ownership handle already admitted in this request.
    /// Never upgrades a base handle or trusts an unadmitted alternate.
    #[doc(hidden)]
    pub fn replay_ownership_procedure_handle(
        &self,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        crate::analyzer::semantic::SemanticOutcome<
            Option<crate::analyzer::semantic::ProcedureHandle>,
        >,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        crate::analyzer::semantic::service::replay_ownership_procedure_handle(
            self, procedure, request,
        )
    }

    /// Acquire the owner's selected executable pair and its complete read receipt.
    pub fn selected_procedure_and_flows(
        &self,
        base: &crate::analyzer::semantic::ProcedureHandle,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        crate::analyzer::semantic::service::CandidateProcedureOutcome<
            crate::analyzer::i_analyzer::QueryReadReceipt,
        >,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        let base_handle = base.base_interpretation();
        let base = &base_handle;
        use crate::analyzer::semantic::service::{
            CandidateProcedureOutcome, SelectedCandidateProcedure,
        };
        let key = base.artifact().key();
        let root = self.analyzer().project().root();
        if key.mount() != crate::analyzer::semantic::WorkspaceMountId::from_root(root) {
            return Err(crate::analyzer::semantic::SemanticProviderError::internal(
                "selected procedure belongs to another workspace".to_owned(),
            ));
        }
        if !crate::analyzer::languages::language_support(key.language().language())
            .is_some_and(|support| support.publishes_candidate_macro_alternates())
        {
            if request.cancellation.is_cancelled() {
                return Ok(CandidateProcedureOutcome::Cancelled);
            }
            let (flows, admissions) = crate::analyzer::i_analyzer::QueryReadReceipt::capture(
                self.analyzer(),
                || {
                    let stored = self.stored_partial_flows(base)?;
                    if stored.is_none()
                        && base.interpretation()
                            == crate::analyzer::semantic::ProcedureInterpretation::Base
                        && base
                            .artifact()
                            .stored_producer_exceeded_partial_flow(base.id())
                    {
                        return Ok(Some(crate::analyzer::semantic::partial_flow::fixpoint::ProcedurePartialFlows::without_flows(crate::analyzer::semantic::partial_flow::fixpoint::PartialFlowOutcome::ExceededBudget)));
                    }
                    if let Some(flows) = stored.filter(|flows| flows.outcome != crate::analyzer::semantic::partial_flow::fixpoint::PartialFlowOutcome::ExceededBudget || base.interpretation() != crate::analyzer::semantic::ProcedureInterpretation::Base || base.artifact().stored_producer_exceeded_partial_flow(base.id())) {
                        return Ok(Some(flows));
                    }
                    let projected =
                        crate::analyzer::semantic::partial_flow::file_local_procedure_relations(
                            base,
                            &crate::analyzer::semantic::OracleCallContext::empty(),
                            request,
                        );
                    Ok::<_, crate::analyzer::semantic::SemanticProviderError>(crate::analyzer::semantic::partial_flow::fixpoint::partial_flows_from_projection(base, projected, request))
                },
            );
            admissions.replay(self.analyzer());
            return Ok(match flows? {
                Some(flows) => CandidateProcedureOutcome::Selected(SelectedCandidateProcedure {
                    side: crate::analyzer::semantic::service::CandidateProcedureSide::Base,
                    procedure: base.clone(),
                    flows,
                    origin: crate::analyzer::semantic::service::PartialFlowOrigin::FileLocal,
                    admissions,
                }),
                None => CandidateProcedureOutcome::Cancelled,
            });
        }
        let file = crate::analyzer::ProjectFile::new(root.to_path_buf(), key.path().as_path());
        let Some((analyzer, provider)) = self.program_semantics_provider_context_for_file(&file)
        else {
            return Err(crate::analyzer::semantic::SemanticProviderError::internal(
                "selected procedure provider is unavailable".to_owned(),
            ));
        };
        let (outcome, receipt) =
            crate::analyzer::i_analyzer::QueryReadReceipt::capture(analyzer, || {
                analyzer.record_read(crate::analyzer::ReadKey::semantic_artifact(key));
                provider.selected_procedure_and_flows(&file, base, request)
            });
        receipt.replay(self.analyzer());
        Ok(match outcome? {
            CandidateProcedureOutcome::Selected(selected) => {
                CandidateProcedureOutcome::Selected(SelectedCandidateProcedure {
                    side: selected.side,
                    procedure: selected.procedure,
                    flows: selected.flows,
                    origin: selected.origin,
                    admissions: receipt,
                })
            }
            CandidateProcedureOutcome::Cancelled => CandidateProcedureOutcome::Cancelled,
            CandidateProcedureOutcome::ExceededBudget(exceeded) => {
                CandidateProcedureOutcome::ExceededBudget(exceeded)
            }
        })
    }

    /// Prepare guarded alternatives in their validated base context for a
    /// query-local admission owner. Ordinary handles continue to use the base.
    pub fn stored_candidate_macro_artifact(
        &self,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<
        crate::analyzer::semantic::SemanticOutcome<
            Option<crate::analyzer::semantic::StoredCandidateMacroArtifact>,
        >,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        let key = procedure.artifact().key();
        let root = self.analyzer().project().root();
        if key.mount() != crate::analyzer::semantic::WorkspaceMountId::from_root(root) {
            self.analyzer().refuse_read_reuse();
            return Ok(crate::analyzer::semantic::SemanticOutcome::Complete {
                value: None,
                work: crate::analyzer::semantic::SemanticWork::default(),
            });
        }
        let file = crate::analyzer::ProjectFile::new(root.to_path_buf(), key.path().as_path());
        let Some((_, provider)) = self.program_semantics_provider_context_for_file(&file) else {
            self.analyzer().refuse_read_reuse();
            return Ok(crate::analyzer::semantic::SemanticOutcome::Complete {
                value: None,
                work: crate::analyzer::semantic::SemanticWork::default(),
            });
        };
        let result =
            provider.stored_candidate_macro_artifact(&file, procedure.artifact(), request)?;
        if matches!(
            &result,
            crate::analyzer::semantic::SemanticOutcome::Complete { value: Some(_), .. }
        ) {
            self.analyzer()
                .record_read(crate::analyzer::ReadKey::semantic_artifact(key));
        }
        Ok(result)
    }

    /// Decode one complete stored procedure for a query-local ordered solve.
    /// The read ledger still names the same whole-blob semantic artifact as
    /// full decoding; narrowing read keys belongs to Milestone 5.
    pub fn stored_semantic_ir_procedure(
        &self,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
    ) -> Result<
        Option<crate::analyzer::semantic::ProcedureSemanticsParts>,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        let key = procedure.artifact().key();
        let root = self.analyzer().project().root();
        if key.mount() != crate::analyzer::semantic::WorkspaceMountId::from_root(root) {
            self.analyzer().refuse_read_reuse();
            return Ok(None);
        }
        let file = crate::analyzer::ProjectFile::new(root.to_path_buf(), key.path().as_path());
        let Some((_, provider)) = self.program_semantics_provider_context_for_file(&file) else {
            self.analyzer().refuse_read_reuse();
            return Ok(None);
        };
        let parts = provider.stored_semantic_ir_procedure(&file, key, procedure.id())?;
        if parts.is_some() {
            self.analyzer()
                .record_read(crate::analyzer::ReadKey::semantic_artifact(key));
        }
        Ok(parts)
    }

    /// Whether the file of `key` has a complete semantic IR publication for
    /// exactly this artifact's content under the active producer epoch.
    /// `false` means the file's rows cannot serve the artifact.
    pub fn has_complete_semantic_ir_rows(
        &self,
        key: &crate::analyzer::semantic::SemanticArtifactKey,
    ) -> Result<bool, crate::analyzer::semantic::SemanticProviderError> {
        let root = self.analyzer().project().root();
        if key.mount() != crate::analyzer::semantic::WorkspaceMountId::from_root(root) {
            self.analyzer().refuse_read_reuse();
            return Ok(false);
        }
        let file = crate::analyzer::ProjectFile::new(root.to_path_buf(), key.path().as_path());
        let Some((_, provider)) = self.program_semantics_provider_context_for_file(&file) else {
            self.analyzer().refuse_read_reuse();
            return Ok(false);
        };
        provider.has_complete_semantic_ir_rows(&file, key)
    }

    /// Both composed taint and value flow require a certified caller inventory
    /// and complete IR publication for every artifact they bind up front.
    pub fn composition_readiness(
        &self,
        key: &crate::analyzer::semantic::SemanticArtifactKey,
    ) -> Result<CompositionReadiness, crate::analyzer::semantic::SemanticProviderError> {
        if !composition_language_supported(key) {
            return Ok(CompositionReadiness::Language);
        }
        Ok(if self.has_complete_semantic_ir_rows(key)? {
            CompositionReadiness::Ready
        } else {
            CompositionReadiness::NoRows
        })
    }

    /// Bind the demand-materialized ICFG facade to this exact analyzer
    /// generation without widening the language analyzers or `IAnalyzer`.
    pub fn icfg_provider(&self) -> crate::analyzer::semantic::WorkspaceIcfgProvider<'_> {
        crate::analyzer::semantic::WorkspaceIcfgProvider::new(self)
    }

    /// Bind the language-neutral semantic-oracle facade to this exact analyzer
    /// generation without widening the language analyzers or `IAnalyzer`.
    pub fn semantic_oracle_provider(
        &self,
    ) -> crate::analyzer::semantic::WorkspaceSemanticOracle<'_> {
        crate::analyzer::semantic::WorkspaceSemanticOracle::new(self)
    }

    /// Which class-hierarchy expansions call dispatch may add for this
    /// workspace, as the host configured them when the workspace was built.
    ///
    /// This is the one production place the switch is read: every semantic
    /// oracle bound to this workspace inherits the answer, so a host selects
    /// the behavior once by the [`AnalyzerConfig`] it builds with instead of
    /// every call path passing a flag. A workspace assembled without a build
    /// context -- an empty analyzer, or one composed directly from delegates --
    /// keeps the default, which is every optional expansion off.
    pub fn dispatch_hierarchy_expansion(&self) -> crate::analyzer::DispatchHierarchyExpansion {
        let build_context = match self {
            Self::Empty(analyzer) => analyzer.build_context.as_deref(),
            Self::Multi(analyzer) => analyzer.build_context(),
        };
        build_context.map_or_else(
            crate::analyzer::DispatchHierarchyExpansion::default,
            |context| context.config().dispatch_hierarchy_expansion,
        )
    }

    /// Passive generation-root census. Does not enter a query or fill a cache.
    #[cfg(feature = "test-support")]
    pub fn retention_census_for_test(
        &self,
        census: &mut brokk_bifrost_core::retention_census::RetentionCensus,
    ) {
        self.analyzer().retention_census_for_test(census);
    }

    /// Starts a request-scoped query cache across the active language analyzers.
    pub fn begin_query(&self, context: &Arc<crate::analyzer::AnalyzerQueryContext>) {
        self.analyzer().begin_query(context);
    }

    pub fn end_query(&self, context: &Arc<crate::analyzer::AnalyzerQueryContext>) {
        self.analyzer().end_query(context);
    }

    fn with_query_context(&self, query: impl FnOnce(&dyn IAnalyzer)) {
        // Index builds read the store per file and need an active query cache
        // to avoid repeating those reads. A clone shares lazy-index cells
        // while keeping its read cache separate from any overlapping query.
        let snapshot = self.clone();
        let execution = crate::analyzer::read_attribution_records_reads(|| {
            self.analyzer().read_ledger_attached()
        })
        .then(|| Arc::new(crate::analyzer::ReadLedger::new()));
        let scope = match &execution {
            Some(ledger) => crate::analyzer::AnalyzerQueryScope::with_read_ledger(
                snapshot.analyzer(),
                Arc::clone(ledger),
            ),
            None => crate::analyzer::AnalyzerQueryScope::new(snapshot.analyzer()),
        };
        query(snapshot.analyzer());
        drop(scope);
        // Index warming has its own registry on the clone. Its consuming
        // funnels name the index answers, but cannot subsume execution state.
        // Route that state back through the original request attribution.
        if let Some(ledger) = execution {
            // The warming scope's reasons are not replayed here, so its
            // dependences forward as unexplained.
            for _ in 0..ledger
                .unpinned_execution_dependences()
                .saturating_sub(ledger.refused_dependences())
            {
                self.analyzer().mark_execution_dependent();
            }
            self.analyzer().record_attributed_dependences(
                crate::analyzer::ReadLedger::mark_refused_dependences,
                ledger.refused_dependences(),
            );
            self.analyzer()
                .record_budget_dependences(ledger.budget_dependences());
            self.analyzer().record_attributed_dependences(
                crate::analyzer::ReadLedger::mark_request_pinned_dependences,
                ledger.request_pinned_dependences(),
            );
            self.analyzer()
                .replay_reuse_verdict(ledger.explicit_verdict());
            for verdict in ledger.channels().observed_verdicts() {
                self.analyzer().replay_reuse_verdict(verdict);
            }
            if ledger.channels().has_carried_budget_refusal() {
                brokk_bifrost_core::analyzer::carried_context::join_evaluation_verdict(
                    brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
                        brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause::BudgetRefusal,
                    ),
                );
                self.analyzer().record_attributed_dependences(
                    crate::analyzer::ReadLedger::record_carried_budget,
                    1,
                );
            }
        }
    }

    /// Build the expensive lazily-initialized per-generation query indexes
    /// ahead of demand (#1442). Idempotent; see
    /// `IAnalyzer::warm_query_indexes`.
    pub fn warm_query_indexes(&self) {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            let _scope = profiling::scope("WorkspaceAnalyzer::warm_query_indexes");
            self.with_query_context(|analyzer| analyzer.warm_query_indexes());
        })
    }

    /// [`Self::warm_query_indexes`] to completion; see
    /// `IAnalyzer::warm_query_indexes_to_completion`.
    pub fn warm_query_indexes_to_completion(&self) {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            let _scope = profiling::scope("WorkspaceAnalyzer::warm_query_indexes_to_completion");
            self.with_query_context(|analyzer| analyzer.warm_query_indexes_to_completion());
        })
    }

    /// Whether every index `warm_query_indexes` would build is already built.
    pub fn query_indexes_warm(&self) -> bool {
        self.analyzer().query_indexes_warm()
    }

    /// Build the structural posting index every provider a structural query
    /// has already asked to reuse still owes. Idempotent; see
    /// `IAnalyzer::warm_structural_indexes`.
    pub fn warm_structural_indexes(&self) {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            let _scope = profiling::scope("WorkspaceAnalyzer::warm_structural_indexes");
            self.with_query_context(|analyzer| analyzer.warm_structural_indexes());
        })
    }

    /// Whether every posting index `warm_structural_indexes` would build is
    /// already built or already rejected.
    pub fn structural_indexes_warm(&self) -> bool {
        self.analyzer().structural_indexes_warm()
    }

    fn updated_from_empty(
        analyzer: &EmptyAnalyzer,
        build_context: &Arc<WorkspaceBuildContext>,
        languages: BTreeSet<Language>,
        mut build_delegate: impl FnMut(Language) -> Result<AnalyzerDelegate, StoreError>,
    ) -> Self {
        if languages.is_empty() {
            let mut next = analyzer.clone();
            next.snapshot_caches = Arc::new(
                analyzer
                    .snapshot_caches
                    .carry_content_keyed_values_forward(),
            );
            next.build_context = Some(Arc::clone(build_context));
            next.update_error = None;
            next.pending_updates.clear();
            next.full_refresh_pending = false;
            return Self::Empty(next);
        }
        let mut delegates = BTreeMap::new();
        for language in languages {
            match build_delegate(language) {
                Ok(delegate) => {
                    delegates.insert(language, delegate);
                }
                Err(error) => {
                    let mut failed = analyzer.clone();
                    failed.update_error = Some(error);
                    return Self::Empty(failed);
                }
            }
        }
        Self::Multi(Box::new(MultiAnalyzer::new_for_workspace(
            delegates,
            Arc::clone(build_context),
        )))
    }

    /// The analyzer an update that failed with `error` leaves in place: the
    /// predecessor's state with the error and the pending paths.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn failed_update_for_test(
        &self,
        error: std::io::Error,
        paths: &BTreeSet<ProjectFile>,
    ) -> Self {
        match self {
            Self::Multi(analyzer) => Self::Multi(Box::new(analyzer.failed_update(error, paths))),
            Self::Empty(analyzer) => {
                let mut failed = analyzer.clone();
                failed.update_error = Some(error.into());
                failed.pending_updates.extend(paths.iter().cloned());
                Self::Empty(failed)
            }
        }
    }

    /// Whether the last update failed and retained its error and pending paths.
    pub fn has_update_failure(&self) -> bool {
        match self {
            Self::Multi(analyzer) => analyzer.has_update_failure(),
            Self::Empty(analyzer) => analyzer.update_error.is_some(),
        }
    }

    /// Validate a watcher-only membership event without creating a generation.
    /// Registration drops the startup listing, so the first check can refill a
    /// cold cache. Equal values still describe the published generation then.
    pub fn revalidate_listing_membership(&self) -> std::io::Result<bool> {
        self.revalidate_listing_membership_with_observation()
            .map(|(changed, _)| changed)
    }

    /// Return the fresh acquisition receipt even when membership stays equal.
    pub fn revalidate_listing_membership_with_observation(
        &self,
    ) -> std::io::Result<(
        bool,
        brokk_bifrost_core::analyzer::project::RetainedIgnoreObservation,
    )> {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            let project = self.analyzer().project();
            project.revalidate_symlink_omissions(&BTreeSet::new());
            let observed = project.all_files_with_ignore_observation()?;
            self.analyzer()
                .generation_membership()
                .matches_captured_listing(observed)
                .map(|(unchanged, observation)| (!unchanged, observation))
        })
    }

    /// Build the next snapshot and transfer activation write responsibility on
    /// success. A distinct successful successor retires this owner: existing
    /// published reads remain valid, while further activation or updates return
    /// a typed failure. Failed or same-owner updates do not retire this owner.
    pub fn update(&self, changed_files: &BTreeSet<crate::analyzer::ProjectFile>) -> Self {
        self.update_with_activation_context(changed_files, None)
    }

    pub fn update_with_activation_context(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        activation_context: Option<super::packs_document::WorkspaceUpdateActivationContext<'_>>,
    ) -> Self {
        if self.activation_owner_retired() {
            return self.retired_update_failure(changed_files);
        }
        let next =
            self.update_with_activation_context_unfinished(changed_files, activation_context);
        self.finish_public_update(next, changed_files)
    }

    /// Build an incremental update privately without retiring `self`'s
    /// activation owner yet (#15006, #14377). Calling
    /// [`SpeculativeWorkspaceUpdate::commit`] transfers write responsibility;
    /// dropping uncommitted retires only the private candidate and leaves
    /// `self` live.
    pub fn build_speculative_update_with_activation_context(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        activation_context: Option<super::packs_document::WorkspaceUpdateActivationContext<'_>>,
    ) -> SpeculativeWorkspaceUpdate {
        let next = if self.activation_owner_retired() {
            self.retired_update_failure(changed_files)
        } else {
            let next =
                self.update_with_activation_context_unfinished(changed_files, activation_context);
            self.prepare_speculative_update(&next);
            next
        };
        let same_owner = self
            .analyzer()
            .snapshot_caches()
            .zip(next.analyzer().snapshot_caches())
            .is_some_and(|(old, new)| std::ptr::eq(old, new));
        SpeculativeWorkspaceUpdate {
            next: Some(next),
            changes: changed_files.clone(),
            same_owner,
        }
    }

    /// Build a full rebuild privately without retiring `self`'s activation
    /// owner yet (#15006, #14377).
    pub fn build_speculative_update_all_with_progress<F>(
        &self,
        progress: F,
    ) -> SpeculativeWorkspaceUpdate
    where
        F: Fn(crate::analyzer::BuildProgressEvent) + Send + Sync + 'static,
    {
        match self.build_speculative_refresh_with_progress(progress) {
            SpeculativeWorkspaceRefresh::Built(update)
            | SpeculativeWorkspaceRefresh::ListingFailed(update) => update,
        }
    }

    /// Build a full rebuild privately while preserving whether listing
    /// acquisition failed before building delegates, without retiring `self`'s
    /// activation owner before store pinning and fence commit succeed.
    #[doc(hidden)]
    pub fn build_speculative_refresh_with_progress<F>(
        &self,
        progress: F,
    ) -> SpeculativeWorkspaceRefresh
    where
        F: Fn(crate::analyzer::BuildProgressEvent) + Send + Sync + 'static,
    {
        let changes = BTreeSet::new();
        let refresh = if self.activation_owner_retired() {
            WorkspaceRefresh::Built(self.retired_update_failure(&changes))
        } else {
            self.update_all_reporting_progress_unfinished(Some(Arc::new(progress)))
        };
        let wrap = |next: Self| {
            self.prepare_speculative_update(&next);
            let same_owner = self
                .analyzer()
                .snapshot_caches()
                .zip(next.analyzer().snapshot_caches())
                .is_some_and(|(old, new)| std::ptr::eq(old, new));
            SpeculativeWorkspaceUpdate {
                next: Some(next),
                changes: BTreeSet::new(),
                same_owner,
            }
        };
        match refresh {
            WorkspaceRefresh::Built(next) => SpeculativeWorkspaceRefresh::Built(wrap(next)),
            WorkspaceRefresh::ListingFailed(next) => {
                SpeculativeWorkspaceRefresh::ListingFailed(wrap(next))
            }
        }
    }

    #[doc(hidden)]
    pub fn activation_owner_retired(&self) -> bool {
        self.analyzer()
            .snapshot_caches()
            .is_some_and(|caches| caches.semantic_models().activation_retired())
    }

    fn retired_update_failure(&self, changed_files: &BTreeSet<ProjectFile>) -> Self {
        let error = std::io::Error::other(
            "workspace activation owner is retired; update the current successor instead",
        );
        match self {
            Self::Multi(analyzer) => {
                Self::Multi(Box::new(analyzer.failed_update(error, changed_files)))
            }
            Self::Empty(analyzer) => {
                let mut failed = analyzer.clone();
                failed.update_error = Some(error.into());
                failed.pending_updates.extend(changed_files.iter().cloned());
                Self::Empty(failed)
            }
        }
    }

    fn update_failure(&self) -> Option<StoreError> {
        let context = Arc::new(crate::analyzer::AnalyzerQueryContext::default());
        let attribution = context.enter();
        self.analyzer().begin_query(&context);
        self.analyzer().end_query(&context);
        drop(attribution);
        context.store_error()
    }

    fn prepare_speculative_update(&self, next: &Self) {
        if let Some((old, new)) = self
            .analyzer()
            .snapshot_caches()
            .zip(next.analyzer().snapshot_caches())
            && !std::ptr::eq(old, new)
        {
            new.semantic_models().mark_successor_unarmed();
        }
    }

    fn finish_public_update(&self, next: Self, changes: &BTreeSet<ProjectFile>) -> Self {
        let owners = self
            .analyzer()
            .snapshot_caches()
            .zip(next.analyzer().snapshot_caches());
        let same_owner = owners.is_some_and(|(old, new)| std::ptr::eq(old, new));
        if same_owner {
            return next;
        }
        if next.has_update_failure()
            && let Some(error) = next.update_failure()
        {
            // A failed speculative owner never becomes a writer. Return the
            // last published owner with the existing typed retry obligations.
            next.retire_semantic_model_activation();
            let full = match &next {
                Self::Multi(analyzer) => analyzer.full_refresh_pending,
                Self::Empty(analyzer) => analyzer.full_refresh_pending,
            };
            return match self {
                Self::Multi(analyzer) => {
                    let mut failed = analyzer.failed_update(error, changes);
                    failed.full_refresh_pending |= full;
                    Self::Multi(Box::new(failed))
                }
                Self::Empty(analyzer) => {
                    let mut failed = analyzer.clone();
                    failed.update_error = Some(error);
                    failed.pending_updates.extend(changes.iter().cloned());
                    failed.full_refresh_pending |= full;
                    Self::Empty(failed)
                }
            };
        }
        if let Some((old, new)) = owners
            && !old
                .semantic_models()
                .retire_for_updated_successor(new.semantic_models())
        {
            next.retire_semantic_model_activation();
            return self.retired_update_failure(changes);
        }
        next
    }

    fn finish_installed_update(&self, next: Self, changes: &BTreeSet<ProjectFile>) -> Self {
        let owners = self
            .analyzer()
            .snapshot_caches()
            .zip(next.analyzer().snapshot_caches());
        let same_owner = owners.is_some_and(|(old, new)| std::ptr::eq(old, new));
        if same_owner || next.has_update_failure() {
            return self.finish_public_update(next, changes);
        }
        if let Some((old, new)) = owners
            && !old
                .semantic_models()
                .retire_for_updated_successor(new.semantic_models())
        {
            // Store fence already committed `next`'s revisions and its pins are
            // held. Complete retirement via recovery without carrying `old`'s
            // catalog selection so `next` is armed and installed cleanly.
            old.semantic_models()
                .retire_and_handoff_catalog_selection_with_runtime_verification(
                    new.semantic_models(),
                    None,
                );
        }
        next
    }

    fn update_with_activation_context_unfinished(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        activation_context: Option<super::packs_document::WorkspaceUpdateActivationContext<'_>>,
    ) -> Self {
        let _generation = self.enter_generation();
        let current_listings =
            brokk_bifrost_core::analyzer::carried_context::RequestListingsHandle::current();
        let request_owner =
            (!current_listings.is_present()).then(super::i_analyzer::OuterRequest::new);
        let _listings = request_owner.as_ref().map(|owner| {
            brokk_bifrost_core::analyzer::carried_context::push_request_listings(owner.listings())
        });
        if changed_files.iter().any(|file| {
            !file.rel_path().as_os_str().is_empty()
                && std::path::Path::new(".bifrost/packs.json").starts_with(file.rel_path())
        }) {
            super::generated_paths::refresh_project(self.analyzer().project());
        }

        if match self {
            Self::Multi(analyzer) => analyzer.full_refresh_pending,
            Self::Empty(analyzer) => analyzer.full_refresh_pending,
        } {
            return self
                .update_all_reporting_progress_unfinished(None)
                .into_snapshot();
        }
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            let _scope = profiling::scope("WorkspaceAnalyzer::update");
            let _retention =
                profiling::retention_scope(self.retention_budget(), "update", "update");
            let root = self.analyzer().project().root();
            let rebased_files;
            let changed_files = if changed_files.iter().all(|file| file.root() == root) {
                changed_files
            } else {
                rebased_files = Self::rebase_changed_files(changed_files, root);
                &rebased_files
            };
            let pending = match self {
                Self::Multi(analyzer) => &analyzer.pending_updates,
                Self::Empty(analyzer) => &analyzer.pending_updates,
            };
            let changes = super::pending_update_paths(changed_files, pending);
            let changed_files = &changes;
            let project = self.analyzer().project();
            // Watcher paths describe the live project, not the delegate's
            // selected configuration from the previous generation.
            let update_project = match self {
                Self::Multi(analyzer) => analyzer.build_context(),
                Self::Empty(analyzer) => analyzer.build_context.as_deref(),
            }
            .map_or(project, |context| context.project().as_ref());
            project.revalidate_symlink_omissions(changed_files);
            // A configuration input stays reachable by path even when ignore
            // rules keep it out of the listing, so the workspace resolves it
            // through the delegates that read it.
            let is_configuration_input = |file: &crate::analyzer::ProjectFile| match self {
                Self::Multi(analyzer) => analyzer.delegates().values().any(|delegate| {
                    delegate.is_configuration_input(file) || delegate.has_probed_path(file)
                }),
                Self::Empty(_) => false,
            };
            let resolution = brokk_bifrost_core::analyzer::project::sharing_workspace_listing(
                || {
                    brokk_bifrost_core::analyzer::project::publishing_workspace_listing(|| project.all_files_with_ignore_observation()).and_then(|mut observed| {
                let before_points = observed.selection.point_observation().map(|proof| proof.lineage);
                let previous = self.analyzer().generation_membership().listing().unwrap_or(&observed.listing).clone();
                let resolved =
                    brokk_bifrost_core::analyzer::project::resolve_observed_update_paths_with_refresh(
                        update_project,
                        changed_files,
                        &previous,
                        &mut observed,
                        &is_configuration_input,
                        &|| super::retained_configuration_inputs(self.analyzer()),
                    )?;
                Ok((resolved, observed, before_points))
            })
                },
            );
            let (mut resolved_files, observed, before_points) = match resolution {
                Ok(result) => result,
                Err(error) => {
                    return match self {
                        Self::Multi(analyzer) => {
                            Self::Multi(Box::new(analyzer.failed_update(error, changed_files)))
                        }
                        Self::Empty(analyzer) => {
                            let mut failed = analyzer.clone();
                            failed.update_error = Some(error.into());
                            failed.pending_updates.extend(changed_files.iter().cloned());
                            Self::Empty(failed)
                        }
                    };
                }
            };
            let listing = observed.listing.clone();
            let membership =
                super::tree_sitter_analyzer::GenerationWorkspaceMembership::observe_captured_update(
                    self.analyzer().generation_membership(),
                    before_points,
                    observed,
                    &resolved_files,
                    project,
                    self.retention_budget(),
                );
            if let Some(error) = membership.selection_error() {
                return match self {
                    Self::Multi(analyzer) => Self::Multi(Box::new(
                        analyzer.failed_update(std::io::Error::from(error), changed_files),
                    )),
                    Self::Empty(analyzer) => {
                        let mut failed = analyzer.clone();
                        failed.update_error = Some(std::io::Error::from(error).into());
                        failed.pending_updates.extend(changed_files.iter().cloned());
                        Self::Empty(failed)
                    }
                };
            }
            let reported_files = resolved_files.clone();
            if super::tree_sitter_analyzer::membership_update(
                self.analyzer().generation_membership(),
                &membership,
                &resolved_files,
                project,
                &is_configuration_input,
            )
            .apply(&mut resolved_files)
            .is_err()
            {
                let mut next = self.rebuild_with_membership(None, membership);
                next.retain_failed_update_paths(&changes);
                return next;
            }
            let changed_files = &resolved_files;
            if profiling::enabled() {
                profiling::note(format!("changed_files={}", changed_files.len()));
            }
            self.analyzer()
                .invalidate_cached_file_identities_for(changed_files);
            use super::read_verification::{UpdateEffects, UpdateUncertainty};
            let mut uncertain_languages = BTreeMap::new();
            let mut generator_paths = std::borrow::Cow::Borrowed(changed_files);
            let mut observe = |language: Option<Language>, report: &UpdateEffects| {
                if activation_context.is_none() {
                    return;
                }
                let extent = match report {
                    UpdateEffects::Paths(paths) => {
                        if !paths.affected.is_subset(&generator_paths) {
                            generator_paths
                                .to_mut()
                                .extend(paths.affected.iter().cloned());
                        }
                        return;
                    }
                    UpdateEffects::AllMayHaveChanged(_) => UpdateUncertainty::DerivedEffects,
                    UpdateEffects::UnboundedSources(_) => UpdateUncertainty::SourcePaths,
                };
                let languages = language.as_slice();
                let languages = if languages.is_empty() {
                    &Language::ANALYZABLE
                } else {
                    languages
                };
                for &language in languages {
                    uncertain_languages
                        .entry(language)
                        .and_modify(|previous: &mut UpdateUncertainty| {
                            *previous = (*previous).max(extent)
                        })
                        .or_insert(extent);
                }
            };
            let mut effects = UpdateEffects::UnboundedSources("empty workspace update");
            let mut next = match self {
                Self::Empty(analyzer) => {
                    observe(None, &effects);
                    let Some(build_context) = analyzer.build_context.as_ref() else {
                        return Self::Empty(analyzer.clone());
                    };
                    let build_context = build_context.with_membership(Arc::clone(&membership));
                    let languages = build_context.changed_languages(changed_files);
                    Self::updated_from_empty(analyzer, &build_context, languages, |language| {
                        build_context.build_delegate(language)
                    })
                }
                Self::Multi(analyzer) => {
                    let (updated, report) = analyzer
                        .with_generation_membership(Arc::clone(&membership))
                        .update_with_delegate_reports(changed_files, Some(&listing), &mut observe);
                    effects = report;
                    Self::from_updated_multi(updated)
                }
            };
            self.prepare_speculative_update(&next);
            if let (Some(previous), Some(candidate)) = (
                self.analyzer().snapshot_caches(),
                next.analyzer().snapshot_caches(),
            ) && !std::ptr::eq(previous, candidate)
                && previous.semantic_models().models_selected()
            {
                candidate.semantic_models().mark_models_selected();
            }
            if next.has_update_failure() {
                return next;
            }
            // Resolution succeeded, but a delegate can still fail while applying
            // the update. Keep every path this update resolved until both stages
            // succeed: the reported and previously pending ones, and the
            // additions and removals membership reconciliation discovered with no
            // file event. A retry's listing already agrees with the new
            // membership, so a discovered path dropped here is never seen again
            // (#14858).
            match &mut next {
                Self::Multi(analyzer) => analyzer.clear_update_failure(),
                Self::Empty(analyzer) => {
                    analyzer.update_error = None;
                    analyzer.pending_updates.clear();
                }
            }
            let resolved = changes.union(changed_files).cloned().collect();
            next.retain_failed_update_paths(&resolved);
            if next.source_publication_error().is_some() {
                return next;
            }
            match next.reconcile_workspace_build_context(Some(changed_files), observe) {
                Ok(context_effects) => effects.combine(context_effects),
                Err(error) => {
                    next.set_context_publication_failure(error);
                    return next;
                }
            }
            // The bounded read is an optimization: failing to open it only selects
            // the full path, which reads and reports its own failures.
            let read = self
                .store()
                .and_then(|store| brokk_bifrost_resolution_api::store_residual_api::AnalyzerStoreResidualApi::begin_update_projection_read_handle(store.as_ref()).ok());
            if let Some(read) = read {
                self.carry_verified_dependency_evidence(&next, Some(changed_files), |consulted| {
                    super::read_verification::UpdateDecision::decide(
                        self,
                        &next,
                        effects,
                        read.as_ref(),
                        consulted,
                    )
                });
            } else {
                self.carry_verified_dependency_evidence(&next, Some(changed_files), |_| {
                    super::read_verification::UpdateDecision::AllMayHaveChanged(
                        "projection read unavailable",
                    )
                });
            }

            // The caller's spellings and the resolved ones both count: a
            // directory event or an alias names no file the resolver lists.
            // Paths folded in by the membership decision were not reported by
            // anyone, yet they are real creations or removals. A model's
            // authored source locator may name a file that was absent or
            // ignored at publication, so folded additions and removals must
            // invalidate the carried overlay exactly as a reported event
            // would. An unrelated folded path leaves the overlay carried
            // because only bindings that name an affected path are rechecked.
            let published_paths =
                brokk_bifrost_core::analyzer::changed_paths::ChangedPaths::certified_against(
                    project,
                    listing.files(),
                    changes
                        .iter()
                        .chain(reported_files.iter())
                        .chain(changed_files.iter()),
                );
            let folded_paths =
                brokk_bifrost_core::analyzer::changed_paths::ChangedPaths::certified_against(
                    project,
                    listing.files(),
                    changed_files
                        .iter()
                        .filter(|file| !reported_files.contains(*file)),
                );
            if folded_paths.touches(Path::new(
                super::semantic_model::WORKSPACE_SEMANTIC_MODEL_DIRECTORY,
            )) {
                return next;
            }
            self.republish_unchanged_semantic_models(
                &next,
                &published_paths,
                // Delegate effects can add analyzed paths without adding
                // workspace members, for example an include claiming a header.
                &generator_paths,
                &uncertain_languages,
                activation_context,
            );
            next
        })
    }

    /// Rebase caller-named changed files onto the project's own root.
    ///
    /// A project canonicalizes its root at construction, so a symlinked
    /// temporary directory or Windows' 8.3 short name may spell the same
    /// workspace differently from the project. Using such a file unchanged
    /// would update no live path: the analyzer would keep the old blob while
    /// the bytes on disk moved on, and the old blob could not be read back.
    fn rebase_changed_files(
        changed_files: &BTreeSet<ProjectFile>,
        root: &Path,
    ) -> BTreeSet<ProjectFile> {
        let canonical_root = root.canonicalize().ok();
        changed_files
            .iter()
            .map(|file| {
                if file.root() == root {
                    return file.clone();
                }
                // A file rooted at an ancestor of the project strips lexically,
                // so a symlink in the file's own path keeps its name.
                let abs_path = file.abs_path();
                if let Ok(rel_path) = abs_path.strip_prefix(root) {
                    return ProjectFile::new(root.to_path_buf(), rel_path.to_path_buf());
                }
                // The caller's root still exists when the file does not, so
                // canonicalizing the root resolves an alias (a symlinked
                // directory or Windows' 8.3 short name) for edits and deletions
                // alike. Joining the relative path before stripping keeps a
                // symlink in the file's own path from becoming its target.
                if let (Some(canonical_root), Ok(canonical_file_root)) =
                    (canonical_root.as_ref(), file.root().canonicalize())
                {
                    let canonical_abs = canonical_file_root.join(file.rel_path());
                    if let Ok(rel_path) = canonical_abs.strip_prefix(canonical_root) {
                        return ProjectFile::new(root.to_path_buf(), rel_path.to_path_buf());
                    }
                }
                file.clone()
            })
            .collect()
    }

    /// Refresh external-tool contexts for this updated snapshot without
    /// activating semantic packs. Hosts publish the new snapshot first so a
    /// failed refresh remains visible in its language's build-selection state.
    pub fn refresh_updated_workspace_contexts(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        limits: &DependencyPackLimits,
        cancellation: &crate::CancellationToken,
    ) -> Result<(), StoreError> {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            let Some(config) = self.config() else {
                return Ok(());
            };
            for support in crate::analyzer::languages::registered_language_supports() {
                support.refresh_updated_workspace_context(
                    self,
                    changed_files,
                    config,
                    limits,
                    cancellation,
                )?;
            }
            Ok(())
        })
    }

    pub fn update_all(&self) -> Self {
        self.update_all_with_activation_context(None)
    }

    pub fn update_all_with_activation_context(
        &self,
        _activation_context: Option<super::packs_document::WorkspaceUpdateActivationContext<'_>>,
    ) -> Self {
        // A whole refresh has no changed-file proof relative to publication.
        // Even a host with fresh inputs must await a new publication.
        self.update_all_reporting_progress(None).into_snapshot()
    }

    /// Rebuild from disk, forwarding real build counters for this operation only.
    pub fn update_all_with_progress<F>(&self, progress: F) -> Self
    where
        F: Fn(crate::analyzer::BuildProgressEvent) + Send + Sync + 'static,
    {
        self.refresh_with_progress(progress).into_snapshot()
    }

    #[doc(hidden)]
    pub fn refresh_with_progress<F>(&self, progress: F) -> WorkspaceRefresh
    where
        F: Fn(crate::analyzer::BuildProgressEvent) + Send + Sync + 'static,
    {
        self.update_all_reporting_progress(Some(Arc::new(progress)))
    }

    fn retain_failed_update_paths(&mut self, changes: &BTreeSet<ProjectFile>) {
        if self.update_failure().is_some() {
            match self {
                Self::Multi(analyzer) => analyzer.pending_updates.extend(changes.iter().cloned()),
                Self::Empty(analyzer) => analyzer.pending_updates.extend(changes.iter().cloned()),
            }
        }
    }

    fn update_all_reporting_progress(&self, progress: Option<BuildProgress>) -> WorkspaceRefresh {
        let changes = BTreeSet::new();
        if self.activation_owner_retired() {
            return WorkspaceRefresh::Built(self.retired_update_failure(&changes));
        }
        match self.update_all_reporting_progress_unfinished(progress) {
            WorkspaceRefresh::Built(next) => {
                WorkspaceRefresh::Built(self.finish_public_update(next, &changes))
            }
            WorkspaceRefresh::ListingFailed(next) => {
                WorkspaceRefresh::ListingFailed(self.finish_public_update(next, &changes))
            }
        }
    }

    fn update_all_reporting_progress_unfinished(
        &self,
        progress: Option<BuildProgress>,
    ) -> WorkspaceRefresh {
        let _generation = self.enter_generation();
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            if let Self::Empty(analyzer) = self
                && analyzer.build_context.is_none()
            {
                return WorkspaceRefresh::Built(Self::Empty(analyzer.clone()));
            }
            self.analyzer().invalidate_cached_file_identities();
            let project = self.analyzer().project();
            super::generated_paths::refresh_project(project);
            project.invalidate_cached_file_listing();
            let captured =
                brokk_bifrost_core::analyzer::project::publishing_workspace_listing(|| {
                    project.all_files_with_ignore_observation()
                })
                .and_then(|observed| {
                    let membership =
                    super::tree_sitter_analyzer::GenerationWorkspaceMembership::observe_captured(
                        observed,
                        project,
                        self.retention_budget(),
                    );
                    match membership.selection_error() {
                        Some(error) => Err(error.into()),
                        None => Ok(membership),
                    }
                });
            let membership = match captured {
                Ok(membership) => membership,
                Err(error) => {
                    return WorkspaceRefresh::ListingFailed(match self {
                        Self::Multi(analyzer) => {
                            let mut failed = analyzer.failed_update(error, &BTreeSet::new());
                            failed.full_refresh_pending = true;
                            Self::Multi(Box::new(failed))
                        }
                        Self::Empty(analyzer) => {
                            let mut failed = analyzer.clone();
                            failed.update_error = Some(error.into());
                            failed.full_refresh_pending = true;
                            Self::Empty(failed)
                        }
                    });
                }
            };
            WorkspaceRefresh::Built(self.rebuild_with_membership(progress, membership))
        })
    }

    fn rebuild_with_membership(
        &self,
        progress: Option<BuildProgress>,
        membership: Arc<super::tree_sitter_analyzer::GenerationWorkspaceMembership>,
    ) -> Self {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            let _scope = profiling::scope("WorkspaceAnalyzer::update_all");
            let _retention =
                profiling::retention_scope(self.retention_budget(), "update", "update_all");
            self.analyzer().invalidate_cached_file_identities();
            let mut next = match self {
                Self::Empty(analyzer) => {
                    let Some(context) = analyzer.build_context.as_ref() else {
                        return Self::Empty(analyzer.clone());
                    };
                    let languages = membership
                        .listing()
                        .map(|listing| context.allowed_languages_for_files(listing.files().iter()))
                        .unwrap_or_default();
                    let context = context.with_membership(membership);
                    Self::updated_from_empty(analyzer, &context, languages, |language| {
                        context.build_delegate_with_progress(language, progress.clone())
                    })
                }
                Self::Multi(analyzer) => {
                    let updated = analyzer.rebuild_with_membership(progress, membership);
                    if updated.has_update_failure() {
                        return Self::from_updated_multi(updated);
                    }
                    Self::from_updated_multi(updated)
                }
            };
            self.prepare_speculative_update(&next);
            if next.source_publication_error().is_some() {
                return next;
            }
            if let Err(error) = next.reconcile_workspace_build_context(None, |_, _| {}) {
                next.set_context_publication_failure(error);
                return next;
            }
            self.carry_verified_dependency_evidence(&next, None, |_| {
                super::read_verification::UpdateDecision::AllMayHaveChanged(
                    "full refresh or Rescan",
                )
            });
            next
        })
    }

    fn set_context_publication_failure(&mut self, error: StoreError) {
        match self {
            Self::Multi(analyzer) => analyzer.set_update_failure(error),
            Self::Empty(analyzer) => analyzer.update_error = Some(error),
        }
    }

    fn reconcile_workspace_build_context(
        &self,
        changed: Option<&BTreeSet<crate::analyzer::ProjectFile>>,
        mut observe: impl FnMut(Option<Language>, &super::read_verification::UpdateEffects),
    ) -> Result<super::read_verification::UpdateEffects, StoreError> {
        use super::read_verification::UpdateEffects;
        let mut effects = UpdateEffects::no_changes();
        let context = match self {
            Self::Multi(analyzer) => analyzer.build_context(),
            Self::Empty(analyzer) => analyzer.build_context.as_deref(),
        };
        if let Some(context) = context {
            context
                .store()
                .run_candidate_context_preparations(&context.store_context().workspace_id)?;
        }
        for support in crate::analyzer::languages::registered_language_supports() {
            let report = support.reconcile_workspace_build_context(self, changed)?;
            observe(Some(support.knowledge().language()), &report);
            effects.combine(report);
        }
        Ok(effects)
    }

    fn carry_verified_dependency_evidence<'a>(
        &'a self,
        next: &'a Self,
        changed_files: Option<&BTreeSet<ProjectFile>>,
        prepare: impl FnOnce(
            &crate::hash::HashMap<Language, Vec<ProjectFile>>,
        ) -> super::read_verification::UpdateDecision<'a>,
    ) {
        use crate::analyzer::read_verification::{HeadInputs, LookupMemo};
        use crate::analyzer::semantic::ids::StableDigest;
        use crate::analyzer::semantic::read_ledger::ReadKey;

        if let Some(host) = self.analyzer().host_activation_context()
            && next.bind_host_activation_context(host).is_err()
        {
            return;
        }
        let Some(old_cache) = self.analyzer().snapshot_caches() else {
            return;
        };
        let Some(new_cache) = next.analyzer().snapshot_caches() else {
            return;
        };
        let activated = old_cache.activated_dependency_ecosystems();
        // Subset contributions need verification even before a Full has
        // established the authoritative ecosystem inventory.
        let mut known = activated.clone().unwrap_or_default();
        known.extend(
            old_cache
                .semantic_models()
                .dependency_request_evidence()
                .into_keys(),
        );
        known.extend(old_cache.stale_dependency_ecosystems());
        known.sort_by_key(|ecosystem| ecosystem.label());
        known.dedup();
        let old_evidence = known
            .iter()
            .copied()
            .filter_map(|ecosystem| {
                ecosystem
                    .languages()
                    .iter()
                    .find_map(|language| old_cache.dependency_discovery_evidence(*language))
                    .map(|evidence| (ecosystem, evidence))
            })
            .collect::<Vec<_>>();
        if old_evidence.is_empty() {
            new_cache.install_carried_dependency_evidence(
                old_cache.semantic_models().models_selected(),
                Vec::new(),
                known,
                old_cache.carried_activation_inputs(),
                activated,
                old_cache.semantic_models().dependency_request_evidence(),
            );
            old_cache
                .semantic_models()
                .carry_selection_and_prepared_evidence_to(new_cache.semantic_models());
            return;
        }
        let mut carried = Vec::new();
        let mut stale = known
            .into_iter()
            .filter(|ecosystem| !old_evidence.iter().any(|(old, _)| old == ecosystem))
            .collect::<Vec<_>>();
        // Construct replay inputs once for all ecosystems. Discovery records
        // project reads; model, policy and epoch reads have no authority here.
        let collect_consulted = || {
            let mut consulted: crate::hash::HashMap<Language, Vec<ProjectFile>> =
                Default::default();
            for (_, evidence) in &old_evidence {
                for key in evidence.project_read_keys.iter() {
                    if let ReadKey::File {
                        language, rel_path, ..
                    } = key
                    {
                        consulted
                            .entry(*language)
                            .or_default()
                            .push(ProjectFile::new(
                                next.analyzer().project().root().to_path_buf(),
                                rel_path.as_ref(),
                            ));
                    }
                }
            }
            for paths in consulted.values_mut() {
                paths.sort();
                paths.dedup();
            }
            consulted
        };
        let consulted = collect_consulted();
        #[cfg(any(test, feature = "test-support"))]
        assert_eq!(
            consulted,
            collect_consulted(),
            "both computations replay the same ledger File-key set"
        );
        // Preparation is fallible; make the transaction's sole decision only
        // after bounded delta/head reads, then replay the prepared result.
        let decision = prepare(&consulted);
        #[cfg(any(test, feature = "test-support"))]
        let certified = decision.is_certified();
        let changed = decision.changed_facts(self, next);
        // The differential reference exists to compare a certified projection
        // with the unchanged full comparison. A fallback decision already is
        // that full comparison, so re-running it would compare two
        // independently fallible store reads: a retired revision or transient
        // store failure can make one listing unavailable and the other
        // available, which reports a projection disagreement that does not
        // exist (#17733). The product already treats such a delta as
        // incomplete and fails closed.
        #[cfg(any(test, feature = "test-support"))]
        let reference = certified.then(|| {
            super::read_verification::without_update_delta_observer(|| {
                super::read_verification::ChangedFacts::between(self, next)
            })
        });
        #[cfg(any(test, feature = "test-support"))]
        if let Some(reference) = &reference {
            changed.assert_projection_equivalent(reference, &consulted);
        }
        #[cfg(any(test, feature = "test-support"))]
        let mut reference_memo = LookupMemo::default();
        let empty = StableDigest::sha256([]);
        let mut inputs = HeadInputs {
            models: empty,
            policy_semantic_hash: empty,
            policy_source: empty,
            configuration: empty,
            epoch: empty,
        };
        let mut memo = LookupMemo::default();
        let old_ignore = self.analyzer().project().ignore_rules_digest().ok();
        let new_ignore = next.analyzer().project().ignore_rules_digest().ok();
        // Compare only dirty paths against each generation's immutable listing.
        // Body edits can change the inventory digest without changing census
        // membership; additions/removals must not receive that same exemption.
        // Unavailable listings keep the proof fail-closed. No workspace walk or
        // source-body acquisition is needed; only dirty paths are compared.
        let changed_paths = changed_files.and_then(|files| {
            let old = self.analyzer().generation_membership().listing().ok()?;
            let new = next.analyzer().generation_membership().listing().ok()?;
            Some(
                files
                    .iter()
                    .filter(|file| {
                        let old_file = ProjectFile::new(
                            self.analyzer().project().root().to_path_buf(),
                            file.rel_path(),
                        );
                        let new_file = ProjectFile::new(
                            next.analyzer().project().root().to_path_buf(),
                            file.rel_path(),
                        );
                        old.files().contains(&old_file) != new.files().contains(&new_file)
                    })
                    .map(|file| file.rel_path().to_path_buf())
                    .collect::<Vec<_>>(),
            )
        });
        for (ecosystem, evidence) in old_evidence {
            let eligible = dependency_external_reads_unchanged(&evidence);
            let same_configuration = self.config() == next.config();
            // Membership changes include overlay-set additions and removals.
            let membership_unchanged = changed_paths
                .as_ref()
                .zip(old_ignore.zip(new_ignore))
                .is_some_and(|(paths, (old, new))| {
                    crate::analyzer::semantic_model::discovery_membership_unchanged(
                        ecosystem.resolver(),
                        paths,
                        paths,
                        &old,
                        &new,
                    )
                })
                // A language the resolver observes appearing or disappearing
                // changes what discovery answers, whatever the added or removed
                // paths are. Each membership answers from the language counts of
                // its own listing, so this stays O(languages) on every update.
                && crate::analyzer::semantic_model::discovery_language_membership_unchanged(
                    ecosystem.resolver(),
                    self.analyzer().generation_membership(),
                    next.analyzer().generation_membership(),
                );
            let project_reads_match = eligible
                && same_configuration
                && brokk_bifrost_core::analyzer::carried_context::with_quiet_verification_listings(
                    || {
                        verify_dependency_discovery_project_reads(
                            next,
                            &changed,
                            &mut inputs,
                            &mut memo,
                            evidence.project_read_identity,
                            &evidence.project_read_keys,
                            membership_unchanged,
                            #[cfg(any(test, feature = "test-support"))]
                            reference
                                .as_ref()
                                .map(|reference| (reference, &mut reference_memo)),
                        )
                    },
                );
            if project_reads_match {
                for language in ecosystem.languages() {
                    carried.push((*language, Arc::clone(&evidence)));
                }
            } else {
                stale.push(ecosystem);
            }
        }
        new_cache.install_carried_dependency_evidence(
            old_cache.semantic_models().models_selected(),
            carried,
            stale,
            old_cache.carried_activation_inputs(),
            activated,
            old_cache.semantic_models().dependency_request_evidence(),
        );
        old_cache
            .semantic_models()
            .carry_selection_and_prepared_evidence_to(new_cache.semantic_models());
    }
}

/// Shared receipt verifier for cross-generation dependency carry and
/// same-warm staged discovery handoff.
#[allow(clippy::too_many_arguments)]
fn verify_dependency_discovery_project_reads(
    head: &WorkspaceAnalyzer,
    changed: &super::read_verification::ChangedFacts,
    inputs: &mut super::read_verification::HeadInputs,
    memo: &mut super::read_verification::LookupMemo,
    project_read_identity: crate::analyzer::semantic::ids::StableDigest,
    project_read_keys: &[crate::analyzer::read_ledger::ReadKey],
    membership_unchanged: bool,
    #[cfg(any(test, feature = "test-support"))] reference: Option<(
        &super::read_verification::ChangedFacts,
        &mut super::read_verification::LookupMemo,
    )>,
) -> bool {
    use crate::analyzer::read_verification::{
        KeyVerdict, LookupReplayLimits, NoSummaryAnswers, verify_read_key,
    };
    use crate::analyzer::semantic::invalidation::DerivedArtifactId;
    use crate::analyzer::semantic::read_ledger::{
        FactSubject, LookupKind, LookupQuestion, ReadKey, WorkspaceFactFamily,
    };

    #[cfg(any(test, feature = "test-support"))]
    let mut reference = reference;

    project_read_keys.iter().all(|key| {
        // Discovery chooses the packs to activate, so it normally observes that
        // no model set is active. That absence marker keeps carry-over exactly
        // as it was before absence was recorded as a read; a read of an actual
        // model set still refuses carry-over.
        if let ReadKey::Models(models) = key {
            return *models == head.analyzer().model_set_digest(None);
        }
        // Discovery reads omissions from the generation's immutable listing.
        // A live cache refill after capture cannot certify a different listing.
        if let ReadKey::Lookup {
            kind: LookupKind::WorkspaceFact,
            question: LookupQuestion::WorkspaceFact {
                language,
                family: family @ (WorkspaceFactFamily::WorkspaceConfigurationOmissions
                    | WorkspaceFactFamily::WorkspaceOmissionCertification),
                subject,
            },
            digest,
        } = key
        {
            if *language != Language::None || !matches!(subject, FactSubject::Whole) {
                return false;
            }
            let membership = head.analyzer().generation_membership();
            let Ok(listing) = membership.listing() else {
                return false;
            };
            let certified = membership.configuration_omissions_complete();
            let computed = match family {
                WorkspaceFactFamily::WorkspaceConfigurationOmissions => {
                    brokk_bifrost_core::analyzer::project_reads::workspace_omission_digest(
                        certified,
                        listing.omissions(),
                    )
                }
                WorkspaceFactFamily::WorkspaceOmissionCertification => {
                    brokk_bifrost_core::analyzer::project_reads::workspace_omission_certification_digest(certified)
                }
                _ => unreachable!(),
            };
            if crate::analyzer::semantic::ids::StableDigest::from_array(computed) != *digest {
                return false;
            }
            // A matching capture is necessary but not sufficient: staged
            // discovery must also reject live changes after that capture.
        }
        if matches!(key, ReadKey::Policy { .. } | ReadKey::Epoch(_)) {
            return false;
        }
        if let ReadKey::Configuration(configuration) = key {
            inputs.configuration = *configuration;
        }
        let verdict = verify_read_key(
            DerivedArtifactId::semantic_artifact(project_read_identity),
            head,
            changed,
            inputs,
            key,
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            memo,
        );
        #[cfg(any(test, feature = "test-support"))]
        if let Some((reference_changed, reference_memo)) = &mut reference {
            let reference_verdict = verify_read_key(
                DerivedArtifactId::semantic_artifact(project_read_identity),
                head,
                reference_changed,
                inputs,
                key,
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                reference_memo,
            );
            assert_eq!(format!("{verdict:?}"), format!("{reference_verdict:?}"));
        }
        matches!(verdict, KeyVerdict::Unchanged)
            || membership_unchanged
                && matches!(
                    key,
                    ReadKey::Lookup {
                        kind: LookupKind::WorkspaceFact,
                        question: LookupQuestion::WorkspaceFact {
                            family: WorkspaceFactFamily::WorkspaceFileInventory
                                | WorkspaceFactFamily::WorkspaceFileListing,
                            ..
                        },
                        ..
                    }
                )
                && matches!(verdict, KeyVerdict::Changed(_))
    })
}

/// The same borrowed discovery view for native readers without a workspace enum.
#[doc(hidden)]
pub fn generation_dependency_discovery_project(analyzer: &dyn IAnalyzer) -> Arc<dyn Project + '_> {
    super::project_read_facade::for_generation(analyzer)
}

#[cfg(test)]
mod pinned_view_tests {
    //! Concurrent tree views and pinned resident views.
    //!
    //! Every test installs `test_support::pinned_view_fixture`, a real
    //! tree-sitter delegate for one language, because this crate's unit tests
    //! do not link the engine's registered language analyzers. The fixture
    //! supplies only the declaration walk; listings, source reads, store
    //! publications, request scopes and cancellations are the production ones.

    use super::*;
    use crate::analyzer::AnalyzerQueryScope;
    use crate::analyzer::i_analyzer::read_attribution_fallback_count;
    use crate::analyzer::test_support::{
        definitions_of, indexed_source_of, pinned_view_fixture, workspace_test_budget,
    };
    use crate::analyzer::tree_sitter_analyzer::PinnedSourceBytes;
    use crate::path_normalization::NormalizePath;
    use brokk_bifrost_core::analyzer::project::FilesystemProject;
    use std::time::Duration;

    struct CountingSourceProject {
        delegate: FilesystemProject,
        reads: Arc<std::sync::Mutex<Vec<Option<usize>>>>,
    }

    impl Project for CountingSourceProject {
        fn root(&self) -> &std::path::Path {
            self.delegate.root()
        }
        fn analyzer_languages(&self) -> BTreeSet<Language> {
            self.delegate.analyzer_languages()
        }
        fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.delegate.all_files()
        }
        fn all_files_with_omissions(
            &self,
        ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
        {
            self.delegate.all_files_with_omissions()
        }
        fn analyzable_files(&self, language: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.delegate.analyzable_files(language)
        }
        fn file_by_rel_path(&self, rel: &std::path::Path) -> Option<ProjectFile> {
            self.delegate.file_by_rel_path(rel)
        }
        fn read_file_snapshot(
            &self,
            file: &ProjectFile,
        ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot> {
            self.reads.lock().unwrap().push(None);
            self.delegate.read_file_snapshot(file)
        }
        fn read_file_snapshot_limited(
            &self,
            file: &ProjectFile,
            max: usize,
        ) -> std::io::Result<Option<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot>>
        {
            self.reads.lock().unwrap().push(Some(max));
            self.delegate.read_file_snapshot_limited(file, max)
        }
    }

    #[test]
    fn pinned_request_owner_prepares_and_refuses_dead_or_moved_owner() {
        use super::super::{ResolutionEnsureOutcome as Resolution, SemanticIrEnsureOutcome as Ir};
        let _fixture = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let file = ProjectFile::new(&root, "app.rb");
        std::fs::write(root.join("app.rb"), "def first; end\n").unwrap();
        let owner = Arc::new(
            WorkspaceAnalyzer::build_persisted_with_budget(
                Arc::new(FilesystemProject::new(&root).unwrap()),
                AnalyzerConfig::default(),
                &workspace_test_budget(),
            )
            .unwrap(),
        );
        let token = crate::CancellationToken::new();
        let bare = owner.pin_current_view(&token).unwrap();
        let view = WorkspaceAnalyzer::pin_installed_request_view(&owner, &token).unwrap();
        let languages = [Language::Ruby];
        let bare_result = bare
            .analyzer()
            .ensure_resolution_for_languages(&languages, &token, &token)
            .unwrap();
        // This analysis-only fixture has no production Ruby backfill rows to
        // prepare. A real Go fixture checks the cold bare-view refusal at the
        // MCP boundary.
        assert!(
            matches!(bare_result, Resolution::Ready(_)),
            "{bare_result:?}"
        );
        assert!(matches!(
            view.analyzer()
                .ensure_resolution_for_languages(&languages, &token, &token)
                .unwrap(),
            Resolution::Ready(_)
        ));
        assert!(matches!(
            view.analyzer()
                .ensure_semantic_ir_for_languages(&languages, &token, &token)
                .unwrap(),
            Ir::Ready(_)
        ));
        std::fs::write(root.join("app.rb"), "def second; end\n").unwrap();
        let replacement = Arc::new(owner.update(&BTreeSet::from([file])));
        assert!(!replacement.has_same_selected_revisions(view.analyzer()));
        let mut moved = view.analyzer().clone();
        if let WorkspaceAnalyzer::Multi(analyzer) = &mut moved {
            analyzer.preparation_owner = Some(Arc::downgrade(&replacement));
        }
        let assert_pinned_rebuild = |workspace: &WorkspaceAnalyzer| {
            let rebuilt = workspace
                .rebuild_with_config_read_only(AnalyzerConfig::default())
                .unwrap();
            assert_eq!(
                rebuilt
                    .analyzer()
                    .project()
                    .read_source(&ProjectFile::new(&root, "app.rb"))
                    .unwrap(),
                "def first; end\n"
            );
        };
        assert_pinned_rebuild(&moved);
        assert!(matches!(
            moved
                .ensure_resolution_for_languages(&languages, &token, &token)
                .unwrap(),
            Resolution::StillPreparing { .. }
        ));
        assert!(matches!(
            moved
                .ensure_semantic_ir_for_languages(&languages, &token, &token)
                .unwrap(),
            Ir::StillPreparing { .. }
        ));
        drop(owner);
        assert_pinned_rebuild(view.analyzer());
        assert!(matches!(
            view.analyzer()
                .ensure_resolution_for_languages(&languages, &token, &token)
                .unwrap(),
            Resolution::StillPreparing { .. }
        ));
        assert!(matches!(
            view.analyzer()
                .ensure_semantic_ir_for_languages(&languages, &token, &token)
                .unwrap(),
            Ir::StillPreparing { .. }
        ));
    }

    #[test]
    fn pinned_rebuild_missing_identity_never_hashes_disk() {
        let _fixture = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("app.rb"), "def present; end\n").unwrap();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            Arc::new(FilesystemProject::new(&root).unwrap()),
            AnalyzerConfig::default(),
            &workspace_test_budget(),
        )
        .unwrap();
        let WorkspaceAnalyzer::Multi(analyzer) = &workspace else {
            panic!("expected Ruby delegate")
        };
        let context = analyzer.build_context().unwrap();
        let mut store = context
            .store_context()
            .for_read_only_second_build(context.project().as_ref());
        store.revision_blobs = Some(Arc::new(RevisionBlobIdentities::closed_selection(
            Vec::new(),
        )));
        let file = ProjectFile::new(&root, "app.rb");
        let plan = super::super::tree_sitter_analyzer::TreeSitterAnalyzerCore::resolve_live_oids(
            context.project().as_ref(),
            std::slice::from_ref(&file),
            &store,
            false,
        )
        .unwrap();
        assert!(plan.oids.is_empty());
        assert!(plan.incomplete.contains(&file));
        assert!(plan.refused.is_empty());
    }

    #[test]
    fn pinned_selected_length_survives_same_oid_refresh() {
        use brokk_bifrost_store_api::liveness::{LivePathEntry, LivePathMap};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("a.rb"), b"abcdef").unwrap();
        let file = ProjectFile::new(&root, "a.rb");
        let contained = brokk_bifrost_core::contained_read::ContainedRoot::open(&root).unwrap();
        let resolved = brokk_bifrost_core::gitblob::hash_working_file(&contained, file.rel_path())
            .unwrap()
            .unwrap();
        let map = LivePathMap::trust_filesystem_generation();
        map.refresh([LivePathEntry::filesystem_hashed(file.clone(), resolved.oid)]);
        assert_eq!(map.snapshot().selected_byte_len(&file, resolved.oid), None);
        map.refresh([LivePathEntry::filesystem_hashed_with_stat(
            file.clone(),
            resolved.oid,
            resolved.stat.clone(),
        )]);
        assert_eq!(
            map.snapshot().selected_byte_len(&file, resolved.oid),
            Some(6)
        );
        map.refresh([LivePathEntry::filesystem_hashed(file.clone(), resolved.oid)]);
        assert_eq!(
            map.snapshot().selected_byte_len(&file, resolved.oid),
            Some(6)
        );
        map.replace_all([LivePathEntry::filesystem_hashed(file.clone(), resolved.oid)]);
        assert_eq!(
            map.snapshot().selected_byte_len(&file, resolved.oid),
            Some(6)
        );
        let git_index_map = LivePathMap::trust_filesystem_generation();
        git_index_map.refresh([LivePathEntry::filesystem_with_stat(
            file.clone(),
            resolved.oid,
            resolved.stat,
        )]);
        assert_eq!(
            git_index_map
                .snapshot()
                .selected_byte_len(&file, resolved.oid),
            Some(6)
        );
        let other = git2::Oid::hash_object(git2::ObjectType::Blob, b"other").unwrap();
        assert_eq!(map.snapshot().selected_byte_len(&file, other), None);
        map.refresh([LivePathEntry::filesystem_hashed(file.clone(), other)]);
        assert_eq!(map.snapshot().selected_byte_len(&file, other), None);
    }

    #[test]
    fn policy_rebuild_uses_an_isolated_workspace_projection() {
        let _fixture = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("app.rb"), "def before_edit\nend\n").unwrap();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            Arc::new(FilesystemProject::new(&root).unwrap()),
            AnalyzerConfig::default(),
            &workspace_test_budget(),
        )
        .unwrap();
        let before = workspace.workspace_selected_snapshots();
        std::fs::write(root.join("app.rb"), "def after_edit\nend\n").unwrap();
        let policy = workspace
            .rebuild_with_config_read_only(AnalyzerConfig::default())
            .unwrap();
        let selected = policy.workspace_selected_snapshots();
        assert!(!before.is_empty());
        assert!(!selected.is_empty());
        assert!(before.values().all(|old| {
            selected
                .values()
                .all(|new| old.workspace_id != new.workspace_id)
        }));
        workspace.require_current_source_heads().unwrap();
    }

    #[test]
    fn pinned_view_refuses_store_publication() {
        let _fixture = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("app.rb"), "def before_edit\nend\n").unwrap();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            Arc::new(FilesystemProject::new(&root).unwrap()),
            AnalyzerConfig::default(),
            &workspace_test_budget(),
        )
        .unwrap();
        let pinned = workspace
            .pin_current_view(&crate::CancellationToken::new())
            .unwrap();
        let error = match pinned.analyzer().begin_pending_candidate_fence() {
            Err(error) => error,
            Ok(_) => panic!("pinned view admitted a publication"),
        };
        assert_eq!(
            error.kind(),
            brokk_bifrost_core::analyzer::store_error::StoreErrorKind::ReadOnlyWorkspace
        );
        let app = ProjectFile::new(root.clone(), "app.rb");
        std::fs::write(root.join("app.rb"), "def after_edit\nend\n").unwrap();
        let updated = workspace.update(&BTreeSet::from([app]));
        assert!(!definitions_of(&updated, "after_edit").is_empty());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16342: pinned policy views lost warm listings or shared them across generations"
    )]
    fn pinned_listing_cache_stays_with_its_generation() {
        let _fixture = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("workspace");
        std::fs::create_dir(&root).unwrap();
        // Normalize the canonical root as `FilesystemProject` does: Windows
        // spells it verbatim (`\\?\C:\...`), which no project path matches.
        let root = root.canonicalize().unwrap().normalize();
        std::fs::write(root.join("before.rb"), "def before\nend\n").unwrap();
        brokk_bifrost_core::analyzer::project::age_ignore_test_inputs(&root);
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            Arc::new(FilesystemProject::new(&root).unwrap()),
            AnalyzerConfig::default(),
            &workspace_test_budget(),
        )
        .unwrap();
        let original_delegate = pinned_view_fixture::pinned_analyzer(&workspace)
            .expect("the fixture built a Ruby delegate");
        let pinned = workspace
            .pin_current_view(&crate::CancellationToken::new())
            .unwrap();
        let listing = |analyzer: &WorkspaceAnalyzer| {
            let _scope = AnalyzerQueryScope::new(analyzer.analyzer());
            analyzer
                .analyzer()
                .analyzed_files()
                .into_iter()
                .map(|file| file.rel_path().to_path_buf())
                .collect::<BTreeSet<_>>()
        };
        let pinned_delegate = pinned_view_fixture::pinned_analyzer(pinned.analyzer())
            .expect("the fixture built a Ruby delegate");
        assert!(
            !Arc::ptr_eq(
                &pinned_delegate.store_context.live_paths,
                &original_delegate.store_context.live_paths,
            ),
            "the pinned view detaches from the original live-path projection"
        );
        std::fs::write(root.join("after.rb"), "def after\nend\n").unwrap();
        brokk_bifrost_core::analyzer::project::age_ignore_test_inputs(&root);
        let update_files = BTreeSet::from([ProjectFile::new(root.clone(), "after.rb")]);
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let (pinned_listing, updated) = std::thread::scope(|scope| {
            let update = scope.spawn(|| {
                barrier.wait();
                workspace.update(&update_files)
            });
            barrier.wait();
            // Start the cold pinned listing alongside the public update. The
            // pinned answer must remain the old generation whichever finishes first.
            let pinned_listing = listing(pinned.analyzer());
            (pinned_listing, update.join().unwrap())
        });
        assert_eq!(pinned_listing, BTreeSet::from([PathBuf::from("before.rb")]));
        assert_eq!(
            listing(&updated),
            BTreeSet::from([PathBuf::from("before.rb"), PathBuf::from("after.rb")])
        );

        let live_delegate = pinned_view_fixture::pinned_analyzer(&updated)
            .expect("the fixture built a Ruby delegate");
        assert!(
            !Arc::ptr_eq(
                &pinned_delegate.store_context.live_paths,
                &live_delegate.store_context.live_paths,
            ),
            "the pinned view owns a detached live-path projection"
        );
        assert_eq!(
            pinned_delegate
                .store_context
                .live_paths
                .snapshot()
                .all_paths()
                .map(ProjectFile::abs_path)
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([root.join("before.rb")]),
            "the pinned projection contains only its indexed generation"
        );
        assert_eq!(
            live_delegate
                .store_context
                .live_paths
                .snapshot()
                .all_paths()
                .map(ProjectFile::abs_path)
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([root.join("before.rb"), root.join("after.rb")]),
            "the live projection advances with its successor"
        );

        assert_eq!(
            listing(pinned.analyzer()),
            BTreeSet::from([PathBuf::from("before.rb")])
        );
    }

    #[test]
    fn scoped_persisted_session_heads_survive_forced_gc() {
        let _fixture = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = git2::Repository::init(&root).unwrap();
        std::fs::write(root.join("app.rb"), "def scoped_session\nend\n").unwrap();
        crate::test_support::commit_all(&repo, "scoped workspace base");

        let workspace = WorkspaceAnalyzer::build_scoped_persisted(
            Arc::new(FilesystemProject::new(&root).unwrap()),
            AnalyzerConfig::default(),
        )
        .expect("the scoped persisted workspace builds");
        let db_path = workspace
            .persisted_store_path()
            .expect("the scoped workspace uses a persistent store");
        assert!(db_path.is_file(), "the analyzer store is file-backed");
        assert!(
            !workspace.workspace_selected_snapshots().is_empty(),
            "the scoped session selected workspace heads"
        );
        workspace
            .require_current_source_heads()
            .expect("the scoped session published its selected heads");

        brokk_bifrost_core::cache_gc::force_gc(&db_path, &repo, &root)
            .expect("forced GC completes while the scoped session is live");

        workspace
            .require_current_source_heads()
            .expect("forced GC preserves every selected scoped session head");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16779: source pinning did not poll cancellation while visiting files"
    )]
    fn source_pin_polls_cancellation_in_the_file_loop() {
        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("app.rb"), "def app\nend\n").unwrap();
        let budget = workspace_test_budget();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            Arc::new(FilesystemProject::new(&root).unwrap()),
            AnalyzerConfig::default(),
            &budget,
        )
        .unwrap();
        let mut analyzer = pinned_view_fixture::pinned_analyzer(&workspace)
            .unwrap()
            .clone_pinned_view();
        let file = ProjectFile::new(root.clone(), "app.rb");
        let oid = analyzer.indexed_live_snapshot.oid_for_path(&file).unwrap();
        analyzer.store_context.live_paths.refresh([
            crate::analyzer::store::liveness::LivePathEntry::overlay(file, oid),
        ]);
        analyzer.indexed_live_snapshot = analyzer.store_context.live_paths.snapshot();
        let token = crate::CancellationToken::cancel_after_checks_for_test(2);
        let listing = analyzer.generation_membership().listing().cloned();
        let paths = crate::analyzer::PinnedPathIndex::new(&root, &listing, &budget);
        let error = analyzer
            .pin_source_bytes_for_view(&budget, &paths, &token)
            .unwrap_err();
        assert!(error.is_cancelled(), "{error}");
        assert!(token.cancel_after_checks_tripped_for_test());
    }

    #[test]
    fn pinned_view_survives_concurrent_live_update_and_dirty_disk_edit() {
        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = git2::Repository::init(&root).unwrap();
        std::fs::write(
            root.join("committed.rb"),
            "def committed_symbol\n  0\nend\n",
        )
        .unwrap();
        crate::test_support::commit_all(&repo, "clean base");
        // The fixture's dirty file is written after the commit, so it exists
        // only on disk and only in the working-tree identity.
        std::fs::write(root.join("app.rb"), "def before_edit\n  1\nend\n").unwrap();
        let project = Arc::new(FilesystemProject::new(&root).unwrap());
        let budget = workspace_test_budget();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            project,
            AnalyzerConfig::default(),
            &budget,
        )
        .expect("the live workspace builds");
        let app = ProjectFile::new(root.clone(), "app.rb");
        let committed = ProjectFile::new(root.clone(), "committed.rb");
        let before_oid = {
            let live = pinned_view_fixture::pinned_analyzer(&workspace)
                .expect("the fixture built a python delegate");
            let _scope = AnalyzerQueryScope::new(workspace.analyzer());
            live.resolve_live_oid_for_file(&app)
        };
        assert!(before_oid.is_some(), "the dirty file is indexed");

        let pinned = workspace
            .pin_current_view(&crate::CancellationToken::new())
            .expect("the resident view pins");
        let fallbacks_before = read_attribution_fallback_count();
        let pinned_bytes = pinned.pinned_source_bytes().expect("live view");
        assert!(
            pinned_bytes.is_empty(),
            "disk source is filled on first read"
        );
        assert!(pinned_bytes.oid_for(&committed).is_none());
        assert_eq!(pinned_bytes.retained_bytes(), 0);
        assert!(pinned.analyzer().pins_source_against_live_disk());
        assert_eq!(
            indexed_source_of(pinned.analyzer(), &app).as_deref(),
            Some("def before_edit\n  1\nend\n")
        );

        // The working tree moves on while the view is held.
        std::fs::write(root.join("app.rb"), "def after_edit\n  2\nend\n").unwrap();
        let updated = workspace.update(&BTreeSet::from([app.clone()]));

        assert_eq!(
            definitions_of(&updated, "after_edit")
                .iter()
                .map(crate::CodeUnit::identifier)
                .collect::<Vec<_>>(),
            ["after_edit"],
            "the live analyzer follows the edit"
        );
        assert!(definitions_of(&updated, "before_edit").is_empty());
        assert_eq!(
            indexed_source_of(&updated, &app).as_deref(),
            Some("def after_edit\n  2\nend\n")
        );

        assert_eq!(
            definitions_of(pinned.analyzer(), "before_edit")
                .iter()
                .map(crate::CodeUnit::identifier)
                .collect::<Vec<_>>(),
            ["before_edit"],
            "the pinned view keeps the generation it was built from"
        );
        assert!(
            definitions_of(pinned.analyzer(), "after_edit").is_empty(),
            "the pinned view never answers the successor's declarations"
        );
        assert_eq!(
            indexed_source_of(pinned.analyzer(), &app).as_deref(),
            Some("def before_edit\n  1\nend\n")
        );
        let pinned_delegate = pinned_view_fixture::pinned_analyzer(pinned.analyzer())
            .expect("the fixture built a python delegate");
        assert_eq!(
            pinned_delegate.file_source(&app).as_deref(),
            Some("def before_edit\n  1\nend\n"),
            "the pinned source read must keep the selected identity"
        );
        let live_delegate = pinned_view_fixture::pinned_analyzer(&updated)
            .expect("the fixture built a python delegate");
        assert!(
            !Arc::ptr_eq(
                &pinned_delegate.relational_workspace_snapshots,
                &live_delegate.relational_workspace_snapshots,
            ),
            "a pinned view owns its selected-snapshot cell"
        );
        assert_eq!(read_attribution_fallback_count() - fallbacks_before, 0);

        drop(pinned);
        // Releasing the view releases what it retained; the live analyzer is
        // unaffected and still answers its own generation.
        assert_eq!(
            indexed_source_of(&updated, &app).as_deref(),
            Some("def after_edit\n  2\nend\n")
        );

        // A clean checkout pins nothing at all: every tracked file's blob is
        // already in the object database, so a pinned view costs zero extra
        // source bytes.
        crate::test_support::commit_all(&repo, "commit the edited tree");
        let clean = WorkspaceAnalyzer::build_persisted_with_budget(
            Arc::new(FilesystemProject::new(&root).unwrap()),
            AnalyzerConfig::default(),
            &budget,
        )
        .expect("the clean workspace builds");
        let clean_pinned = clean
            .pin_current_view(&crate::CancellationToken::new())
            .expect("the clean view pins");
        assert!(
            clean_pinned
                .pinned_source_bytes()
                .is_some_and(PinnedSourceBytes::is_empty),
            "a clean Git checkout captures no overlay source bytes"
        );
        assert!(clean_pinned.analyzer().pins_source_against_live_disk());
        assert_eq!(
            indexed_source_of(clean_pinned.analyzer(), &app).as_deref(),
            Some("def after_edit\n  2\nend\n")
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16342: a cold pinned structural query read the successor working tree"
    )]
    fn cold_pinned_view_never_reads_the_successor_working_tree() {
        use crate::analyzer::tree_sitter_analyzer::{
            PreparedSourceOrigin, PreparedSyntaxPreparation, PreparedSyntaxSource,
            prepare_exact_syntax_tree,
        };

        const BEFORE: &str = "def before_edit\n  1\nend\n";
        const AFTER: &str = "def after_edit\n  2\nend\n";

        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = git2::Repository::init(&root).unwrap();
        std::fs::write(
            root.join("committed.rb"),
            "def committed_symbol\n  0\nend\n",
        )
        .unwrap();
        crate::test_support::commit_all(&repo, "clean base");
        // Written after the commit: the first read must verify and share the
        // generation's exact bytes before the working tree changes.
        std::fs::write(root.join("app.rb"), BEFORE).unwrap();
        let project = Arc::new(FilesystemProject::new(&root).unwrap());
        let budget = workspace_test_budget();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            project,
            AnalyzerConfig::default(),
            &budget,
        )
        .expect("the live workspace builds");
        let app = ProjectFile::new(root.clone(), "app.rb");
        let before_oid = {
            let live = pinned_view_fixture::pinned_analyzer(&workspace)
                .expect("the fixture built a python delegate");
            let _scope = AnalyzerQueryScope::new(workspace.analyzer());
            live.resolve_live_oid_for_file(&app)
        };
        assert!(before_oid.is_some(), "the dirty file is indexed");

        // Pin without running any structural or prepared-syntax query first.
        // The first source read fills the shared cache before the edit.
        let pinned = workspace
            .pin_current_view(&crate::CancellationToken::new())
            .expect("the resident view pins");
        let delegate = pinned_view_fixture::pinned_analyzer(pinned.analyzer())
            .expect("the fixture built a python delegate");
        assert!(delegate.pins_source_against_live_disk());
        let retained = delegate.pinned_source_bytes().expect("live view");
        assert!(retained.is_empty(), "disk source is filled on first read");
        assert_eq!(delegate.project().read_source(&app).unwrap(), BEFORE);

        // The successor generation overwrites the very file this view indexed.
        std::fs::write(root.join("app.rb"), AFTER).unwrap();
        let updated = workspace.update(&BTreeSet::from([app.clone()]));
        let live = pinned_view_fixture::pinned_analyzer(&updated)
            .expect("the fixture built a python delegate");
        assert_eq!(
            live.project()
                .read_source(&app)
                .expect("the live project reads its successor"),
            AFTER
        );

        // A completely cold pinned query answers generation 1: the direct
        // project snapshot, the prepared-source resolution and the prepared
        // syntax tree all use the retained bytes.
        let direct = delegate
            .project()
            .read_source_snapshot(&app)
            .expect("the pinned project answers its own generation");
        assert_eq!(direct.source(), BEFORE);
        assert_eq!(Some(direct.oid()), before_oid);
        assert_eq!(
            delegate
                .project()
                .read_source(&app)
                .expect("the pinned project reads its own bytes"),
            BEFORE
        );
        assert!(
            delegate
                .project()
                .read_source_snapshot_limited(&app, BEFORE.len())
                .expect("a fitting pinned read succeeds")
                .is_some_and(|snapshot| snapshot.source() == BEFORE)
        );
        assert!(
            delegate
                .project()
                .read_source_snapshot_limited(&app, BEFORE.len() - 1)
                .expect("an oversized pinned read is not an I/O failure")
                .is_none(),
            "a pinned bounded read respects the caller's limit"
        );

        let (resolved_oid, resolved) = delegate
            .source_snapshot_limited(&app, 1 << 20)
            .expect("the pinned preference resolves")
            .expect("the pinned source is available");
        assert_eq!(Some(resolved_oid), before_oid);
        assert_eq!(resolved.source(), BEFORE);

        let prepared = prepare_exact_syntax_tree(
            &pinned_view_fixture::FixtureAdapter,
            &app,
            PreparedSyntaxSource::Exact(Arc::from(resolved.source())),
            PreparedSourceOrigin::Disk,
            None,
            std::time::Instant::now() + Duration::from_secs(60),
        );
        match prepared {
            PreparedSyntaxPreparation::Complete(Some(tree)) => assert_eq!(tree.source(), BEFORE),
            _ => panic!("the pinned source must prepare exactly"),
        }

        drop(pinned);
        assert_eq!(
            indexed_source_of(&updated, &app).as_deref(),
            Some(AFTER),
            "the live analyzer answers generation 2"
        );

        // A clean Git checkout still pins zero source bytes: every committed
        // blob is already readable from the object database.
        crate::test_support::commit_all(&repo, "commit the successor");
        let clean = WorkspaceAnalyzer::build_persisted_with_budget(
            Arc::new(FilesystemProject::new(&root).unwrap()),
            AnalyzerConfig::default(),
            &budget,
        )
        .expect("the clean workspace builds");
        let clean_pinned = clean
            .pin_current_view(&crate::CancellationToken::new())
            .expect("the clean view pins");
        assert!(
            clean_pinned
                .pinned_source_bytes()
                .is_some_and(PinnedSourceBytes::is_empty),
            "a clean Git checkout captures no overlay source bytes"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16342: a pinned view answered path queries from the successor working tree"
    )]
    fn pinned_view_freezes_path_observations_with_its_source_bytes() {
        use brokk_bifrost_core::analyzer::project::SelectedPathAbsence;
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;

        const BEFORE: &str = "def pinned_target\n  1\nend\n";

        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        // Normalize the canonical root as `FilesystemProject` does: Windows
        // spells it verbatim (`\\?\C:\...`), which no project path matches.
        let root = temp.path().canonicalize().unwrap().normalize();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/target.rb"), BEFORE).unwrap();
        let project = Arc::new(FilesystemProject::new(&root).unwrap());
        let budget = workspace_test_budget();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            project,
            AnalyzerConfig::default(),
            &budget,
        )
        .expect("the live workspace builds");
        let pinned = workspace
            .pin_current_view(&crate::CancellationToken::new())
            .expect("the resident view pins");
        let target = ProjectFile::new(root.clone(), "src/target.rb");

        // The successor generation removes the file and its only directory.
        std::fs::remove_file(root.join("src/target.rb")).unwrap();
        std::fs::remove_dir(root.join("src")).unwrap();
        let _updated = workspace.update(&BTreeSet::from([target.clone()]));
        #[cfg(unix)]
        {
            std::fs::create_dir_all(root.join("src")).unwrap();
            std::os::unix::fs::symlink(temp.path().parent().unwrap(), root.join("src/target.rb"))
                .unwrap();
        }

        let analyzer = pinned.analyzer().analyzer();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let project = analyzer.project();
        let fallbacks_before = read_attribution_fallback_count();

        let (file, kind) = project.lookup_literal(Path::new("src/target.rb"));
        assert_eq!(kind, WorkspacePathKind::File);
        let file = file.expect("the pinned listing still selects the target");
        assert_eq!(file, target);
        assert_eq!(
            project.source_path_refusal(Path::new("src/target.rb")),
            None
        );
        assert!(
            !project
                .entry_is_symlink(Path::new("src/target.rb"))
                .unwrap()
        );
        assert_eq!(
            project.open_disk_file(&file).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            project.observe_rel_path(Path::new("src/target.rb")).kind,
            WorkspacePathKind::File
        );
        assert_eq!(
            project
                .observe_absolute_path(&root.join("src/target.rb"))
                .expect("the pinned root still owns the coordinate")
                .kind,
            WorkspacePathKind::File
        );
        assert_eq!(
            project.path_kind(Path::new("src/target.rb")),
            WorkspacePathKind::File
        );
        assert_eq!(
            project.observe_directory(Path::new("src")),
            WorkspacePathKind::Directory
        );
        assert!(project.has_directory(Path::new("src")));
        assert!(
            project
                .directory_entries(Path::new("src"))
                .expect("the frozen listing names the directory")
                .contains_key(&target)
        );
        assert_eq!(
            project.read_source_snapshot(&file).unwrap().source(),
            BEFORE
        );
        assert_ne!(
            project.probe_selected_path_absence(Path::new("src/target.rb")),
            SelectedPathAbsence::Absent
        );
        assert_eq!(read_attribution_fallback_count() - fallbacks_before, 0);
        let fallbacks_before = read_attribution_fallback_count();
        let (_, reads) =
            super::super::i_analyzer::capture_with_read_ledger_scope(analyzer, None, || {
                let (file, kind) = project.lookup_literal(Path::new("src/target.rb"));
                assert_eq!(kind, WorkspacePathKind::File);
                project.read_source_snapshot(&file.unwrap()).unwrap();
            });
        assert!(reads.keys().iter().any(|key| matches!(key, crate::analyzer::ReadKey::File { rel_path, .. } if rel_path.as_ref() == "src/target.rb")), "{:?}", reads.keys());
        assert!(
            reads
                .keys()
                .iter()
                .any(|key| matches!(key, crate::analyzer::ReadKey::Lookup { .. })),
            "{:?}",
            reads.keys()
        );
        assert_eq!(reads.unattributed_reads(), 0);
        assert_eq!(read_attribution_fallback_count() - fallbacks_before, 0);
    }

    #[test]
    fn pinned_lazy_missing_source_refuses_ledger_publication() {
        use crate::analyzer::IAnalyzer;
        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("app.rb"), "def old_name\nend\n").unwrap();
        let budget = workspace_test_budget();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            Arc::new(FilesystemProject::new(&root).unwrap()),
            AnalyzerConfig::default(),
            &budget,
        )
        .unwrap();
        let file = ProjectFile::new(root.clone(), "app.rb");
        let mut pin = pinned_view_fixture::pinned_analyzer(&workspace)
            .unwrap()
            .clone_pinned_view();
        let oid = pin.indexed_live_snapshot.oid_for_path(&file).unwrap();
        let unlisted = ProjectFile::new(root.clone(), "unlisted.rb");
        let unlisted_oid =
            git2::Oid::hash_object(git2::ObjectType::Blob, b"def unlisted\nend\n").unwrap();
        pin.store_context.live_paths.refresh([
            crate::analyzer::store::liveness::LivePathEntry::overlay(
                unlisted.clone(),
                unlisted_oid,
            ),
        ]);
        pin.indexed_live_snapshot = pin.store_context.live_paths.snapshot();
        pin.clear_retained_file_states_for_test();
        let listing = pin.generation_membership().listing().cloned();
        let paths = crate::analyzer::PinnedPathIndex::new(&root, &listing, &budget);
        pin.pin_source_bytes_for_view(&budget, &paths, &crate::CancellationToken::new())
            .unwrap();
        let error = pin.project().read_source(&unlisted).unwrap_err();
        assert!(
            brokk_bifrost_core::analyzer::project_reads::pinned_bytes_unavailable(&error),
            "{error}"
        );
        std::fs::write(root.join("app.rb"), "def new_name\nend\n").unwrap();
        let (completion, ledger) =
            super::super::i_analyzer::capture_with_read_ledger_scope(&pin, None, || {
                assert!(pin.file_source(&file).is_none());
                pin.current_query_read_completion()
            });
        let reason = completion.expect_err("unavailable source reports a reason");
        assert!(matches!(
            reason,
            crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(_)
        ));
        assert!(reason.execution_cause().is_some());
        assert!(
            ledger.publishable_keys().is_none(),
            "execution-dependent reads cannot be persisted"
        );
        assert!(!pin.pinned_source_cache_contains_for_test(oid));
    }

    #[test]
    fn pinned_git_blob_source_limit_matches_captured_source() {
        use crate::analyzer::tree_sitter_analyzer::PreparedSourceFailure;
        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = git2::Repository::init(&root).unwrap();
        let source = "def oversized_source\n  1234567890\nend\n";
        std::fs::write(root.join("app.rb"), source).unwrap();
        crate::test_support::commit_all(&repo, "base");
        let budget = workspace_test_budget();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            Arc::new(FilesystemProject::new(&root).unwrap()),
            AnalyzerConfig::default(),
            &budget,
        )
        .unwrap();
        let file = ProjectFile::new(root.clone(), "app.rb");
        let mut pin = pinned_view_fixture::pinned_analyzer(&workspace)
            .unwrap()
            .clone_pinned_view();
        pin.clear_retained_file_states_for_test();
        let oid = pin.indexed_live_snapshot.oid_for_path(&file).unwrap();
        let listing = pin.generation_membership().listing().cloned();
        let paths = crate::analyzer::PinnedPathIndex::new(&root, &listing, &budget);
        pin.pin_source_bytes_for_view(&budget, &paths, &crate::CancellationToken::new())
            .unwrap();
        assert!(pin.pinned_source_bytes().unwrap().is_empty());
        assert!(!pin.pinned_source_cache_contains_for_test(oid));
        let limit = source.len() - 1;
        assert!(matches!(
            pin.source_snapshot_limited(&file, limit),
            Err(PreparedSourceFailure::Exceeded(_))
        ));
        assert!(!pin.pinned_source_cache_contains_for_test(oid));
        let resolved = pin
            .pinned_source_bytes()
            .unwrap()
            .resolve(&file, oid, None)
            .unwrap();
        let super::super::tree_sitter_analyzer::PinnedResolve::Loaded(resolved) = resolved else {
            panic!("source must load")
        };
        assert_eq!(resolved.snapshot.source(), source);
        assert!(matches!(
            pin.source_snapshot_limited(&file, limit),
            Err(PreparedSourceFailure::Exceeded(_))
        ));

        let mut captured = pinned_view_fixture::pinned_analyzer(&workspace)
            .unwrap()
            .clone_pinned_view();
        captured.store_context.live_paths.refresh([
            crate::analyzer::store::liveness::LivePathEntry::overlay(file.clone(), oid),
        ]);
        captured.indexed_live_snapshot = captured.store_context.live_paths.snapshot();
        captured
            .pin_source_bytes_for_view(&budget, &paths, &crate::CancellationToken::new())
            .unwrap();
        assert_eq!(captured.pinned_source_bytes().unwrap().len(), 1);
        assert!(matches!(
            captured.source_snapshot_limited(&file, limit),
            Err(PreparedSourceFailure::Exceeded(_))
        ));
    }

    #[test]
    fn pinned_large_non_git_source_limit_is_consistent() {
        use crate::analyzer::tree_sitter_analyzer::PreparedSourceFailure;
        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let source = format!(
            "# {}\ndef app\nend\n",
            "a".repeat(super::super::source_admission::MAX_SOURCE_BYTES + 1)
        );
        std::fs::write(root.join("app.rb"), &source).unwrap();
        let budget = workspace_test_budget();
        let reads = Arc::new(std::sync::Mutex::new(Vec::new()));
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            Arc::new(CountingSourceProject {
                delegate: FilesystemProject::new(&root).unwrap(),
                reads: Arc::clone(&reads),
            }),
            AnalyzerConfig::default(),
            &budget,
        )
        .unwrap();
        let file = ProjectFile::new(root.clone(), "app.rb");
        let mut pin = pinned_view_fixture::pinned_analyzer(&workspace)
            .unwrap()
            .clone_pinned_view();
        pin.clear_retained_file_states_for_test();
        let oid = pin
            .indexed_live_snapshot
            .oid_for_path(&file)
            .expect("file indexed");
        let listing = pin.generation_membership().listing().cloned();
        let paths = crate::analyzer::PinnedPathIndex::new(&root, &listing, &budget);
        pin.pin_source_bytes_for_view(&budget, &paths, &crate::CancellationToken::new())
            .unwrap();
        assert!(pin.pinned_source_bytes().unwrap().is_empty());
        assert!(!pin.pinned_source_cache_contains_for_test(oid));
        assert_eq!(
            pin.indexed_live_snapshot.selected_byte_len(&file, oid),
            Some(source.len() as u64)
        );
        reads.lock().unwrap().clear();
        assert!(matches!(
            pin.source_snapshot_limited(&file, 1),
            Err(PreparedSourceFailure::Exceeded(_))
        ));
        assert!(
            reads.lock().unwrap().is_empty(),
            "known oversize must not read the body"
        );
        assert!(!pin.pinned_source_cache_contains_for_test(oid));
        assert!(matches!(
            pin.source_snapshot_limited(&file, source.len() - 1),
            Err(PreparedSourceFailure::Exceeded(_))
        ));
        let loaded = pin
            .pinned_source_bytes()
            .unwrap()
            .resolve(&file, oid, None)
            .unwrap();
        let super::super::tree_sitter_analyzer::PinnedResolve::Loaded(record) = loaded else {
            panic!("unbounded source must load")
        };
        assert_eq!(record.snapshot.source(), source);
        for limit in [usize::MAX, source.len()] {
            assert!(matches!(
                pin.source_snapshot_limited(&file, limit),
                Ok(Some(_))
            ));
        }
        assert!(matches!(
            pin.source_snapshot_limited(&file, source.len() - 1),
            Err(PreparedSourceFailure::Exceeded(_))
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22519: resolution backfill probed Git twice after a pinned miss"
    )]
    fn pinned_source_len_and_stale_live_read_fail_closed() {
        use crate::analyzer::resolution_backfill::ResolutionBackfillProvider;
        use brokk_bifrost_store_api::liveness::{LivePathEntry, LivePathMap};
        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let source = "def a; end\n";
        std::fs::write(root.join("app.rb"), source).unwrap();
        let reads = Arc::new(std::sync::Mutex::new(Vec::new()));
        let budget = workspace_test_budget();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            Arc::new(CountingSourceProject {
                delegate: FilesystemProject::new(&root).unwrap(),
                reads: Arc::clone(&reads),
            }),
            AnalyzerConfig::default(),
            &budget,
        )
        .unwrap();
        let file = ProjectFile::new(root.clone(), "app.rb");
        let mut pin = pinned_view_fixture::pinned_analyzer(&workspace)
            .unwrap()
            .clone_pinned_view();
        pin.clear_retained_file_states_for_test();
        let oid = pin.indexed_live_snapshot.oid_for_path(&file).unwrap();
        assert_eq!(
            pin.indexed_live_snapshot.selected_byte_len(&file, oid),
            Some(source.len() as u64)
        );
        let listing = pin.generation_membership().listing().cloned();
        let paths = crate::analyzer::PinnedPathIndex::new(&root, &listing, &budget);
        pin.pin_source_bytes_for_view(&budget, &paths, &crate::CancellationToken::new())
            .unwrap();
        std::fs::write(root.join("app.rb"), "x".repeat(4096)).unwrap();
        reads.lock().unwrap().clear();
        assert_eq!(
            pin.project().source_len(&file).unwrap(),
            Some(source.len() as u64)
        );
        assert!(reads.lock().unwrap().is_empty());
        assert!(matches!(
            pin.source_snapshot_limited(&file, source.len()),
            Ok(None)
        ));
        let outcome = pin
            .pinned_source_bytes()
            .unwrap()
            .resolve(&file, oid, None)
            .unwrap();
        assert!(matches!(
            outcome,
            super::super::tree_sitter_analyzer::PinnedResolve::Unavailable
        ));
        assert_eq!(
            *reads.lock().unwrap(),
            vec![Some(source.len()), Some(source.len())]
        );
        assert!(!pin.pinned_source_cache_contains_for_test(oid));

        let map = LivePathMap::trust_filesystem_generation();
        map.refresh([LivePathEntry::filesystem_hashed(file.clone(), oid)]);
        let mut unknown = pinned_view_fixture::pinned_analyzer(&workspace)
            .unwrap()
            .clone_pinned_view();
        unknown.clear_retained_file_states_for_test();
        unknown.indexed_live_snapshot = map.snapshot();
        unknown
            .pin_source_bytes_for_view(&budget, &paths, &crate::CancellationToken::new())
            .unwrap();
        reads.lock().unwrap().clear();
        let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "ruby");
        let before = unknown.pinned_git_probes_for_test();
        assert!(
            unknown
                .prepare_resolution(&file, &key, source.len(), &crate::CancellationToken::new())
                .unwrap()
                .is_none()
        );
        assert_eq!(unknown.pinned_git_probes_for_test() - before, 1);

        let before = unknown.pinned_git_probes_for_test();
        assert!(matches!(
            unknown
                .pinned_source_bytes()
                .unwrap()
                .resolve(&file, oid, None)
                .unwrap(),
            super::super::tree_sitter_analyzer::PinnedResolve::Unavailable
        ));
        assert_eq!(unknown.pinned_git_probes_for_test() - before, 1);
        reads.lock().unwrap().clear();
        assert_eq!(
            unknown.project().source_len(&file).unwrap_err().kind(),
            std::io::ErrorKind::Unsupported
        );
        assert!(reads.lock().unwrap().is_empty());
    }

    #[test]
    fn pinned_verified_binary_raw_readers() {
        use super::super::tree_sitter_analyzer::PinnedResolve;
        let _rules = pinned_view_fixture::install();
        for git in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().canonicalize().unwrap();
            let binary = b"\xff\xfea\0\n";
            std::fs::write(root.join("app.rb"), binary).unwrap();
            if git {
                let repo = git2::Repository::init(&root).unwrap();
                crate::test_support::commit_all(&repo, "binary");
            }
            let reads = Arc::new(std::sync::Mutex::new(Vec::new()));
            let budget = workspace_test_budget();
            let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
                Arc::new(CountingSourceProject {
                    delegate: FilesystemProject::new(&root).unwrap(),
                    reads: Arc::clone(&reads),
                }),
                AnalyzerConfig::default(),
                &budget,
            )
            .unwrap();
            let pinned = workspace
                .pin_current_view(&crate::CancellationToken::new())
                .unwrap();
            let delegate = pinned_view_fixture::pinned_analyzer(pinned.analyzer()).unwrap();
            let file = ProjectFile::new(root.clone(), "app.rb");
            let oid = delegate.indexed_live_snapshot.oid_for_path(&file).unwrap();
            let resolved = delegate
                .pinned_source_bytes()
                .unwrap()
                .resolve(&file, oid, None)
                .unwrap();
            assert!(
                matches!(resolved, PinnedResolve::Binary(raw) if raw.oid() == oid && raw.bytes() == binary)
            );
            reads.lock().unwrap().clear();
            assert_eq!(
                delegate
                    .project()
                    .read_file_snapshot(&file)
                    .unwrap()
                    .bytes(),
                binary
            );
            if !git {
                assert_eq!(reads.lock().unwrap().len(), 1);
            }
            reads.lock().unwrap().clear();
            assert_eq!(
                delegate
                    .project()
                    .read_file_snapshot_limited(&file, binary.len())
                    .unwrap()
                    .unwrap()
                    .bytes(),
                binary
            );
            if !git {
                assert_eq!(reads.lock().unwrap().len(), 1);
            }
            reads.lock().unwrap().clear();
            assert_eq!(delegate.project().read_disk_bytes(&file).unwrap(), binary);
            if !git {
                assert_eq!(reads.lock().unwrap().len(), 1);
            }
            assert!(matches!(
                delegate.source_snapshot_limited(&file, binary.len()),
                Err(
                    super::super::tree_sitter_analyzer::PreparedSourceFailure::Refused(
                        crate::analyzer::semantic::source_admission::SourceAdmissionRefusal::Binary
                    )
                )
            ));
            let error = delegate.project().read_source_snapshot(&file).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            assert!(!delegate.pinned_source_cache_contains_for_test(oid));
            if !git {
                std::fs::write(root.join("app.rb"), b"newer").unwrap();
                reads.lock().unwrap().clear();
                assert!(delegate.project().read_file_snapshot(&file).is_err());
                assert_eq!(reads.lock().unwrap().len(), 1);
                assert!(delegate.project().read_disk_bytes(&file).is_err());
                assert!(
                    delegate
                        .project()
                        .read_file_snapshot_limited(&file, binary.len())
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn pinned_live_fill_treats_an_unverified_binary_error_as_unavailable() {
        // A provider with the default raw reads decodes the file, so a binary
        // replacement is rejected before the fill can verify its bytes.
        struct DefaultRawProject(FilesystemProject);
        impl Project for DefaultRawProject {
            fn root(&self) -> &std::path::Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn all_files_with_omissions(
                &self,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
            {
                self.0.all_files_with_omissions()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(&self, rel: &std::path::Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(rel)
            }
        }
        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let source = "def a; end\n";
        std::fs::write(root.join("app.rb"), source).unwrap();
        let budget = workspace_test_budget();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            Arc::new(DefaultRawProject(FilesystemProject::new(&root).unwrap())),
            AnalyzerConfig::default(),
            &budget,
        )
        .unwrap();
        let file = ProjectFile::new(root.clone(), "app.rb");
        let mut pin = pinned_view_fixture::pinned_analyzer(&workspace)
            .unwrap()
            .clone_pinned_view();
        pin.clear_retained_file_states_for_test();
        let oid = pin.indexed_live_snapshot.oid_for_path(&file).unwrap();
        let listing = pin.generation_membership().listing().cloned();
        let paths = crate::analyzer::PinnedPathIndex::new(&root, &listing, &budget);
        pin.pin_source_bytes_for_view(&budget, &paths, &crate::CancellationToken::new())
            .unwrap();
        let binary = b"\xff\0\xff\0\xff\0\xff\0\xff\0\n";
        assert_eq!(binary.len(), source.len());
        std::fs::write(root.join("app.rb"), binary).unwrap();
        // The pinned revision is text; only the unverified successor is binary.
        assert!(matches!(
            pin.source_snapshot_limited(&file, source.len()),
            Ok(None)
        ));
        let outcome = pin
            .pinned_source_bytes()
            .unwrap()
            .resolve(&file, oid, None)
            .unwrap();
        assert!(matches!(
            outcome,
            super::super::tree_sitter_analyzer::PinnedResolve::Unavailable
        ));
        assert!(!pin.pinned_source_cache_contains_for_test(oid));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22512: an unverified binary successor was blamed on selected text"
    )]
    fn unpinned_unverified_binary_replacement_is_unavailable() {
        // A provider with the default raw reads decodes the file, so a binary
        // replacement is rejected before the fill can verify its bytes.
        struct DefaultRawProject(FilesystemProject);
        impl Project for DefaultRawProject {
            fn root(&self) -> &std::path::Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn all_files_with_omissions(
                &self,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
            {
                self.0.all_files_with_omissions()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(&self, rel: &std::path::Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(rel)
            }
        }
        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let source = "def a; end\n";
        std::fs::write(root.join("app.rb"), source).unwrap();
        let budget = workspace_test_budget();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            Arc::new(DefaultRawProject(FilesystemProject::new(&root).unwrap())),
            AnalyzerConfig::default(),
            &budget,
        )
        .unwrap();
        let file = ProjectFile::new(root.clone(), "app.rb");
        let mut pin = pinned_view_fixture::pinned_analyzer(&workspace)
            .unwrap()
            .clone_pinned_view();
        pin.clear_retained_file_states_for_test();
        let binary = b"\xff\0\xff\0\xff\0\xff\0\xff\0\n";
        assert_eq!(binary.len(), source.len());
        std::fs::write(root.join("app.rb"), binary).unwrap();
        // The pinned revision is text; only the unverified successor is binary.
        assert!(matches!(
            pin.source_snapshot_limited(&file, source.len()),
            Ok(None)
        ));
        let scope = crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(&pin);
        assert!(pin.file_source(&file).is_none());
        assert!(scope.captured_read_incompleteness().iter().any(|reason|
            reason.base_cause() == &brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::generation_source_unavailable(&file)));
        assert!(scope.store_error().is_none());
    }

    #[test]
    fn pinned_view_of_pin_reads_cold_source_without_deadlock() {
        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let source = "def cold_source\nend\n";
        std::fs::write(root.join("app.rb"), source).unwrap();
        let budget = workspace_test_budget();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            Arc::new(FilesystemProject::new(&root).unwrap()),
            AnalyzerConfig::default(),
            &budget,
        )
        .unwrap();
        let file = ProjectFile::new(root.clone(), "app.rb");
        let mut cold = pinned_view_fixture::pinned_analyzer(&workspace)
            .unwrap()
            .clone_pinned_view();
        cold.clear_retained_file_states_for_test();
        let oid = cold
            .indexed_live_snapshot
            .oid_for_path(&file)
            .expect("file indexed");
        let mut cold_workspace = workspace.clone_pinned_view(false).unwrap();
        let WorkspaceAnalyzer::Multi(multi) = &mut cold_workspace else {
            panic!("fixture has delegate")
        };
        multi.delegates_mut().insert(
            pinned_view_fixture::FIXTURE_LANGUAGE,
            crate::analyzer::multi_analyzer::AnalyzerDelegate::new(cold),
        );
        let first = cold_workspace
            .pin_current_view(&crate::CancellationToken::new())
            .unwrap();
        let second = first
            .analyzer()
            .pin_current_view(&crate::CancellationToken::new())
            .unwrap();
        let first_delegate = pinned_view_fixture::pinned_analyzer(first.analyzer()).unwrap();
        let second_delegate = pinned_view_fixture::pinned_analyzer(second.analyzer()).unwrap();
        assert!(first_delegate.pinned_source_bytes().unwrap().is_empty());
        assert!(second_delegate.pinned_source_bytes().unwrap().is_empty());
        assert!(!second_delegate.pinned_source_cache_contains_for_test(oid));
        let (tx, rx) = std::sync::mpsc::channel();
        let second_file = file.clone();
        std::thread::spawn(move || {
            let delegate = pinned_view_fixture::pinned_analyzer(second.analyzer()).unwrap();
            tx.send(delegate.file_source(&second_file)).unwrap();
        });
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(5))
                .expect("nested pin read must finish")
                .as_deref(),
            Some(source)
        );
        assert_eq!(first_delegate.file_source(&file).as_deref(), Some(source));
    }

    #[test]
    fn pinned_lazy_sources_are_shared_and_eviction_fails_closed() {
        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("app.rb"), "def old_name\nend\n").unwrap();
        let budget = workspace_test_budget();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            Arc::new(FilesystemProject::new(&root).unwrap()),
            AnalyzerConfig::default(),
            &budget,
        )
        .unwrap();
        let file = ProjectFile::new(root.clone(), "app.rb");
        let mut overlay = pinned_view_fixture::pinned_analyzer(&workspace)
            .unwrap()
            .clone_pinned_view();
        let overlay_oid = overlay.indexed_live_snapshot.oid_for_path(&file).unwrap();
        overlay.store_context.live_paths.refresh([
            crate::analyzer::store::liveness::LivePathEntry::overlay(file.clone(), overlay_oid),
        ]);
        overlay.indexed_live_snapshot = overlay.store_context.live_paths.snapshot();
        let overlay_listing = overlay.generation_membership().listing().cloned();
        let overlay_paths = crate::analyzer::PinnedPathIndex::new(&root, &overlay_listing, &budget);
        overlay
            .pin_source_bytes_for_view(&budget, &overlay_paths, &crate::CancellationToken::new())
            .unwrap();
        assert_eq!(overlay.pinned_source_bytes().unwrap().len(), 1);
        let mut first = pinned_view_fixture::pinned_analyzer(&workspace)
            .unwrap()
            .clone_pinned_view();
        first.clear_retained_file_states_for_test();
        let mut second = first.clone_pinned_view();
        let oid = first.indexed_live_snapshot.oid_for_path(&file).unwrap();
        let listing = first.generation_membership().listing().cloned();
        let paths = crate::analyzer::PinnedPathIndex::new(&root, &listing, &budget);
        first
            .pin_source_bytes_for_view(&budget, &paths, &crate::CancellationToken::new())
            .unwrap();
        second
            .pin_source_bytes_for_view(&budget, &paths, &crate::CancellationToken::new())
            .unwrap();
        assert!(first.pinned_source_bytes().unwrap().is_empty());
        assert_eq!(
            first.file_source(&file).as_deref(),
            Some("def old_name\nend\n")
        );
        assert!(second.pinned_source_cache_contains_for_test(oid));
        assert_eq!(second.pinned_source_cache_entries_for_test(), 1);
        std::fs::write(root.join("app.rb"), "def new_name\nend\n").unwrap();
        assert_eq!(
            second.file_source(&file).as_deref(),
            Some("def old_name\nend\n")
        );
        let held = first
            .pinned_source_bytes()
            .unwrap()
            .resolve(&file, oid, None)
            .unwrap();
        let super::super::tree_sitter_analyzer::PinnedResolve::Loaded(held) = held else {
            panic!("source must load")
        };
        first.evict_pinned_sources_for_test();
        assert_eq!(
            second.file_source(&file).as_deref(),
            Some("def old_name\nend\n")
        );
        assert_eq!(
            second.pinned_source_cache_entries_for_test(),
            1,
            "held allocation revives after eviction"
        );
        drop(held);
        first.evict_pinned_sources_for_test();
        assert!(second.file_source(&file).is_none());
        assert!(!second.pinned_source_cache_contains_for_test(oid));
        overlay.clear_transient_file_states_for_test();
        assert_eq!(
            overlay.file_source(&file).as_deref(),
            Some("def old_name\nend\n")
        );
    }

    #[test]
    fn pinned_lazy_lossy_source_keeps_exact_raw_bytes() {
        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let before = b"def old_name\n  # \xff\nend\n";
        std::fs::write(root.join("app.rb"), before).unwrap();
        let budget = workspace_test_budget();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            Arc::new(FilesystemProject::new(&root).unwrap()),
            AnalyzerConfig::default(),
            &budget,
        )
        .unwrap();
        let file = ProjectFile::new(root.clone(), "app.rb");
        // A retained lossy text may be longer than the raw selected bytes.
        // It cannot answer the bounded request, but must not suppress the
        // bounded read of the matching raw source.
        let mut cold = pinned_view_fixture::pinned_analyzer(&workspace)
            .unwrap()
            .clone_pinned_view();
        cold.clear_retained_file_states_for_test();
        let oid = cold.indexed_live_snapshot.oid_for_path(&file).unwrap();
        let text = String::from_utf8_lossy(before).into_owned();
        assert!(text.len() > before.len());
        let state = Arc::new(
            super::super::tree_sitter_analyzer::TreeSitterAnalyzerCore::file_state_from_parsed(
                text.clone(),
                brokk_bifrost_core::analyzer::parsed_file::ParsedFile::new(String::new()),
                false,
                None,
                true,
            ),
        );
        let key = super::super::tree_sitter_analyzer::TreeSitterAnalyzerCore::transient_cache_key(
            oid, &file,
        );
        cold.source_snapshot_file_states =
            Arc::new([(key.clone(), Arc::clone(&state))].into_iter().collect());
        let listing = cold.generation_membership().listing().cloned();
        let paths = crate::analyzer::PinnedPathIndex::new(&root, &listing, &budget);
        cold.pin_source_bytes_for_view(&budget, &paths, &crate::CancellationToken::new())
            .unwrap();
        assert!(cold.pinned_source_bytes().unwrap().is_empty());
        assert!(!cold.pinned_source_cache_contains_for_test(oid));
        assert_eq!(cold.source_snapshot_file_state(&file).unwrap().source, text);
        let loaded = cold
            .source_snapshot_limited(&file, before.len())
            .unwrap()
            .expect("raw bytes fit");
        assert_eq!(loaded.0, oid);
        assert_eq!(loaded.1.source(), text);
        assert!(cold.pinned_source_cache_contains_for_test(oid));
        let pinned = workspace
            .pin_current_view(&crate::CancellationToken::new())
            .unwrap();
        let delegate = pinned_view_fixture::pinned_analyzer(pinned.analyzer()).unwrap();
        let expected_oid = delegate.indexed_live_snapshot.oid_for_path(&file).unwrap();
        let raw = delegate.project().read_file_snapshot(&file).unwrap();
        assert_eq!(raw.bytes(), before);
        assert_eq!(raw.oid(), expected_oid);
        std::fs::write(root.join("app.rb"), "def new_name\nend\n").unwrap();
        assert_eq!(delegate.project().read_disk_bytes(&file).unwrap(), before);
        let text = delegate.project().read_source_snapshot(&file).unwrap();
        assert_eq!(text.oid(), expected_oid);
        assert!(text.source().contains('\u{fffd}'));
        assert!(
            delegate
                .project()
                .read_file_snapshot_limited(&file, before.len() - 1)
                .unwrap()
                .is_none()
        );
        let lossy = String::from_utf8_lossy(before).into_owned();
        // The edit leaves no raw bytes for the selected OID outside Git, but a
        // text reader still answers from the retained lossy text.
        let mut edited = pinned_view_fixture::pinned_analyzer(&workspace)
            .unwrap()
            .clone_pinned_view();
        edited.clear_retained_file_states_for_test();
        edited.source_snapshot_file_states =
            Arc::new([(key, Arc::clone(&state))].into_iter().collect());
        edited
            .pin_source_bytes_for_view(&budget, &paths, &crate::CancellationToken::new())
            .unwrap();
        edited.evict_pinned_sources_for_test();
        assert!(!edited.pinned_source_cache_contains_for_test(oid));
        assert_eq!(edited.file_source(&file).as_deref(), Some(lossy.as_str()));
        assert!(
            edited
                .source_snapshot_limited(&file, before.len())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn pinned_cache_refusal_keeps_source_request_owned() {
        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("app.rb"), "def source\nend\n").unwrap();
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(4096);
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            Arc::new(FilesystemProject::new(&root).unwrap()),
            AnalyzerConfig::default(),
            &budget,
        )
        .unwrap();
        let file = ProjectFile::new(root, "app.rb");
        let pinned = workspace
            .pin_current_view(&crate::CancellationToken::new())
            .unwrap();
        let delegate = pinned_view_fixture::pinned_analyzer(pinned.analyzer()).unwrap();
        let oid = delegate.indexed_live_snapshot.oid_for_path(&file).unwrap();
        assert_eq!(
            delegate.file_source(&file).as_deref(),
            Some("def source\nend\n")
        );
        assert!(!delegate.pinned_source_cache_contains_for_test(oid));
        assert_eq!(delegate.pinned_source_cache_entries_for_test(), 0);
    }

    #[test]
    fn pinned_resolve_probes_git_once() {
        use super::super::tree_sitter_analyzer::PinnedResolve;
        use crate::analyzer::resolution_backfill::ResolutionBackfillProvider;
        use brokk_bifrost_store_api::liveness::{LivePathEntry, LivePathMap};
        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = git2::Repository::init(&root).unwrap();
        let source = "def app\nend\n";
        std::fs::write(root.join("app.rb"), source).unwrap();
        crate::test_support::commit_all(&repo, "base");
        let budget = workspace_test_budget();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            Arc::new(FilesystemProject::new(&root).unwrap()),
            AnalyzerConfig::default(),
            &budget,
        )
        .unwrap();
        let file = ProjectFile::new(root.clone(), "app.rb");
        let mut pin = pinned_view_fixture::pinned_analyzer(&workspace)
            .unwrap()
            .clone_pinned_view();
        let oid = pin.indexed_live_snapshot.oid_for_path(&file).unwrap();
        let listing = pin.generation_membership().listing().cloned();
        let paths = crate::analyzer::PinnedPathIndex::new(&root, &listing, &budget);
        pin.pin_source_bytes_for_view(&budget, &paths, &crate::CancellationToken::new())
            .unwrap();
        let before = pin.pinned_git_probes_for_test();
        assert!(matches!(
            pin.pinned_source_bytes()
                .unwrap()
                .resolve(&file, oid, Some(source.len() - 1))
                .unwrap(),
            PinnedResolve::Exceeded
        ));
        assert_eq!(pin.pinned_git_probes_for_test(), before);

        let map = LivePathMap::trust_filesystem_generation();
        map.refresh([LivePathEntry::filesystem_hashed(file.clone(), oid)]);
        let mut cold = pinned_view_fixture::pinned_analyzer(&workspace)
            .unwrap()
            .clone_pinned_view();
        cold.indexed_live_snapshot = map.snapshot();
        cold.pin_source_bytes_for_view(&budget, &paths, &crate::CancellationToken::new())
            .unwrap();
        let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "ruby");
        let before = cold.pinned_git_probes_for_test();
        assert!(
            cold.prepare_resolution(
                &file,
                &key,
                source.len() - 1,
                &crate::CancellationToken::new()
            )
            .unwrap()
            .is_none()
        );
        assert_eq!(cold.pinned_git_probes_for_test() - before, 1);

        let before = cold.pinned_git_probes_for_test();
        assert!(matches!(
            cold.pinned_source_bytes()
                .unwrap()
                .resolve(&file, oid, Some(source.len()))
                .unwrap(),
            PinnedResolve::Loaded(_)
        ));
        assert_eq!(cold.pinned_git_probes_for_test() - before, 1);
        assert!(matches!(
            cold.pinned_source_bytes()
                .unwrap()
                .resolve(&file, oid, Some(source.len()))
                .unwrap(),
            PinnedResolve::Loaded(_)
        ));
        assert_eq!(cold.pinned_git_probes_for_test() - before, 1);
    }

    #[test]
    fn pinned_census_reuses_object_headers_without_worktree_reads() {
        use crate::analyzer::structural::provider::StructuralFactProvider;
        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = git2::Repository::init(&root).unwrap();
        std::fs::write(root.join("app.rb"), "def app\nend\n").unwrap();
        crate::test_support::commit_all(&repo, "base");
        let budget = workspace_test_budget();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            Arc::new(FilesystemProject::new(&root).unwrap()),
            AnalyzerConfig::default(),
            &budget,
        )
        .unwrap();
        let file = ProjectFile::new(root.clone(), "app.rb");
        let mut pin = pinned_view_fixture::pinned_analyzer(&workspace)
            .unwrap()
            .clone_pinned_view();
        // Exercise the Git-header fallback when the selected identity has no
        // recorded length, even though normal disk observations now carry one.
        let oid = pin.indexed_live_snapshot.oid_for_path(&file).unwrap();
        let map = crate::analyzer::store::liveness::LivePathMap::trust_filesystem_generation();
        map.refresh([
            crate::analyzer::store::liveness::LivePathEntry::filesystem_hashed(file.clone(), oid),
        ]);
        pin.indexed_live_snapshot = map.snapshot();
        assert_eq!(
            pin.indexed_live_snapshot.selected_byte_len(&file, oid),
            None
        );
        let listing = pin.generation_membership().listing().cloned();
        let paths = crate::analyzer::PinnedPathIndex::new(&root, &listing, &budget);
        pin.pin_source_bytes_for_view(&budget, &paths, &crate::CancellationToken::new())
            .unwrap();
        let before = pin.pinned_git_probes_for_test();
        let (first, io) = brokk_bifrost_core::analyzer::project_reads::measure_project_io(|| {
            pin.structural_index_census(std::slice::from_ref(&file))
        });
        assert!(first.is_some());
        assert_eq!(io.source_reads, 0, "{io:?}");
        assert_eq!(paths.disk_open_attempts_for_test(), 0);
        let after_first = pin.pinned_git_probes_for_test();
        assert!(after_first > before, "the first census probes a Git header");
        let (second, io) = brokk_bifrost_core::analyzer::project_reads::measure_project_io(|| {
            pin.structural_index_census(std::slice::from_ref(&file))
        });
        assert_eq!(first, second);
        assert_eq!(io.source_reads, 0, "{io:?}");
        assert_eq!(pin.pinned_git_probes_for_test(), after_first);
        assert_eq!(paths.disk_open_attempts_for_test(), 0);
        assert!(pin.project().open_disk_file(&file).is_err());
        assert_eq!(
            paths.disk_open_attempts_for_test(),
            1,
            "the open-attempt counter observes the production facade"
        );
    }

    #[test]
    fn pin_current_view_cancellable_stops_on_cancelled_token() {
        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("app.rb"), "def alpha\n  1\nend\n").unwrap();
        let project = Arc::new(FilesystemProject::new(&root).unwrap());
        let budget = workspace_test_budget();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            project,
            AnalyzerConfig::default(),
            &budget,
        )
        .expect("the live workspace builds");
        let token = crate::CancellationToken::new();
        token.cancel();
        let error = match workspace.pin_current_view(&token) {
            Ok(_) => panic!("a cancelled token must abort pinning"),
            Err(error) => error,
        };
        assert!(
            error.is_cancelled(),
            "cancelled pin must return a cancelled StoreError: {error}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::semantic_model::RustSelectedCargoGraph;

    #[test]
    fn maintenance_listing_handle_does_not_record_in_request_ledger() {
        use brokk_bifrost_core::analyzer::{carried_context, project};
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("file.rs"), "fn f() {}\n").unwrap();
        let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let workspace = WorkspaceAnalyzer::Empty(EmptyAnalyzer::new(project.clone()));
        let (_, reads) = super::super::i_analyzer::capture_with_read_ledger_scope(
            workspace.analyzer(),
            None,
            || {
                let listings = carried_context::RequestListingsHandle::current();
                assert!(listings.is_present());
                brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
                    let _maintenance = carried_context::push(None);
                    let _listings = carried_context::push_request_listings(&listings);
                    assert!(carried_context::request_state::<()>().is_none());
                    project::sharing_workspace_listing(|| project.all_files_shared()).unwrap();
                    project.all_files_shared().unwrap();
                });
                let _maintenance = carried_context::push(None);
                let _listings = carried_context::push_request_listings(&listings);
                let ((_, local), io) =
                    brokk_bifrost_core::analyzer::project_reads::measure_project_io(|| {
                        super::super::i_analyzer::capture_with_read_ledger_scope(
                            workspace.analyzer(),
                            None,
                            || project.all_files_shared().unwrap(),
                        )
                    });
                assert_eq!(io.walks, 0, "{io:?}");
                assert!(!local.keys().is_empty(), "capture keeps its local ledger");
                let (_, io) =
                    brokk_bifrost_core::analyzer::project_reads::measure_project_io(|| {
                        super::super::i_analyzer::capture_quiet_read_verification(
                            workspace.analyzer(),
                            || project.all_files_shared().unwrap(),
                        )
                    });
                assert_eq!(
                    io.walks, 1,
                    "quiet verification needs explicit opt-in: {io:?}"
                );
                carried_context::with_quiet_verification_listings(|| {
                    let verify = || {
                        super::super::i_analyzer::capture_quiet_read_verification(
                            workspace.analyzer(),
                            || {
                                let (_, io) =
                                    brokk_bifrost_core::analyzer::project_reads::measure_project_io(
                                        || project.all_files_shared().unwrap(),
                                    );
                                assert_eq!(io.walks, 0, "{io:?}");
                                let local =
                                    workspace.analyzer().current_thread_read_ledger().unwrap();
                                assert!(local.keys().iter().any(|key| matches!(
                                    key,
                                    crate::analyzer::ReadKey::Lookup {
                                        question: crate::analyzer::LookupQuestion::WorkspaceFact {
                                            family: crate::analyzer::WorkspaceFactFamily::WorkspaceFileInventory,
                                            ..
                                        },
                                        ..
                                    }
                                )), "quiet probe must record its inventory read: {:?}", local.keys());
                            },
                        );
                    };
                    verify();
                    let carried = carried_context::CarriedContext::current();
                    std::thread::scope(|scope| {
                        scope.spawn(|| carried.run(verify)).join().unwrap();
                    });
                });
            },
        );
        assert!(reads.keys().is_empty(), "{:?}", reads.keys());
        assert_eq!(reads.unattributed_reads(), 0);
        let (_, ordinary) = super::super::i_analyzer::capture_with_read_ledger_scope(
            workspace.analyzer(),
            None,
            || project.all_files_shared().unwrap(),
        );
        assert!(
            !ordinary.keys().is_empty(),
            "the project recorder is installed"
        );
    }

    #[test]
    fn empty_generation_keeps_host_without_a_publication_cache() {
        use crate::analyzer::semantic_model::{
            HostActivationContext, VerifiedFirstPartyReleaseInventory,
        };
        let root = tempfile::tempdir().unwrap();
        let project: Arc<dyn Project> =
            Arc::new(crate::analyzer::FilesystemProject::new(root.path()).unwrap());
        let before = WorkspaceAnalyzer::Multi(Box::default());
        let host = HostActivationContext::from_inventory(
            VerifiedFirstPartyReleaseInventory::compiled_default().unwrap(),
            &crate::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        before
            .bind_host_activation_context(Arc::clone(&host))
            .unwrap();
        let after = WorkspaceAnalyzer::Empty(EmptyAnalyzer::new(project));
        before.carry_verified_dependency_evidence(&after, None, |_| {
            panic!("a storeless generation has no receipt to verify")
        });
        assert!(Arc::ptr_eq(
            &host,
            &after.analyzer().host_activation_context().unwrap()
        ));
        assert_eq!(
            after.analyzer().model_set_digest(None),
            host.no_model_digest()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: refreshing Python erased carried JVM preparation failures"
    )]
    fn ecosystem_refresh_preserves_other_preparation_failures() {
        use crate::analyzer::semantic_model::runtime::SemanticModelRuntimeLimits;
        use brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::{
            DependencyPreparationFailureCause, RecordedPreparationFailure, ResolvedDependency,
        };
        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            bifrost_version: semver::Version::new(0, 15, 1),
            evidence: vec![],
            approximate_standard_libraries: vec![],
            controls: vec![],
            limits: SemanticModelRuntimeLimits::default(),
        };
        let failure = RecordedPreparationFailure {
            dependency: ResolvedDependency::undeclared_scope(
                "jar".into(),
                SemanticModelActivationEvidence {
            authored_block: None,
                    language: "java".into(),
                    ecosystem: "maven".into(),
                    package: None,
                    module: None,
                    toolchain: None,
                    target: None,
                    configuration: None,
                    production_input_digest: None,
verified_raw_artifacts: Vec::new(),
                },
                vec![],
                vec![],
            ),
            cause: DependencyPreparationFailureCause::ProducerFailed,
            inputs: brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::PreparationFailureInputs::Bound(vec![]),
        };
        workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models()
            .install_carried_dependency_evidence(
                false,
                vec![],
                vec![],
                Some(ActivationInputs {
                    request: request.clone(),
                    rust_cargo_graph: None,
                    preparation_failures: vec![failure.clone()],
                }),
                None,
                Default::default(),
            );
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let cancellation = crate::CancellationToken::default();
        let context = DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &request,
            limits: DependencyPackLimits::default(),
            cancellation: &cancellation,
        };
        let python = workspace.dependency_pack_activation_inputs(
            &[DependencyPackEcosystem::Python],
            &context,
            None,
            DependencyPackPublicationKind::Subset,
        );
        let fresh = ActivationInputs::from(request.clone());
        let python_fresh = workspace.dependency_pack_activation_inputs(
            &[DependencyPackEcosystem::Python],
            &context,
            Some(&fresh),
            DependencyPackPublicationKind::Subset,
        );
        assert_eq!(python_fresh.preparation_failures, vec![failure.clone()]);
        assert_eq!(python.preparation_failures, vec![failure]);
        let jvm = workspace.dependency_pack_activation_inputs(
            &[DependencyPackEcosystem::Jvm],
            &context,
            None,
            DependencyPackPublicationKind::Subset,
        );
        assert!(jvm.preparation_failures.is_empty());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: an empty subset paired retained models with a new NoModels status"
    )]
    fn unchanged_subset_preserves_the_previous_activation_read() {
        let root = tempfile::tempdir().unwrap();
        let delegate = crate::analyzer::packs_document::tests::CatalogWorkspace {
            project: Arc::new(crate::TestProject::new(root.path(), Language::Java)),
            language: Language::Java,
            index: None,
            definitions: Vec::new(),
            complete_symbol_index: false,
        };
        let workspace = WorkspaceAnalyzer::Multi(Box::new(MultiAnalyzer::new(BTreeMap::from([(
            Language::Java,
            crate::analyzer::multi_analyzer::AnalyzerDelegate::new(delegate),
        )]))));
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: crate::analyzer::semantic_model::HostActivationContext::library_none(),
            bifrost_version: semver::Version::new(0, 15, 1),
            evidence: vec![],
            approximate_standard_libraries: vec![],
            controls: vec![],
            limits: Default::default(),
        };
        let cancellation = crate::CancellationToken::default();
        let context = || DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &request,
            limits: Default::default(),
            cancellation: &cancellation,
        };
        workspace.activate_dependency_packs(&AnalyzerConfig::default(), &[], context());
        let previous = workspace.current_semantic_model_activation_read().unwrap();
        assert!(previous.snapshot().is_some());
        let outcome = workspace.refresh_selected_dependency_packs(
            &AnalyzerConfig::default(),
            &[DependencyPackEcosystem::Jvm],
            context(),
        );
        assert!(outcome.runtime.is_none());
        let after = workspace.current_semantic_model_activation_read().unwrap();
        assert!(previous.same_activation(&after));
        assert_eq!(previous.status(), after.status());
        assert!(Arc::ptr_eq(
            previous.snapshot().unwrap(),
            after.snapshot().unwrap()
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: a post-invalidation subset reported Unchanged without a Read to preserve and stayed Pending"
    )]
    fn a_subset_after_invalidation_acquires_a_new_read_instead_of_staying_pending() {
        let root = tempfile::tempdir().unwrap();
        let delegate = crate::analyzer::packs_document::tests::CatalogWorkspace {
            project: Arc::new(crate::TestProject::new(root.path(), Language::Java)),
            language: Language::Java,
            index: None,
            definitions: vec![],
            complete_symbol_index: false,
        };
        let workspace = WorkspaceAnalyzer::Multi(Box::new(MultiAnalyzer::new(BTreeMap::from([(
            Language::Java,
            crate::analyzer::multi_analyzer::AnalyzerDelegate::new(delegate),
        )]))));
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: crate::analyzer::semantic_model::HostActivationContext::library_none(),
            bifrost_version: semver::Version::new(0, 15, 3),
            evidence: vec![],
            approximate_standard_libraries: vec![],
            controls: vec![],
            limits: Default::default(),
        };
        let cancellation = crate::CancellationToken::default();
        workspace.invalidate_dependency_pack_state(&[DependencyPackEcosystem::Jvm]);
        assert!(workspace.current_semantic_model_activation_read().is_none());
        workspace.refresh_selected_dependency_packs(
            &AnalyzerConfig::default(),
            &[DependencyPackEcosystem::Jvm],
            DependencyPackWorkspaceContext {
                catalog: &catalog,
                persistence: None,
                activation: &request,
                limits: Default::default(),
                cancellation: &cancellation,
            },
        );
        let read = workspace.current_semantic_model_activation_read().unwrap();
        assert!(!matches!(
            read.status(),
            crate::analyzer::semantic_model::SemanticModelOverlayStatus::Pending { .. }
        ));
        assert!(
            read.snapshot().is_some(),
            "normal catalog acquisition must publish its real snapshot"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12825: repeated Full reuse hid new preparation failures and subset withdrawal"
    )]
    fn full_activation_withdraws_evidence_after_subset_publication() {
        use crate::analyzer::semantic_model::dependency::DependencyPackPreparationOutcome;
        let root = tempfile::tempdir().unwrap();
        let delegate = crate::analyzer::packs_document::tests::CatalogWorkspace {
            project: Arc::new(crate::TestProject::new(root.path(), Language::Java)),
            language: Language::Java,
            index: None,
            definitions: Vec::new(),
            complete_symbol_index: false,
        };
        let workspace = WorkspaceAnalyzer::Multi(Box::new(MultiAnalyzer::new(BTreeMap::from([(
            Language::Java,
            crate::analyzer::multi_analyzer::AnalyzerDelegate::new(delegate),
        )]))));
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let config = AnalyzerConfig::default();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            bifrost_version: "0.0.0".parse().unwrap(),
            evidence: vec![],
            approximate_standard_libraries: vec![],
            controls: vec![],
            limits: Default::default(),
        };
        let cancellation = crate::CancellationToken::default();
        let context = || DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &request,
            limits: Default::default(),
            cancellation: &cancellation,
        };
        let first = workspace.activate_dependency_packs(&config, &[], context());
        assert!(first.complete());
        let original = workspace
            .analyzer()
            .active_semantic_model_snapshot()
            .unwrap();
        assert!(
            workspace
                .activate_dependency_packs(&config, &[], context())
                .complete()
        );
        assert!(Arc::ptr_eq(
            &original,
            &workspace
                .analyzer()
                .active_semantic_model_snapshot()
                .unwrap()
        ));
        let cache = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        let evidence = SemanticModelActivationEvidence {
            authored_block: None,
            language: "java".into(),
            ecosystem: "maven".into(),
            package: None,
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        };
        let mut subset = ActivationInputs::from(request.clone());
        subset.request.evidence.push(evidence.clone());
        let transaction = workspace.begin_semantic_model_activation();
        let publication = catalog
            .with_activation_publication(|receipt| {
                workspace.publish_dependency_pack_activation(
                    receipt,
                    &config,
                    subset,
                    DependencyPackPublicationEvidence {
                        kind: DependencyPackPublicationKind::Subset,
                        pending_previous: None,
                        dependencies: vec![],
                        withdrawn_languages: vec![],
                        pending_languages: vec![],
                        jdk_artifacts: None,
                        python_runtime: None,
                    },
                    vec![DependencyPackEcosystemOutcome {
                        ecosystem: DependencyPackEcosystem::Jvm,
                        discovery: DependencyDiscoveryOutcome::complete(vec![]),
                        preparation: Some(DependencyPackPreparationOutcome {
                            jdk_alias_outcomes: Default::default(),
                            failures: vec![],
                            packs: vec![],
                            installed_packs: vec![],
                            evidence: vec![evidence.clone()],
                            diagnostics: vec![],
                            suppressed_diagnostics: Default::default(),
                            complete: true,
                            cancelled: false,
                            profile: Default::default(),
                        }),
                    }],
                    false,
                    &[DependencyPackEcosystem::Jvm],
                    &context(),
                    None,
                    &std::cell::RefCell::new(DependencyPublicationEffect::Acquiring(None)),
                )
            })
            .unwrap()
            .unwrap();
        assert!(workspace.record_completed_semantic_activation(&publication));
        drop(transaction);
        assert_eq!(
            cache.dependency_request_evidence()[&DependencyPackEcosystem::Jvm].evidence,
            vec![evidence.clone()]
        );
        let second = workspace.activate_dependency_packs(&config, &[], context());
        assert!(second.complete());
        assert!(!Arc::ptr_eq(
            &original,
            &workspace
                .analyzer()
                .active_semantic_model_snapshot()
                .unwrap()
        ));
        assert!(cache.dependency_request_evidence().is_empty());
        assert!(
            workspace
                .carried_activation_inputs()
                .unwrap()
                .request
                .evidence
                .is_empty()
        );
        use brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::{
            DependencyPreparationFailureCause, RecordedPreparationFailure, ResolvedDependency,
        };
        let failure = RecordedPreparationFailure {
            dependency: ResolvedDependency::undeclared_scope("new-jar".into(), evidence, vec![], vec![]),
            cause: DependencyPreparationFailureCause::ProducerFailed,
            inputs: brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::PreparationFailureInputs::Bound(vec![]),
        };
        let mut failed = ActivationInputs::from(request.clone());
        failed.preparation_failures.push(failure.clone());
        let transaction = workspace.begin_semantic_model_activation();
        let publication = catalog
            .with_activation_publication(|receipt| {
                workspace.publish_dependency_pack_activation(
                    receipt,
                    &config,
                    failed,
                    DependencyPackPublicationEvidence {
                        kind: DependencyPackPublicationKind::Full,
                        pending_previous: None,
                        dependencies: vec![],
                        withdrawn_languages: vec![],
                        pending_languages: vec![],
                        jdk_artifacts: None,
                        python_runtime: None,
                    },
                    vec![],
                    false,
                    &[],
                    &context(),
                    None,
                    &std::cell::RefCell::new(DependencyPublicationEffect::Acquiring(None)),
                )
            })
            .unwrap()
            .unwrap();
        assert!(workspace.record_completed_semantic_activation(&publication));
        drop(transaction);
        assert_eq!(
            workspace
                .carried_activation_inputs()
                .unwrap()
                .preparation_failures,
            vec![failure]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13517: a failed project read left no key, so a discovery that ignored the error could carry"
    )]
    fn failed_project_read_makes_discovery_uncarriable() {
        use crate::analyzer::FilesystemProject;
        use crate::analyzer::dependency_support::declare_external_discovery_reads_complete;
        use crate::analyzer::semantic_model::capture_dependency_discovery;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("manifest.dat"), "longer than the read cap\n").unwrap();
        std::fs::write(root.join("README"), "readable\n").unwrap();
        let project = Arc::new(FilesystemProject::new(&root).unwrap());
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default()).unwrap();
        let discover = |name: &str, cap: usize| {
            capture_dependency_discovery(
                workspace.analyzer(),
                &AnalyzerConfig::default(),
                Default::default(),
                || {
                    let project = workspace.dependency_discovery_project().unwrap();
                    let file = project.file_by_rel_path(Path::new(name)).unwrap();
                    // The discovery ignores a read that gave no snapshot, as the
                    // Cargo host-unit census does for a manifest over the cap, and
                    // reports no diagnostic.
                    let snapshot = project.read_source_snapshot_limited(&file, cap).unwrap();
                    assert_eq!(snapshot.is_none(), cap == 1);
                    declare_external_discovery_reads_complete();
                    DependencyDiscoveryOutcome::complete(Vec::new())
                },
            )
        };
        assert!(
            !discover("manifest.dat", 1).external_reads.complete,
            "a read with no snapshot names no key and must refuse carry"
        );
        assert!(
            discover("README", 1 << 20).external_reads.complete,
            "a read that gave a snapshot is a recorded key and does not refuse carry"
        );
        // A scoped worker, as Go's domain workers are, transports the request's
        // read attribution instead of reporting on the capturing thread; its
        // unnamed read must still refuse the capture.
        let worker = capture_dependency_discovery(
            workspace.analyzer(),
            &AnalyzerConfig::default(),
            Default::default(),
            || {
                let attribution = crate::analyzer::ReadAttribution::for_request();
                let project = workspace.dependency_discovery_project().unwrap();
                std::thread::scope(|scope| {
                    scope.spawn(|| {
                        let _attributed = attribution.install();
                        let file = project.file_by_rel_path(Path::new("manifest.dat")).unwrap();
                        assert!(
                            project
                                .read_source_snapshot_limited(&file, 1)
                                .unwrap()
                                .is_none()
                        );
                    });
                });
                declare_external_discovery_reads_complete();
                DependencyDiscoveryOutcome::complete(Vec::new())
            },
        );
        assert!(
            !worker.external_reads.complete,
            "a worker's unnamed project read must refuse carry"
        );
    }

    #[test]
    fn full_dependency_pack_activation_drops_subset_carried_cargo_graph() {
        use crate::analyzer::semantic_model::rust_cargo_graph::CargoResolveView;
        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            bifrost_version: semver::Version::new(0, 15, 1),
            evidence: vec![],
            approximate_standard_libraries: vec![],
            controls: vec![],
            limits: Default::default(),
        };
        workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models()
            .install_carried_dependency_evidence(
                false,
                vec![],
                vec![],
                Some(ActivationInputs {
                    request: request.clone(),
                    preparation_failures: vec![],
                    rust_cargo_graph: Some(
                        RustSelectedCargoGraph::from_cargo_resolve(CargoResolveView::from_rows(
                            vec![],
                            vec![],
                        ))
                        .unwrap(),
                    ),
                }),
                None,
                Default::default(),
            );
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let cancellation = crate::CancellationToken::default();
        let context = DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &request,
            limits: Default::default(),
            cancellation: &cancellation,
        };
        let subset = workspace.dependency_pack_activation_inputs(
            &[],
            &context,
            None,
            DependencyPackPublicationKind::Subset,
        );
        assert!(subset.rust_cargo_graph.is_some());
        workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models()
            .install_carried_dependency_evidence(
                false,
                vec![],
                vec![],
                Some(subset),
                None,
                Default::default(),
            );
        let full = workspace.dependency_pack_activation_inputs(
            &[],
            &context,
            None,
            DependencyPackPublicationKind::Full,
        );
        assert!(full.rust_cargo_graph.is_none());
    }

    #[test]
    #[hardwon("#16779: an empty pinned workspace observed files created after the pin")]
    fn empty_pinned_view_does_not_observe_successor_files() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("config.json"), "{\"enabled\":true}").unwrap();
        let project = Arc::new(FilesystemProject::new(&root).unwrap());
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default()).unwrap();
        assert!(matches!(workspace, WorkspaceAnalyzer::Empty(_)));
        let pinned = workspace
            .pin_current_view(&crate::CancellationToken::new())
            .unwrap();
        let config = ProjectFile::new(root.clone(), "config.json");
        assert_eq!(
            pinned
                .authority()
                .project()
                .read_disk_bytes(&config)
                .unwrap(),
            b"{\"enabled\":true}"
        );
        std::fs::write(root.join("config.json"), "changed").unwrap();
        assert_eq!(
            pinned
                .authority()
                .project()
                .read_disk_bytes(&config)
                .unwrap(),
            b"{\"enabled\":true}"
        );
        std::fs::write(root.join("later.rs"), "fn later() {}\n").unwrap();
        assert!(
            pinned
                .authority()
                .project()
                .file_by_rel_path(Path::new("later.rs"))
                .is_none()
        );
        assert_eq!(pinned.authority().project().all_files().unwrap().len(), 1);
    }

    #[test]
    #[hardwon(
        "#12040: EmptyAnalyzer dropped store failures through the no-op record_query_failure default"
    )]
    fn empty_analyzer_failed_listing_fill_recovers() {
        use crate::analyzer::common::{QueryCacheCell, replayable_query_cache_cell};
        use crate::analyzer::{AnalyzerQueryScope, QueryReadIncomplete};
        use std::sync::atomic::{AtomicBool, Ordering};

        struct ListingProject {
            root: PathBuf,
            fail: AtomicBool,
        }
        impl Project for ListingProject {
            fn root(&self) -> &Path {
                &self.root
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                BTreeSet::new()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                if self.fail.load(Ordering::Relaxed) {
                    Err(std::io::Error::other("12040 listing failed"))
                } else {
                    Ok(BTreeSet::new())
                }
            }
            fn all_files_with_omissions(
                &self,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
            {
                self.all_files().map(|files| {
                    brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing::new(
                        Arc::new(files),
                        Arc::new(Vec::new()),
                    )
                })
            }
            fn analyzable_files(&self, _: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.all_files()
            }
            fn file_by_rel_path(&self, _: &Path) -> Option<ProjectFile> {
                None
            }
        }
        let temp = tempfile::tempdir().unwrap();
        let project = Arc::new(ListingProject {
            root: temp.path().to_path_buf(),
            fail: AtomicBool::new(false),
        });
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project.clone(), AnalyzerConfig::default())
                .unwrap();
        assert!(matches!(&workspace, WorkspaceAnalyzer::Empty(_)));
        assert!(workspace.store().is_some());
        let analyzer = workspace.analyzer();
        assert!(analyzer.workspace_content_identities().is_none());
        let cell = QueryCacheCell::new();
        project.fail.store(true, Ordering::Relaxed);
        {
            let scope = AnalyzerQueryScope::for_retained_fill(analyzer);
            let answer = replayable_query_cache_cell(analyzer, &cell, || {
                Arc::new(crate::analyzer::i_analyzer::project_source_file_inventory(
                    analyzer,
                ))
            });
            assert!(!answer.complete);
            assert!(matches!(
                scope.read_completion(),
                Err(QueryReadIncomplete::StoreFailure(_))
            ));
            assert!(
                scope
                    .store_error()
                    .unwrap()
                    .to_string()
                    .contains("12040 listing failed")
            );
        }
        project.fail.store(false, Ordering::Relaxed);
        let scope = AnalyzerQueryScope::for_retained_fill(analyzer);
        let mut rebuilt = false;
        let answer = replayable_query_cache_cell(analyzer, &cell, || {
            rebuilt = true;
            Arc::new(crate::analyzer::i_analyzer::project_source_file_inventory(
                analyzer,
            ))
        });
        assert!(rebuilt, "failed fill must not be retained");
        assert!(answer.complete);
        assert!(scope.read_completion().is_ok());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11902: absent generation membership silently triggered live discovery"
    )]
    fn dependency_discovery_missing_generation_listing_is_typed_incomplete() {
        struct NoListing(PathBuf);
        impl Project for NoListing {
            fn root(&self) -> &Path {
                &self.0
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                BTreeSet::new()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                panic!("discovery must not scan")
            }
            fn analyzable_files(&self, _: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
                panic!("discovery must not scan")
            }
            fn file_by_rel_path(&self, _: &Path) -> Option<ProjectFile> {
                panic!("discovery must not probe")
            }
        }
        let temp = tempfile::tempdir().unwrap();
        let workspace = WorkspaceAnalyzer::Empty(EmptyAnalyzer::new(Arc::new(NoListing(
            temp.path().to_path_buf(),
        ))));
        assert!(workspace.dependency_discovery_project().is_err());
        let config = AnalyzerConfig::default();
        let cancellation = crate::CancellationToken::new();
        let ecosystems = [
            DependencyPackEcosystem::Npm,
            DependencyPackEcosystem::Go,
            DependencyPackEcosystem::Cargo,
        ];
        for ecosystem in ecosystems {
            let discovery = workspace.resolve_dependency_discovery(
                ecosystem,
                &config,
                &DependencyPackLimits::default(),
                &cancellation,
            );
            assert!(!discovery.complete);
            assert_eq!(discovery.incomplete_reason, Some(crate::analyzer::semantic_model::DependencyDiscoveryIncompleteReason::GenerationListingUnavailable));
        }
        let catalog = SemanticPackCatalog::open_ephemeral(
            crate::analyzer::semantic_model::CatalogOptions::default(),
        )
        .unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            bifrost_version: "0.0.0".parse().unwrap(),
            approximate_standard_libraries: Vec::new(),
            evidence: Vec::new(),
            controls: Vec::new(),
            limits: Default::default(),
        };
        let activation = workspace.activate_dependency_packs(
            &config,
            &ecosystems,
            DependencyPackWorkspaceContext {
                catalog: &catalog,
                persistence: None,
                activation: &request,
                limits: Default::default(),
                cancellation: &cancellation,
            },
        );
        assert_eq!(activation.ecosystems.len(), ecosystems.len());
        for ecosystem in activation.ecosystems {
            assert!(!ecosystem.discovery.complete);
            assert_eq!(ecosystem.discovery.incomplete_reason, Some(crate::analyzer::semantic_model::DependencyDiscoveryIncompleteReason::GenerationListingUnavailable));
        }
        let mut explicit = request.clone();
        explicit.evidence.push(SemanticModelActivationEvidence {
            authored_block: None,
            language: "go".into(),
            ecosystem: "go".into(),
            package: None,
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        });
        let independent = workspace.activate_dependency_packs(
            &config,
            &ecosystems,
            DependencyPackWorkspaceContext {
                catalog: &catalog,
                persistence: None,
                activation: &explicit,
                limits: Default::default(),
                cancellation: &cancellation,
            },
        );
        assert!(!independent.complete());
        assert!(
            independent.runtime.is_some(),
            "independent evidence must reach activation"
        );
        cancellation.cancel();
        let cancelled = workspace.resolve_dependency_discovery(
            DependencyPackEcosystem::Go,
            &config,
            &DependencyPackLimits::default(),
            &cancellation,
        );
        assert!(cancelled.cancelled);
        assert!(!cancelled.complete);
    }

    #[test]
    fn external_discovery_capture_changes_identity_only_for_observed_files() {
        use crate::analyzer::dependency_support::{
            capture_external_discovery_reads, declare_external_discovery_reads_complete,
            report_external_discovery_read,
        };
        use crate::analyzer::semantic_model::ExternalDiscoveryRead;
        let temp = tempfile::tempdir().unwrap();
        let observed = temp.path().join("Cargo.lock");
        let unrelated = temp.path().join("edited.rs");
        std::fs::write(&observed, b"one").unwrap();
        let identity = || {
            let (_, reads) = capture_external_discovery_reads(|| {
                let bytes = std::fs::read(&observed).unwrap();
                report_external_discovery_read(ExternalDiscoveryRead::file(&observed, &bytes));
                declare_external_discovery_reads_complete();
            });
            let evidence = DependencyDiscoveryEvidence::from_outcome(
                &DependencyDiscoveryOutcome::complete(Vec::new()),
            )
            .with_external_reads(reads.keys, reads.complete);
            assert!(evidence.carry_eligible_external_reads().is_some());
            evidence.external_read_identity
        };
        let first = identity();
        std::fs::write(&unrelated, b"edit").unwrap();
        assert_eq!(first, identity());
        std::fs::write(&observed, b"two").unwrap();
        assert_ne!(first, identity());
        let (_, incomplete) = capture_external_discovery_reads(|| {
            report_external_discovery_read(ExternalDiscoveryRead::file(&observed, b"two"));
        });
        assert!(
            DependencyDiscoveryEvidence::from_outcome(&DependencyDiscoveryOutcome::complete(
                Vec::new()
            ))
            .with_external_reads(incomplete.keys, incomplete.complete)
            .carry_eligible_external_reads()
            .is_none()
        );
    }

    #[test]
    fn project_discovery_read_identity_tracks_manifest_not_unread_source() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[dependencies]\nserde_json = \"1\"\n",
        )
        .unwrap();
        std::fs::write(root.join("src/untouched.rs"), "fn untouched() {}\n").unwrap();
        std::fs::write(root.join("src/edited.rs"), "fn edited() {}\n").unwrap();

        let identity = || {
            let project = Arc::new(FilesystemProject::new(root.clone()).unwrap());
            let workspace = WorkspaceAnalyzer::Empty(EmptyAnalyzer::new(project));
            let manifest = ProjectFile::new(root.clone(), "Cargo.toml");
            let (_, reads) = super::super::i_analyzer::capture_with_read_ledger_scope(
                workspace.analyzer(),
                None,
                || {
                    workspace
                        .analyzer()
                        .project()
                        .read_file_snapshot(&manifest)
                        .unwrap();
                },
            );
            assert_eq!(reads.unattributed_reads(), 0);
            assert!(reads.keys().iter().any(|key| matches!(key, crate::analyzer::ReadKey::File { rel_path, .. } if rel_path.as_ref() == "Cargo.toml")));
            let evidence = DependencyDiscoveryEvidence::from_outcome(
                &DependencyDiscoveryOutcome::complete(Vec::new()),
            )
            .with_project_reads(reads.canonical_keys(), reads.digest().digest());
            assert_eq!(evidence.project_read_keys.len(), reads.len());
            evidence.project_read_identity
        };
        let first = identity();
        std::fs::write(
            root.join("src/edited.rs"),
            "fn edited() { println!(\"changed\"); }\n",
        )
        .unwrap();
        assert_eq!(first, identity());
        std::fs::write(
            root.join("Cargo.toml"),
            "[dependencies]\nserde_json = \"2\"\n",
        )
        .unwrap();
        assert_ne!(first, identity());
    }

    use brokk_bifrost_store::analyzer::store::liveness::Liveness;

    use crate::analyzer::FilesystemProject;

    use crate::analyzer::ProjectFile;

    use crate::gitblob::test_repo::commit_all;
    use crate::gitblob::test_repo::init_repo;
    use crate::path_normalization::NormalizePath;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9737: a storeless workspace's semantic oracle panicked asking for a budget"
    )]
    fn a_storeless_workspace_builds_its_semantic_oracle_without_retaining() {
        let temp = tempfile::tempdir().unwrap();
        let project = Arc::new(FilesystemProject::new(temp.path().to_path_buf()).unwrap());
        let workspace = WorkspaceAnalyzer::Empty(EmptyAnalyzer::new(project));
        let owner_bytes = workspace.retention_budget().accounted_bytes();
        drop(workspace.semantic_oracle_provider());
        // Required activation metadata belongs to the workspace; creating and
        // dropping an oracle must retain no additional cache allocation.
        assert_eq!(workspace.retention_budget().accounted_bytes(), owner_bytes);
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21013: warm workspace updates lost omissions for new unlisted symlinks"
    )]
    fn workspace_update_refreshes_new_symlink_omissions() {
        use std::os::unix::fs::symlink;

        let _language =
            crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Rust]);
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("workspace");
        std::fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap().normalize();
        std::fs::write(root.join("kept.rs"), "fn kept() {}\n").unwrap();
        let repo = init_repo(&root);
        commit_all(&repo, "initial source");
        let outside = temp.path().join("outside.rs");
        std::fs::write(&outside, "fn outside() {}\n").unwrap();
        // Let the freshly created Git index and ignore-input directory timestamps
        // leave the receipt's two-second racy window before the first capture.
        std::thread::sleep(std::time::Duration::from_millis(2100));
        let cache = Arc::new(crate::analyzer::WorkspaceFileListingCache::new(
            root.clone(),
        ));
        let project =
            Arc::new(FilesystemProject::with_cached_listing(&root, Arc::clone(&cache)).unwrap());
        let mut workspace = WorkspaceAnalyzer::build_ephemeral_for_languages_footgun(
            project,
            AnalyzerConfig::default(),
            &BTreeSet::from([Language::Java]),
        )
        .unwrap();
        assert_eq!(cache.walk_count(), 1);
        assert!(
            cache.cached_listing().is_some(),
            "workspace build left cache cold"
        );

        std::fs::write(root.join("new.rs"), "fn new() {}\n").unwrap();
        workspace = workspace.update(&BTreeSet::from([ProjectFile::new(&root, "new.rs")]));
        assert!(!workspace.has_update_failure());
        assert_eq!(
            cache.walk_count(),
            1,
            "regular file should use the point update"
        );

        for (name, target) in [
            ("dangling.rs", root.join("missing.rs")),
            ("escaping.rs", outside),
        ] {
            let before_walks = cache.walk_count();
            symlink(target, root.join(name)).unwrap();
            workspace = workspace.update(&BTreeSet::from([ProjectFile::new(&root, name)]));
            assert!(!workspace.has_update_failure());
            assert!(cache.walk_count() > before_walks, "{name} must refresh");
            let cold = WorkspaceAnalyzer::build_ephemeral_for_languages_footgun(
                Arc::new(FilesystemProject::new(&root).unwrap()),
                AnalyzerConfig::default(),
                &BTreeSet::from([Language::Java]),
            )
            .unwrap();
            let warm_listing = workspace
                .analyzer()
                .generation_membership()
                .listing()
                .unwrap();
            let cold_listing = cold.analyzer().generation_membership().listing().unwrap();
            assert_eq!(warm_listing.files(), cold_listing.files(), "{name}");
            let mut warm_omissions = warm_listing.omissions().as_ref().clone();
            let mut cold_omissions = cold_listing.omissions().as_ref().clone();
            warm_omissions.sort();
            cold_omissions.sort();
            assert_eq!(warm_omissions, cold_omissions, "{name}");
            assert!(
                warm_omissions
                    .iter()
                    .any(|omission| omission.path == Path::new(name))
            );
        }
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21066: a live listing refill certified discovery against a different captured omission set"
    )]
    fn discovery_carry_checks_captured_omissions_after_live_refill() {
        use crate::analyzer::dependency_support::declare_external_discovery_reads_complete;
        use crate::analyzer::read_verification::UpdateDecision;
        use crate::analyzer::semantic::read_ledger::{
            LookupQuestion, ReadKey, WorkspaceFactFamily,
        };
        use crate::analyzer::semantic_model::capture_dependency_discovery;
        use brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason;
        use std::os::unix::fs::symlink;

        let _language = crate::analyzer::test_support::pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        std::fs::write(root.join("keep.rb"), "def keep\nend\n").unwrap();
        std::fs::write(root.join("README.md"), "before\n").unwrap();
        let repo = init_repo(&root);
        commit_all(&repo, "initial workspace");
        std::thread::sleep(std::time::Duration::from_millis(2100));
        let cache = Arc::new(crate::analyzer::WorkspaceFileListingCache::new(
            root.clone(),
        ));
        let project =
            Arc::new(FilesystemProject::with_cached_listing(&root, Arc::clone(&cache)).unwrap());
        let config = AnalyzerConfig::default();
        let limits = DependencyPackLimits::default();
        let build = || {
            WorkspaceAnalyzer::build_ephemeral_footgun(
                Arc::clone(&project) as Arc<dyn Project>,
                config.clone(),
            )
            .unwrap()
        };
        let before = build();
        let captured = capture_dependency_discovery(before.analyzer(), &config, limits, || {
            let view = before.dependency_discovery_project().unwrap();
            assert!(
                view.all_files_with_omissions()
                    .unwrap()
                    .omissions()
                    .is_empty()
            );
            assert!(view.configuration_listing_omissions_complete());
            declare_external_discovery_reads_complete();
            DependencyDiscoveryOutcome::complete(Vec::new())
        });
        assert!(captured.external_reads.complete);
        assert!(
            captured.project_read_keys.iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    question: LookupQuestion::WorkspaceFact {
                        family: WorkspaceFactFamily::WorkspaceConfigurationOmissions,
                        ..
                    },
                    ..
                }
            )),
            "capture must record omission evidence: {:?}",
            captured.project_read_keys
        );
        let evidence = DependencyDiscoveryEvidence::from_outcome(&captured.outcome)
            .with_project_reads(
                Arc::clone(&captured.project_read_keys),
                captured.project_read_identity,
            )
            .with_external_reads(
                captured.external_reads.keys.clone(),
                captured.external_reads.complete,
            );
        assert!(dependency_external_reads_unchanged(&evidence));
        before
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .install_carried_dependency_evidence(
                false,
                vec![(Language::Ruby, Arc::new(evidence))],
                vec![],
                None,
                Some(vec![DependencyPackEcosystem::Ruby]),
                Default::default(),
            );
        assert!(
            before
                .analyzer()
                .peek_dependency_discovery_evidence(Language::Ruby)
                .is_some()
        );

        // This is a synthetic discovery receipt, not a full Ruby or npm resolver.
        // An unrelated body edit keeps the observed file and omission sets intact.
        std::fs::write(root.join("README.md"), "after\n").unwrap();
        let clean = build();
        assert!(clean.captured_dependency_discovery_is_current(&captured, &config, limits));
        before.carry_verified_dependency_evidence(&clean, None, |_| {
            UpdateDecision::AllMayHaveChanged("test")
        });
        assert!(
            clean
                .analyzer()
                .peek_dependency_discovery_evidence(Language::Ruby)
                .is_some(),
            "unchanged omissions must carry"
        );

        // Reverse ordering: the generation captured no omission, then the
        // live listing acquired one before the existing verifier replayed it.
        let reverse = build();
        assert!(reverse.captured_dependency_discovery_is_current(&captured, &config, limits));
        symlink("missing-lock.json", root.join("package-lock.json")).unwrap();
        project.invalidate_cached_file_listing();
        assert!(
            project
                .all_files_with_omissions()
                .unwrap()
                .omissions()
                .iter()
                .any(|omission| {
                    omission.path == Path::new("package-lock.json")
                        && omission.reason == WorkspaceFileOmissionReason::DanglingSymlink
                })
        );
        assert!(
            reverse
                .analyzer()
                .generation_membership()
                .listing()
                .unwrap()
                .omissions()
                .is_empty()
        );
        assert!(!reverse.captured_dependency_discovery_is_current(&captured, &config, limits));
        before.carry_verified_dependency_evidence(&reverse, None, |_| {
            UpdateDecision::AllMayHaveChanged("test")
        });
        assert!(
            reverse
                .analyzer()
                .peek_dependency_discovery_evidence(Language::Ruby)
                .is_none(),
            "live omission must refuse stale evidence"
        );
        std::fs::remove_file(root.join("package-lock.json")).unwrap();
        project.invalidate_cached_file_listing();

        symlink("missing-lock.json", root.join("package-lock.json")).unwrap();
        project.invalidate_cached_file_listing();
        let next = build();
        let captured_listing = next.analyzer().generation_membership().listing().unwrap();
        assert!(captured_listing.omissions().iter().any(|omission| {
            omission.path == Path::new("package-lock.json")
                && omission.reason == WorkspaceFileOmissionReason::DanglingSymlink
        }));
        std::fs::remove_file(root.join("package-lock.json")).unwrap();
        project.invalidate_cached_file_listing();
        assert!(
            project
                .all_files_with_omissions()
                .unwrap()
                .omissions()
                .is_empty()
        );
        assert!(
            next.analyzer()
                .project()
                .all_files_with_omissions()
                .unwrap()
                .omissions()
                .is_empty(),
            "live cache was refilled before verification"
        );
        assert!(
            next.analyzer()
                .generation_membership()
                .listing()
                .unwrap()
                .omissions()
                .iter()
                .any(|omission| omission.path == Path::new("package-lock.json"))
        );
        assert!(!next.captured_dependency_discovery_is_current(&captured, &config, limits));
        before.carry_verified_dependency_evidence(&next, None, |_| {
            UpdateDecision::AllMayHaveChanged("test")
        });
        assert!(
            next.analyzer()
                .peek_dependency_discovery_evidence(Language::Ruby)
                .is_none(),
            "captured omission must refuse stale evidence"
        );
    }

    #[test]
    fn selected_project_listing_tracks_file_changes() {
        let _language =
            crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Java]);
        let temp = tempfile::tempdir().unwrap();
        // `with_cached_listing` asserts the cache root equals its canonical,
        // normalized root; Windows `canonicalize` returns a verbatim `\\?\`
        // spelling that only `normalize` collapses.
        let root = temp.path().canonicalize().unwrap().normalize();
        std::fs::write(root.join("kept.java"), "class Kept {}\n").unwrap();
        std::fs::write(root.join("café.java"), "class Cafe {}\n").unwrap();
        let repository = init_repo(&root);
        commit_all(&repository, "initial source files");
        #[cfg(unix)]
        struct RestorePermissions(std::path::PathBuf);
        #[cfg(unix)]
        impl Drop for RestorePermissions {
            fn drop(&mut self) {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700))
                    .expect("restore directory permissions");
            }
        }
        #[cfg(unix)]
        let _restore = {
            use std::os::unix::{
                ffi::OsStringExt,
                fs::{PermissionsExt, symlink},
            };
            std::fs::write(root.join("target.json"), "{}").unwrap();
            std::fs::create_dir(root.join("target-dir")).unwrap();
            std::fs::write(root.join("target-dir/inside.json"), "{}").unwrap();
            symlink("target.json", root.join("file-link.json")).unwrap();
            symlink("target-dir", root.join("dir-link")).unwrap();
            symlink("absent.json", root.join("dangling.json")).unwrap();
            match std::fs::write(
                root.join(std::ffi::OsString::from_vec(b"nonutf-\xff.json".to_vec())),
                "{}",
            ) {
                Ok(()) => {}
                // APFS refuses non-UTF-8 names with EILSEQ (#10379). The rest
                // of the listing contract still holds there; only this
                // spelling cannot be exercised.
                Err(error) if error.raw_os_error() == Some(libc::EILSEQ) => {}
                Err(error) => panic!("non-UTF-8 name: {error:?}"),
            }
            let unreadable = root.join("unreadable");
            std::fs::create_dir(&unreadable).unwrap();
            std::fs::write(unreadable.join("inside.json"), "{}").unwrap();
            let restore = RestorePermissions(unreadable.clone());
            std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o0)).unwrap();
            restore
        };

        let listing = Arc::new(crate::analyzer::WorkspaceFileListingCache::new(
            root.clone(),
        ));
        let project: Arc<dyn Project> =
            Arc::new(FilesystemProject::with_cached_listing(root.clone(), listing).unwrap());
        let selected = Arc::new(SelectedConfigurationProject::new(
            crate::analyzer::project_read_facade::with_project_read_slot(project),
            Language::Java,
            Arc::new(
                brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            ),
            brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId {
                workspace_id: brokk_bifrost_store_api::snapshot::WorkspaceId::for_root(&root),
                lang: Language::Java.config_label().to_owned(),
                generation: brokk_bifrost_store_api::snapshot::GenerationId::BOOTSTRAP,
                revision: 0,
            },
            None,
        ));
        let observed = selected.all_files_with_ignore_observation().unwrap();
        assert!(observed.configuration_omissions_complete);
        let source_listing = selected.project.all_files_with_omissions().unwrap();
        assert_eq!(observed.listing, source_listing);
        let (pinned, _) =
            super::super::project_read_facade::with_live_empty_pinned_sources_with_contract(
                Arc::clone(&selected) as Arc<dyn Project>,
                Ok(observed.listing.clone()),
                &crate::retention_budget::RetentionBudget::for_tests(),
                observed.configuration_omissions_complete,
            );
        assert!(pinned.configuration_listing_omissions_complete());
        assert_eq!(pinned.all_files_with_omissions().unwrap(), source_listing);
        let recaptured = pinned.all_files_with_ignore_observation().unwrap();
        assert!(recaptured.configuration_omissions_complete);
        assert_eq!(recaptured.listing, source_listing);

        #[cfg(unix)]
        if std::fs::read_dir(root.join("unreadable")).is_err() {
            use brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason;
            for listing in [&source_listing, &pinned.all_files_with_omissions().unwrap()] {
                assert!(listing.omissions().iter().any(|omission| {
                    omission.reason == WorkspaceFileOmissionReason::WalkError
                        && (omission.path.as_os_str().is_empty()
                            || omission.path == Path::new("unreadable"))
                }));
            }
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                root.join("unreadable"),
                std::fs::Permissions::from_mode(0o700),
            )
            .unwrap();
            selected.invalidate_cached_file_listing();
            assert!(
                selected
                    .all_files()
                    .unwrap()
                    .contains(&ProjectFile::new(root.clone(), "unreadable/inside.json"))
            );
        }

        let assert_matches_fresh_project = || {
            let fresh = FilesystemProject::new(root.clone()).unwrap();
            let selected_files = selected.all_files().unwrap();
            let fresh_files = fresh.all_files().unwrap();
            assert_eq!(selected_files, fresh_files);
            assert_eq!(
                selected.analyzable_files(Language::Java).unwrap(),
                fresh.analyzable_files(Language::Java).unwrap()
            );
            assert_eq!(
                selected
                    .analyzable_files_from(&selected_files, Language::Java)
                    .unwrap(),
                fresh
                    .analyzable_files_from(&fresh_files, Language::Java)
                    .unwrap()
            );
            assert!(selected.workspace_file_listing_count() >= 2);
        };

        let kept = ProjectFile::new(&root, "kept.java");
        assert_eq!(selected.workspace_root_for_file(&kept), root);
        assert_eq!(selected.persistence_root(), Some(root.as_path()));
        assert!(!selected.is_gitignored(Path::new("kept.java")));
        assert_matches_fresh_project();

        std::fs::write(root.join("新規.java"), "class Added {}\n").unwrap();
        if !selected.update_cached_listing_for_path(Path::new("新規.java")) {
            selected.invalidate_cached_file_listing();
        }
        assert_matches_fresh_project();

        std::fs::remove_file(root.join("café.java")).unwrap();
        assert!(selected.update_cached_listing_for_path(Path::new("café.java")));
        assert_matches_fresh_project();

        std::fs::rename(root.join("kept.java"), root.join("renamed.java")).unwrap();
        assert!(selected.update_cached_listing_for_path(Path::new("kept.java")));
        if !selected.update_cached_listing_for_path(Path::new("renamed.java")) {
            selected.invalidate_cached_file_listing();
        }
        assert_matches_fresh_project();

        selected.invalidate_cached_file_listing();
        assert_eq!(
            selected.all_files().unwrap(),
            FilesystemProject::new(root.clone())
                .unwrap()
                .all_files()
                .unwrap()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                root.join("unreadable"),
                std::fs::Permissions::from_mode(0o700),
            )
            .unwrap();
        }
    }

    #[cfg(test)]
    use brokk_bifrost_test_macros::hardwon;

    #[cfg(test)]
    #[test]
    #[hardwon("#2542: workspace snapshot reused a disk identity after source bytes changed")]
    fn build_snapshot_rejects_changed_disk_identity_and_recomputes() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let file = ProjectFile::new(&root, "Sample.java");
        std::fs::write(file.abs_path(), "class Disk {}").unwrap();
        let repository = init_repo(&root);
        commit_all(&repository, "disk source");

        let project = FilesystemProject::new(&root).unwrap();
        let repository = crate::gitblob::discover(&root).unwrap();
        let liveness = Liveness::new(repository).unwrap();
        let snapshot =
            WorkspaceBuildSnapshot::capture(&project, Some(&liveness), &[Language::Java])
                .expect("Git-backed disk snapshot");
        let old_oid = snapshot
            .live_entry(&project, &file)
            .expect("disk live entry")
            .oid();

        std::fs::write(file.abs_path(), "class DiskUpdated {}").unwrap();
        assert!(snapshot.live_entry(&project, &file).is_none());

        let refreshed =
            WorkspaceBuildSnapshot::capture(&project, Some(&liveness), &[Language::Java])
                .expect("refreshed disk snapshot");
        let new_oid = refreshed
            .live_entry(&project, &file)
            .expect("refreshed disk live entry")
            .oid();
        assert_ne!(old_oid, new_oid);
    }

    #[test]
    fn selected_configuration_bounds_raw_bytes_and_forwards_other_paths() {
        use crate::analyzer::store::WorkspaceConfigurationInput;
        use brokk_bifrost_core::analyzer::project::ProjectFileSnapshot;
        let _overlay = cargo_config_overlay();
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        std::fs::write(root.join("lib.rs"), [0xff, 0x00, b'a']).unwrap();
        let held = b"[package]\nname = \"held\"\n".to_vec();
        std::fs::write(root.join("Cargo.toml"), b"live").unwrap();
        let selected = SelectedConfigurationProject::captured(
            Arc::new(FilesystemProject::new(&root).unwrap()),
            Language::Rust,
            Arc::new(vec![WorkspaceConfigurationInput::new(
                "Cargo.toml".to_owned(),
                held.clone().into_boxed_slice(),
            )]),
            &[],
        );
        let config = ProjectFile::new(root.clone(), "Cargo.toml");
        let other = ProjectFile::new(root.clone(), "lib.rs");

        // The held bytes are bounded by their raw length, never the live file.
        assert_eq!(
            selected
                .read_file_snapshot_limited(&config, held.len())
                .unwrap(),
            Some(ProjectFileSnapshot::disk(held.clone()))
        );
        assert_eq!(
            selected
                .read_file_snapshot_limited(&config, held.len() - 1)
                .unwrap(),
            None
        );
        // Other paths take the delegate's own bounded raw read.
        assert_eq!(
            selected.read_file_snapshot_limited(&other, 3).unwrap(),
            Some(ProjectFileSnapshot::disk(vec![0xff, 0x00, b'a']))
        );
        assert_eq!(
            selected.read_file_snapshot_limited(&other, 2).unwrap(),
            None
        );
    }

    /// Treat `Cargo.toml` as a Rust configuration input in these lib tests,
    /// where no real language support is registered.
    fn cargo_config_overlay() -> crate::analyzer::store::language_support::fixture_overlay::Guard {
        use crate::analyzer::store::StoreLanguageSupport;
        use crate::analyzer::store::language_support::fixture_overlay;
        struct CargoConfigSupport;
        impl StoreLanguageSupport for CargoConfigSupport {
            fn is_configuration_input_path(&self, path: &Path) -> bool {
                path.file_name().is_some_and(|name| name == "Cargo.toml")
            }
        }
        let support: &'static dyn StoreLanguageSupport = Box::leak(Box::new(CargoConfigSupport));
        let overlay = fixture_overlay::push([None; Language::ANALYZABLE.len()]);
        fixture_overlay::set(Language::Rust, Box::leak(Box::new(support)));
        overlay
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21893: a bounded raw read of selected configuration loaded and hashed the whole value before checking the bound"
    )]
    fn selected_configuration_length_gates_the_raw_snapshot() {
        use crate::analyzer::store::WorkspaceConfigurationInput;
        use brokk_bifrost_core::analyzer::project::ProjectFileSnapshot;
        use std::sync::atomic::{AtomicUsize, Ordering};

        /// Reports a length but counts every body load.
        struct CountingSource {
            body: Vec<u8>,
            loads: Arc<AtomicUsize>,
        }
        impl ConfigurationSource for CountingSource {
            fn bytes(&self, _path: &str) -> std::io::Result<Option<Vec<u8>>> {
                self.loads.fetch_add(1, Ordering::Relaxed);
                Ok(Some(self.body.clone()))
            }
            fn byte_len(&self, _path: &str) -> std::io::Result<Option<u64>> {
                Ok(Some(self.body.len() as u64))
            }
        }

        let _overlay = cargo_config_overlay();
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let held = b"[package]\nname = \"held\"\n".to_vec();
        let config = ProjectFile::new(root.clone(), "Cargo.toml");
        let absent = ProjectFile::new(root.clone(), "sub/Cargo.toml");
        let input = || {
            WorkspaceConfigurationInput::new(
                "Cargo.toml".to_owned(),
                held.clone().into_boxed_slice(),
            )
        };

        let store =
            Arc::new(crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap());
        let generation = store
            .ensure_language_epoch_value("fixture", "test")
            .unwrap();
        let snapshot = store
            .sync_workspace_inputs_for_workspace(
                &crate::analyzer::store::WorkspaceId("b".repeat(64)),
                "fixture",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[input()],
                &[],
                &[],
            )
            .unwrap();
        let delegate: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let stored = SelectedConfigurationProject::new(
            Arc::clone(&delegate),
            Language::Rust,
            store,
            snapshot,
            None,
        );
        let captured = SelectedConfigurationProject::captured(
            Arc::clone(&delegate),
            Language::Rust,
            Arc::new(vec![input()]),
            &[],
        );
        let loads = Arc::new(AtomicUsize::new(0));
        let mut counting = SelectedConfigurationProject::captured(
            delegate,
            Language::Rust,
            Arc::new(Vec::new()),
            &[],
        );
        counting.source = Arc::new(CountingSource {
            body: held.clone(),
            loads: Arc::clone(&loads),
        });

        for (name, selected) in [("stored", &stored), ("captured", &captured)] {
            assert_eq!(
                selected
                    .read_file_snapshot_limited(&config, held.len() - 1)
                    .unwrap(),
                None,
                "{name}"
            );
            let fits = selected
                .read_file_snapshot_limited(&config, held.len())
                .unwrap()
                .expect("a bound the value fits admits it");
            assert_eq!(fits, ProjectFileSnapshot::disk(held.clone()), "{name}");
            assert_eq!(fits.oid(), ProjectFileSnapshot::disk(held.clone()).oid());
            assert_eq!(
                selected
                    .read_file_snapshot_limited(&absent, 1 << 20)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::NotFound,
                "{name}: an unselected configuration path is absent"
            );
        }

        assert_eq!(
            counting
                .read_file_snapshot_limited(&config, held.len() - 1)
                .unwrap(),
            None
        );
        assert_eq!(
            loads.load(Ordering::Relaxed),
            0,
            "an oversized value is refused from its length, never loaded"
        );
        assert!(
            counting
                .read_file_snapshot_limited(&config, held.len())
                .unwrap()
                .is_some()
        );
        assert_eq!(loads.load(Ordering::Relaxed), 1);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: each selected configuration read queried the unavailable relation per path"
    )]
    fn selected_configuration_reads_load_the_unavailable_map_once_per_snapshot() {
        use crate::analyzer::store::{
            StoreLanguageSupport, UnavailableConfigurationCause, UnavailableConfigurationInput,
            WorkspaceConfigurationInput, WorkspaceId,
        };
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        use brokk_bifrost_core::attribution::{StatementObserver, observe_statements};
        use brokk_bifrost_resolution::store_api::AnalyzerStoreApi;
        use std::sync::Mutex;

        struct Support {
            opt_in: bool,
            file_name: &'static str,
        }
        impl StoreLanguageSupport for Support {
            fn captures_unavailable_configuration_inputs(&self) -> bool {
                self.opt_in
            }
            fn is_configuration_input_path(&self, path: &Path) -> bool {
                path.file_name().is_some_and(|name| name == self.file_name)
            }
        }

        /// Run the mixed reads on one project and return every statement they issued.
        fn drive(
            language: Language,
            label: &str,
            support: &'static Support,
            gaps: &[UnavailableConfigurationInput],
            check_answers: bool,
        ) -> Vec<String> {
            let corrupt_path = format!("corrupt/{}", support.file_name);
            use brokk_bifrost_resolution::language_support::neutral_fixture;
            let _language = neutral_fixture::demand_installer_fixture(language, support);
            let name = support.file_name;
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
            let store =
                Arc::new(crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap());
            let generation = store.ensure_language_epoch_value(label, "test").unwrap();
            let snapshot = store
                .sync_workspace_inputs_with_unavailable_configuration(
                    &WorkspaceId("9".repeat(64)),
                    label,
                    generation,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[WorkspaceConfigurationInput::new(
                        name.to_owned(),
                        b"[project]".to_vec().into_boxed_slice(),
                    )],
                    gaps,
                    &[],
                    &[],
                    &[],
                    None,
                )
                .unwrap();
            if check_answers {
                // A row whose cause does not decode, in the same snapshot.
                let planted = snapshot.clone();
                let path = corrupt_path.clone();
                store.execute_selection_publication(move |conn| {
                    conn.execute(
                        "INSERT INTO workspace_unavailable_configuration_inputs(
                             workspace_id, lang, generation, rel_path, cause, valid_from)
                         VALUES(?1, ?2, ?3, ?4, 'not-a-cause', ?5)",
                        rusqlite::params![
                            planted.workspace_id.as_str(),
                            planted.lang,
                            planted.generation.0,
                            path,
                            planted.revision
                        ],
                    )
                    .unwrap();
                });
            }
            let selected =
                SelectedConfigurationProject::new(project, language, store.clone(), snapshot, None);
            struct Seen(Mutex<Vec<String>>);
            impl StatementObserver for Seen {
                fn statement(&self, sql: &str) {
                    self.0.lock().unwrap().push(sql.to_owned());
                }
            }
            let seen = Arc::new(Seen(Mutex::new(Vec::new())));
            let _subscription = observe_statements(seen.clone());

            let file = |path: String| ProjectFile::new(root.clone(), path);
            let held = file(name.to_owned());
            let oversized = file(format!("sub/{name}"));
            let refused = file(format!("bad/{name}"));
            let missing = file(format!("missing/{name}"));
            let kind = |file: &ProjectFile| selected.lookup_literal(file.rel_path()).1;
            let kinds = [&held, &oversized, &refused, &missing].map(kind);
            let reads = [
                selected.read_file_snapshot_limited(&held, 64).map(drop),
                selected
                    .read_file_snapshot_limited(&oversized, 64)
                    .map(drop),
                selected.read_file_snapshot_limited(&refused, 64).map(drop),
                selected.read_file_snapshot_limited(&missing, 64).map(drop),
                selected.read_source_snapshot_limited(&held, 64).map(drop),
                selected
                    .read_source_snapshot_limited(&refused, 64)
                    .map(drop),
                selected.read_source(&held).map(drop),
                selected.read_source(&oversized).map(drop),
            ];
            if check_answers {
                assert_eq!(
                    kinds,
                    [
                        WorkspacePathKind::File,
                        WorkspacePathKind::File,
                        WorkspacePathKind::Refused,
                        WorkspacePathKind::Absent,
                    ]
                );
                assert!(reads[0].is_ok(), "{reads:?}");
                assert!(reads[1].is_err() && reads[2].is_err(), "{reads:?}");
                assert_eq!(
                    reads[3].as_ref().unwrap_err().kind(),
                    std::io::ErrorKind::NotFound,
                    "an unselected path is absent"
                );
                assert!(reads[4].is_ok() && reads[5].is_err(), "{reads:?}");
                assert!(reads[6].is_ok() && reads[7].is_err(), "{reads:?}");

                // The undecodable row fails its own path as a store failure,
                // and no other path.
                let failures = store.selected_failure_counter().current();
                let error = selected.read_source(&file(corrupt_path)).unwrap_err();
                assert!(error.to_string().contains("not-a-cause"), "{error}");
                assert_eq!(store.selected_failure_counter().current(), failures + 1);
                assert!(selected.read_source(&held).is_ok());
                assert_eq!(store.selected_failure_counter().current(), failures + 1);
            }
            seen.0.lock().unwrap().clone()
        }

        let touching = |statements: &[String]| {
            statements
                .iter()
                .filter(|sql| sql.contains("workspace_unavailable_configuration_inputs"))
                .count()
        };
        let begins = |statements: &[String]| {
            statements
                .iter()
                .filter(|sql| sql.trim_start().to_ascii_uppercase().starts_with("BEGIN"))
                .count()
        };

        let python = drive(
            Language::Python,
            "python",
            &Support {
                opt_in: true,
                file_name: "pyproject.toml",
            },
            &[
                UnavailableConfigurationInput {
                    rel_path: "sub/pyproject.toml".to_owned(),
                    cause: UnavailableConfigurationCause::Oversized,
                },
                UnavailableConfigurationInput {
                    rel_path: "bad/pyproject.toml".to_owned(),
                    cause: UnavailableConfigurationCause::Refused,
                },
            ],
            true,
        );
        assert!(
            touching(&python) > 1,
            "declined scan then point probes: {python:?}"
        );
        assert!(
            begins(&python) > 0,
            "point probes use transactions: {python:?}"
        );
        assert!(
            python
                .iter()
                .any(|sql| sql.contains("workspace_input_sources")
                    || sql.contains("workspace_configuration")),
            "the selected reads ran: {python:?}"
        );

        let rust = drive(
            Language::Rust,
            "rust",
            &Support {
                opt_in: false,
                file_name: "Cargo.toml",
            },
            &[],
            false,
        );
        assert_eq!(touching(&rust), 0, "{rust:?}");
        assert!(
            rust.iter()
                .any(|sql| sql.contains("workspace_input_sources")
                    || sql.contains("workspace_configuration")),
            "the selected reads ran: {rust:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: the per-snapshot unavailable map was uncharged and rescanned by racing readers"
    )]
    fn selected_unavailable_map_is_loaded_once_and_other_reads_use_the_point_probe() {
        use crate::analyzer::store::{
            StoreLanguageSupport, UnavailableConfigurationCause, UnavailableConfigurationInput,
            WorkspaceConfigurationInput, WorkspaceId,
        };
        use crate::analyzer::test_support::workspace_test_budget;
        use crate::analyzer::{AnalyzerQueryScope, WorkspaceAnalyzer};
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        use brokk_bifrost_core::attribution::{StatementObserver, observe_statements};
        use brokk_bifrost_resolution::language_support::neutral_fixture;
        use brokk_bifrost_resolution::store_api::AnalyzerStoreApi;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct Support {
            opt_in: bool,
            file_name: &'static str,
        }
        impl StoreLanguageSupport for Support {
            fn captures_unavailable_configuration_inputs(&self) -> bool {
                self.opt_in
            }
            fn is_configuration_input_path(&self, path: &Path) -> bool {
                path.file_name().is_some_and(|name| name == self.file_name)
            }
        }
        static PYTHON: Support = Support {
            opt_in: true,
            file_name: "pyproject.toml",
        };
        static RUST: Support = Support {
            opt_in: false,
            file_name: "Cargo.toml",
        };

        /// Statements that read the whole relation and ones that probe one path.
        #[derive(Default)]
        struct Counts {
            full: AtomicUsize,
            point: AtomicUsize,
        }
        impl Counts {
            fn observe(&self, sql: &str) {
                if !sql.contains("workspace_unavailable_configuration_inputs") {
                    return;
                }
                let counter = if sql.contains("rel_path =") {
                    &self.point
                } else {
                    &self.full
                };
                counter.fetch_add(1, Ordering::SeqCst);
            }
            fn get(&self) -> (usize, usize) {
                (
                    self.full.load(Ordering::SeqCst),
                    self.point.load(Ordering::SeqCst),
                )
            }
        }
        impl StatementObserver for Counts {
            fn statement(&self, sql: &str) {
                self.observe(sql);
            }
        }
        fn watch(
            _store: &crate::analyzer::store::ConcreteAnalyzerStore,
            counts: &Arc<Counts>,
        ) -> impl Sized + use<> {
            observe_statements(counts.clone())
        }

        let paths = [
            "pyproject.toml",
            "sub/pyproject.toml",
            "bad/pyproject.toml",
            "none/pyproject.toml",
        ];
        let expected = [
            WorkspacePathKind::File,
            WorkspacePathKind::File,
            WorkspacePathKind::Refused,
            WorkspacePathKind::Absent,
        ];
        let open = |support: &'static Support, language: Language, capacity: Option<u64>| {
            let label = if support.opt_in { "python" } else { "rust" };
            let name = support.file_name;
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
            let store = Arc::new(match capacity {
                None => crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap(),
                Some(capacity) => {
                    let config = brokk_bifrost_core::analyzer::config::AnalyzerConfig::default();
                    let budget =
                        brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
                            capacity,
                        );
                    crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral_with_config(
                        &config, &budget,
                    )
                    .unwrap()
                }
            });
            let generation = store.ensure_language_epoch_value(label, "test").unwrap();
            let gaps = if support.opt_in {
                vec![
                    UnavailableConfigurationInput {
                        rel_path: format!("sub/{name}"),
                        cause: UnavailableConfigurationCause::Oversized,
                    },
                    UnavailableConfigurationInput {
                        rel_path: format!("bad/{name}"),
                        cause: UnavailableConfigurationCause::Refused,
                    },
                ]
            } else {
                Vec::new()
            };
            let snapshot = store
                .sync_workspace_inputs_with_unavailable_configuration(
                    &WorkspaceId("8".repeat(64)),
                    label,
                    generation,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[WorkspaceConfigurationInput::new(
                        name.to_owned(),
                        b"[project]".to_vec().into_boxed_slice(),
                    )],
                    &gaps,
                    &[],
                    &[],
                    &[],
                    None,
                )
                .unwrap();
            let selected = SelectedConfigurationProject::new(
                project,
                language,
                store.clone(),
                snapshot.clone(),
                None,
            );
            (dir, store, snapshot, selected)
        };
        let kinds = |selected: &SelectedConfigurationProject, support: &Support| {
            let swap = |path: &str| path.replace("pyproject.toml", support.file_name);
            paths.map(|path| selected.lookup_literal(Path::new(&swap(path))).1)
        };

        let _python = neutral_fixture::demand_installer_fixture(Language::Python, &PYTHON);

        // A budget that retains nothing: the map loads once, every later read
        // takes the point probe, answers stay exact, and nothing is retained.
        let (_dir, store, _snapshot, starved) = open(&PYTHON, Language::Python, Some(1));
        let counts = Arc::new(Counts::default());
        let watching = watch(&store, &counts);
        for _ in 0..2 {
            assert_eq!(kinds(&starved, &PYTHON), expected);
        }
        let (full, point) = counts.get();
        assert_eq!(full, 1, "one scan of the relation");
        assert!(point >= 4, "later reads probe by path: {point}");
        assert_eq!(starved.source.retained_bytes(), 0);
        drop(watching);

        // Racing cold readers: exactly one scans; the rest probe by path.
        let (_dir, store, snapshot, selected) = open(&PYTHON, Language::Python, None);
        let retained_before = store.retention_budget().accounted_bytes();
        let counts = Arc::new(Counts::default());
        let barrier = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    // The language hooks are installed per thread.
                    let _language =
                        neutral_fixture::demand_installer_fixture(Language::Python, &PYTHON);
                    let _watching = watch(&store, &counts);
                    barrier.wait();
                    assert_eq!(kinds(&selected, &PYTHON), expected);
                });
            }
        });
        assert_eq!(counts.get().0, 1, "racing readers scan the relation once");
        assert!(store.retention_budget().accounted_bytes() > retained_before);

        {
            // A language that does not track unavailable inputs never loads or
            // charges a map and never touches the relation, even while another
            // language's source retains a map on the same budget region.
            assert!(store.retention_budget().accounted_bytes() > retained_before);
            let _rust = neutral_fixture::demand_installer_fixture(Language::Rust, &RUST);
            let (_dir, store, _snapshot, rust) = open(&RUST, Language::Rust, None);
            let counts = Arc::new(Counts::default());
            let _watching = watch(&store, &counts);
            let rust_before = store.retention_budget().accounted_bytes();
            let rust_kinds = kinds(&rust, &RUST);
            assert_eq!(rust_kinds[0], WorkspacePathKind::File);
            assert_eq!(rust_kinds[3], WorkspacePathKind::Absent);
            assert_eq!(counts.get(), (0, 0));
            assert_eq!(store.retention_budget().accounted_bytes(), rust_before);
            // Only the Rust naming source retains bytes.
            assert_eq!(
                rust.selected_configuration_retained_bytes(),
                rust.naming_source
                    .as_ref()
                    .map_or(0, ConfigurationSource::retained_bytes)
            );
        }

        // An evicted map is not rescanned: later reads probe by path.
        let source = StoredConfigurationSource {
            store: store.clone(),
            snapshot: snapshot.clone(),
            unavailable: crate::analyzer::common::BudgetedArcCell::new(
                store.retention_budget(),
                "analysis.selected_unavailable_configuration",
                unavailable_configuration_map_bytes,
            ),
            load_claimed: std::sync::atomic::AtomicBool::new(false),
        };
        let counts = Arc::new(Counts::default());
        let watching = watch(&store, &counts);
        assert!(matches!(
            source.coordinate_status("sub/pyproject.toml"),
            Ok(
                brokk_bifrost_core::analyzer::configuration::SelectedCoordinateStatus::Unavailable(
                    crate::analyzer::store::UnavailableConfigurationCause::Oversized
                )
            )
        ));
        assert_eq!(counts.get(), (1, 0));
        assert!(source.unavailable.get().is_some());
        source.unavailable.invalidate_all();
        assert_eq!(usize::from(source.unavailable.get().is_some()), 0);
        assert!(matches!(
            source.coordinate_status("bad/pyproject.toml"),
            Ok(
                brokk_bifrost_core::analyzer::configuration::SelectedCoordinateStatus::Unavailable(
                    crate::analyzer::store::UnavailableConfigurationCause::Refused
                )
            )
        ));
        assert!(matches!(
            source.coordinate_status("none/pyproject.toml"),
            Ok(brokk_bifrost_core::analyzer::configuration::SelectedCoordinateStatus::Absent)
        ));
        assert_eq!(counts.get(), (1, 2), "the evicted map is never rescanned");

        // A cancelled query reads nothing, even with the map resident.
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("a.rb"), "def a\nend\n").unwrap();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            Arc::new(FilesystemProject::new(&root).unwrap()),
            AnalyzerConfig::default(),
            &workspace_test_budget(),
        )
        .unwrap();
        {
            let _rust = neutral_fixture::demand_installer_fixture(Language::Rust, &RUST);
            let (_dir, rust_store, rust_snapshot, _selected) = open(&RUST, Language::Rust, None);
            let rust = StoredConfigurationSource {
                store: rust_store.clone(),
                snapshot: rust_snapshot,
                unavailable: crate::analyzer::common::BudgetedArcCell::new(
                    rust_store.retention_budget(),
                    "analysis.selected_unavailable_configuration",
                    unavailable_configuration_map_bytes,
                ),
                load_claimed: std::sync::atomic::AtomicBool::new(false),
            };
            let token = crate::CancellationToken::new();
            token.cancel();
            let before = rust_store.retention_budget().accounted_bytes();
            let counts = Arc::new(Counts::default());
            let _watching = watch(&rust_store, &counts);
            let _scope = AnalyzerQueryScope::with_cancellation(workspace.analyzer(), &token);
            assert!(matches!(
                rust.unavailable_lookup("Cargo.toml"),
                Ok(UnavailableLookup::Point)
            ));
            assert_eq!(counts.get(), (0, 0));
            assert_eq!(rust_store.retention_budget().accounted_bytes(), before);
        }
        let warm = StoredConfigurationSource {
            store: store.clone(),
            snapshot,
            unavailable: crate::analyzer::common::BudgetedArcCell::new(
                store.retention_budget(),
                "analysis.selected_unavailable_configuration",
                unavailable_configuration_map_bytes,
            ),
            load_claimed: std::sync::atomic::AtomicBool::new(false),
        };
        assert!(warm.coordinate_status("sub/pyproject.toml").is_ok());
        assert!(warm.unavailable.get().is_some());
        let token = crate::CancellationToken::new();
        token.cancel();
        let failures = store.selected_failure_counter().current();
        let before = counts.get();
        {
            let _scope = AnalyzerQueryScope::with_cancellation(workspace.analyzer(), &token);
            let fill =
                brokk_bifrost_core::analyzer::configuration::SelectedConfigurationFill::begin(
                    Some(store.selected_failure_counter()),
                );
            let error = warm
                .coordinate_status("sub/pyproject.toml")
                .expect_err("a cancelled query refuses the read");
            assert!(
                error
                    .get_ref()
                    .and_then(|source| {
                        source
                            .downcast_ref::<brokk_bifrost_core::analyzer::store_error::StoreError>()
                    })
                    .is_some_and(|error| error.is_cancelled()),
                "{error:?}"
            );
            assert!(!fill.finish().0, "cancelled reads cannot be retained");
        }
        assert_eq!(counts.get(), before, "a cancelled read runs no SQL");
        assert_eq!(store.selected_failure_counter().current(), failures);
        drop(watching);

        struct CancelOnScan(crate::CancellationToken);
        impl StatementObserver for CancelOnScan {
            fn statement(&self, sql: &str) {
                if sql.contains(
                    "SELECT rel_path, cause FROM workspace_unavailable_configuration_inputs",
                ) {
                    self.0.cancel();
                }
            }
        }
        let cold = StoredConfigurationSource {
            store: store.clone(),
            snapshot: warm.snapshot.clone(),
            unavailable: crate::analyzer::common::BudgetedArcCell::new(
                store.retention_budget(),
                "analysis.selected_unavailable_configuration",
                unavailable_configuration_map_bytes,
            ),
            load_claimed: std::sync::atomic::AtomicBool::new(false),
        };
        let token = crate::CancellationToken::new();
        {
            let _scope = AnalyzerQueryScope::with_cancellation(workspace.analyzer(), &token);
            let _observer = observe_statements(Arc::new(CancelOnScan(token.clone())));
            let fill =
                brokk_bifrost_core::analyzer::configuration::SelectedConfigurationFill::begin(
                    Some(store.selected_failure_counter()),
                );
            assert!(cold.coordinate_status("sub/pyproject.toml").is_err());
            assert!(!fill.finish().0);
        }
        assert_eq!(store.selected_failure_counter().current(), failures);
        assert!(cold.unavailable.get().is_none());
        assert!(!cold.load_claimed.load(Ordering::Acquire));
        assert!(cold.coordinate_status("sub/pyproject.toml").is_ok());
        assert!(cold.unavailable.get().is_some());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22326: collecting Path components via PathBuf::push reparsed nested Windows drive-shaped names"
    )]
    fn exact_coordinate_key_preserves_nested_drive_shaped_components_across_spellings() {
        for (raw, expected) in [
            ("dir/a:b/Cargo.toml", Some("dir/a:b/Cargo.toml")),
            ("dir//a:b/Cargo.toml", Some("dir/a:b/Cargo.toml")),
            ("dir/./a:b/Cargo.toml", Some("dir/a:b/Cargo.toml")),
            ("dir/a:b/Cargo.toml/", Some("dir/a:b/Cargo.toml")),
            ("dir//a:/child", Some("dir/a:/child")),
            ("", None),
            ("./dir/a:b/Cargo.toml", None),
            ("dir/../a:b/Cargo.toml", None),
            ("/dir/a:b/Cargo.toml", None),
            ("dir/a\0b/Cargo.toml", None),
        ] {
            assert_eq!(
                exact_coordinate_key(Path::new(raw)).as_deref(),
                expected,
                "raw={raw:?}"
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            for raw in [
                std::ffi::OsStr::new("dir//a\\b/Cargo.toml"),
                std::ffi::OsStr::from_bytes(b"dir//a\xff/Cargo.toml"),
            ] {
                assert_eq!(exact_coordinate_key(Path::new(raw)), None, "raw={raw:?}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22326: a non-exact configuration path was keyed by its lossy rendering and read an exact twin's bytes or answered absent"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: the test drives the borrowed pinned-read surface with the raw connection"
    )]
    fn selected_configuration_refuses_non_exact_paths_without_aliasing_exact_twins() {
        use crate::analyzer::store::{WorkspaceConfigurationInput, WorkspaceId};
        use brokk_bifrost_core::analyzer::project::SelectedPathAbsence;
        use brokk_bifrost_core::contained_read::{ContainedReadRefusal, ContainedReadRefusalCause};
        use std::os::unix::ffi::OsStrExt;

        fn assert_non_exact_refusal(error: &std::io::Error, what: &str) {
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied, "{what}");
            let refusal = error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<ContainedReadRefusal>())
                .unwrap_or_else(|| panic!("{what} is not a contained-read refusal: {error:?}"));
            assert!(
                matches!(
                    refusal.cause,
                    ContainedReadRefusalCause::NonExactWorkspacePath
                ),
                "{what}: {refusal:?}"
            );
        }

        let _overlay = cargo_config_overlay();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let delegate: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let inputs = |twins: bool| {
            if twins {
                vec![
                    WorkspaceConfigurationInput::new(
                        "a/b/Cargo.toml".into(),
                        b"exact twin".to_vec().into_boxed_slice(),
                    ),
                    WorkspaceConfigurationInput::new(
                        "a\u{FFFD}/Cargo.toml".into(),
                        b"replacement twin".to_vec().into_boxed_slice(),
                    ),
                ]
            } else {
                Vec::new()
            }
        };
        let backslash = std::path::PathBuf::from("a\\b/Cargo.toml");
        let invalid = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(b"a\xff/Cargo.toml"));
        let invalid_directory = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(b"a\xff"));
        for twins in [true, false] {
            let store =
                Arc::new(crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap());
            let generation = store.ensure_language_epoch_value("rust", "test").unwrap();
            let snapshot = store
                .sync_workspace_inputs_for_workspace(
                    &WorkspaceId("e".repeat(64)),
                    "rust",
                    generation,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &inputs(twins),
                    &[],
                    &[],
                )
                .unwrap();
            let reader = store.read_conn().unwrap();
            let stored = SelectedConfigurationProject::new(
                Arc::clone(&delegate),
                Language::Rust,
                store.clone(),
                snapshot,
                None,
            );
            let captured = SelectedConfigurationProject::captured(
                Arc::clone(&delegate),
                Language::Rust,
                Arc::new(inputs(twins)),
                &[],
            );
            for (name, project) in [("stored", &stored), ("captured", &captured)] {
                for path in [&backslash, &invalid] {
                    let what = format!("{name} twins={twins} {path:?}");
                    let file = ProjectFile::new(root.clone(), path);
                    assert_non_exact_refusal(
                        &project.read_file_snapshot(&file).unwrap_err(),
                        &what,
                    );
                    assert_non_exact_refusal(
                        &project.read_file_snapshot_limited(&file, 1024).unwrap_err(),
                        &what,
                    );
                    assert_non_exact_refusal(
                        &project.read_source_snapshot(&file).unwrap_err(),
                        &what,
                    );
                    assert_non_exact_refusal(
                        &project
                            .read_source_snapshot_limited(&file, 1024)
                            .unwrap_err(),
                        &what,
                    );
                    assert_non_exact_refusal(
                        &project.selected_configuration_bytes(path).unwrap_err(),
                        &what,
                    );
                    assert_non_exact_refusal(
                        &project
                            .configuration_source_with_conn(&reader, path)
                            .unwrap_err(),
                        &what,
                    );
                    assert_eq!(
                        project.observe_rel_path(path).kind,
                        WorkspacePathKind::Refused,
                        "{what}"
                    );
                    assert_eq!(
                        project.probe_selected_path_absence(path),
                        SelectedPathAbsence::Unavailable,
                        "{what}"
                    );
                    assert!(!project.selected_configuration_lists_path(path), "{what}");
                }
                for non_exact_dir in [Path::new("a\\b"), invalid_directory.as_path()] {
                    assert_eq!(
                        project.observe_directory(non_exact_dir),
                        WorkspacePathKind::Refused,
                        "{name} twins={twins}: non-exact directory {non_exact_dir:?} must refuse instead of claiming absent or directory"
                    );
                }
                assert_eq!(
                    project.observe_directory(Path::new("")),
                    WorkspacePathKind::Directory,
                    "{name} twins={twins}"
                );
                let expected_dir = if name == "captured" && twins {
                    WorkspacePathKind::Directory
                } else {
                    WorkspacePathKind::Absent
                };
                for dir_spelling in ["a/b", "a//b", "a/b/", "a/./b"] {
                    assert_eq!(
                        project.observe_directory(Path::new(dir_spelling)),
                        expected_dir,
                        "{name} twins={twins} dir={dir_spelling}"
                    );
                }
                let expected_absence = if twins {
                    SelectedPathAbsence::Present
                } else {
                    SelectedPathAbsence::Absent
                };
                let expected_bytes = twins.then(|| b"exact twin".to_vec());
                let expected_text = twins.then(|| "exact twin".to_owned());
                for spelling in ["a/b/Cargo.toml", "a//b/Cargo.toml", "a/./b/Cargo.toml"] {
                    let probe = Path::new(spelling);
                    assert_eq!(
                        project.probe_selected_path_absence(probe),
                        expected_absence,
                        "{name} twins={twins} spelling={spelling}"
                    );
                    assert_eq!(
                        project.selected_configuration_bytes(probe).unwrap(),
                        expected_bytes,
                        "{name} twins={twins} spelling={spelling}"
                    );
                    assert_eq!(
                        project
                            .configuration_source_with_conn(&reader, probe)
                            .unwrap(),
                        expected_text,
                        "{name} twins={twins} spelling={spelling}"
                    );
                }
                if let Some(view) = project.selected_configuration_view() {
                    assert!(!view.observed_unavailable(), "{name} twins={twins}");
                    assert!(!view.lists_path(Path::new("")), "{name} twins={twins}");
                    assert!(!view.observed_unavailable(), "{name} twins={twins}");
                    assert!(
                        !view.lists_path(backslash.as_path()),
                        "{name} twins={twins}"
                    );
                    assert!(
                        view.observed_unavailable(),
                        "{name} twins={twins}: non-exact lists_path must mark view unavailable"
                    );
                }
                if twins {
                    // The exact spellings still answer from their own rows.
                    let exact = ProjectFile::new(root.clone(), "a/b/Cargo.toml");
                    assert_eq!(
                        project.read_file_snapshot(&exact).unwrap().bytes(),
                        b"exact twin",
                        "{name}"
                    );
                    let replacement = ProjectFile::new(root.clone(), "a\u{FFFD}/Cargo.toml");
                    assert_eq!(
                        project.read_file_snapshot(&replacement).unwrap().bytes(),
                        b"replacement twin",
                        "{name}"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod issue_21881_selected_unavailable_tests {
    use super::*;
    use crate::analyzer::store::{
        UnavailableConfigurationCause, UnavailableConfigurationInput, WorkspaceConfigurationInput,
        WorkspaceId,
    };
    use brokk_bifrost_core::analyzer::project::FilesystemProject;
    use brokk_bifrost_core::analyzer::project::SelectedPathAbsence;
    use brokk_bifrost_resolution::store_api::AnalyzerStoreApi;

    struct OptIn;
    impl crate::analyzer::store::StoreLanguageSupport for OptIn {
        fn captures_unavailable_configuration_inputs(&self) -> bool {
            true
        }
        fn is_configuration_input_path(&self, path: &Path) -> bool {
            path.file_name()
                .is_some_and(|name| name == "pyproject.toml" || name == "setup.py")
        }
    }

    /// A language whose support keeps the defaults: no opt-in to unavailable
    /// configuration capture.
    struct NoOptIn;
    impl crate::analyzer::store::StoreLanguageSupport for NoOptIn {}

    fn gap(path: &str, cause: UnavailableConfigurationCause) -> UnavailableConfigurationInput {
        UnavailableConfigurationInput {
            rel_path: path.to_owned(),
            cause,
        }
    }

    fn assert_unavailable<T: std::fmt::Debug>(result: std::io::Result<T>, what: &str) {
        let error = result.expect_err(what);
        assert_ne!(
            error.kind(),
            std::io::ErrorKind::NotFound,
            "{what}: an unavailable path must never read as absent: {error:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: selected configuration byte reads answered an unavailable path as absent"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: the test drives the borrowed pinned-read surface with the raw connection"
    )]
    fn every_selected_read_of_an_unavailable_path_fails_closed_without_a_store_failure() {
        let _language =
            brokk_bifrost_resolution::language_support::neutral_fixture::demand_installer_fixture(
                Language::Python,
                &OptIn,
            );
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let store =
            Arc::new(crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap());
        let generation = store.ensure_language_epoch_value("python", "test").unwrap();
        let snapshot = store
            .sync_workspace_inputs_with_unavailable_configuration(
                &WorkspaceId("e".repeat(64)),
                "python",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[WorkspaceConfigurationInput::new(
                    "ok/pyproject.toml".into(),
                    b"[project]".to_vec().into_boxed_slice(),
                )],
                &[
                    gap("pkg/pyproject.toml", UnavailableConfigurationCause::Refused),
                    gap(
                        "oversized/pyproject.toml",
                        UnavailableConfigurationCause::Oversized,
                    ),
                    gap("nr/setup.py", UnavailableConfigurationCause::NonRegular),
                    gap("a/b/pyproject.toml", UnavailableConfigurationCause::Refused),
                ],
                &[],
                &[],
                &[],
                None,
            )
            .unwrap();
        let selected = SelectedConfigurationProject::new(
            Arc::clone(&project),
            Language::Python,
            store.clone(),
            snapshot,
            None,
        );
        let counter = store.selected_failure_counter().current();
        let reader = store.read_conn().unwrap();
        let file = |path: &str| ProjectFile::new(root.clone(), path);

        // A literal Unix backslash reaches the same stored (folded) row.
        for path in [
            "pkg/pyproject.toml",
            "oversized/pyproject.toml",
            "nr/setup.py",
            "a/b/pyproject.toml",
            "a\\b/pyproject.toml",
        ] {
            assert_unavailable(selected.source.bytes(path), &format!("bytes {path}"));
            assert_unavailable(selected.source.byte_len(path), &format!("byte_len {path}"));
            assert_unavailable(selected.source.presence(path), &format!("presence {path}"));
            assert_unavailable(
                selected.source.bytes_with_conn(&reader, path),
                &format!("bytes_with_conn {path}"),
            );
            assert_unavailable(
                selected.read_source(&file(path)),
                &format!("read_source {path}"),
            );
            assert_unavailable(
                selected.read_file_snapshot_limited(&file(path), 64),
                &format!("read_file_snapshot_limited {path}"),
            );
            assert_unavailable(
                selected.selected_configuration_bytes(Path::new(path)),
                &format!("selected_configuration_bytes {path}"),
            );
            assert_unavailable(
                selected.configuration_source_with_conn(&reader, Path::new(path)),
                &format!("configuration_source_with_conn {path}"),
            );
            assert_eq!(
                selected.probe_selected_path_absence(Path::new(path)),
                SelectedPathAbsence::Unavailable,
                "{path}"
            );
        }

        let oversized = file("oversized/pyproject.toml");
        assert_eq!(
            selected.observe_rel_path(oversized.rel_path()).kind,
            WorkspacePathKind::File
        );
        assert_eq!(
            selected.lookup_literal(oversized.rel_path()).1,
            WorkspacePathKind::File
        );
        for error in [
            selected.read_file_snapshot(&oversized).unwrap_err(),
            selected
                .read_file_snapshot_limited(&oversized, 64)
                .unwrap_err(),
        ] {
            assert!(error.to_string().contains("Oversized"), "{error}");
        }

        // A healthy sibling in the same snapshot still reads.
        assert_eq!(
            selected
                .source
                .bytes("ok/pyproject.toml")
                .unwrap()
                .as_deref(),
            Some(b"[project]".as_slice())
        );
        assert_eq!(
            selected
                .source
                .bytes_with_conn(&reader, "ok/pyproject.toml")
                .unwrap()
                .as_deref(),
            Some(b"[project]".as_slice())
        );
        assert_eq!(
            store.selected_failure_counter().current(),
            counter,
            "an unavailable path is evidence, not a store failure"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: an exact selected read decoded every unavailable row of the snapshot, so an invalid row elsewhere failed healthy reads"
    )]
    fn an_invalid_unavailable_row_elsewhere_does_not_fail_an_exact_selected_read() {
        use brokk_bifrost_resolution_api::store_api::AnalyzerStoreApi;

        let _language =
            brokk_bifrost_resolution::language_support::neutral_fixture::demand_installer_fixture(
                Language::Python,
                &OptIn,
            );
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let store =
            Arc::new(crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap());
        let generation = store.ensure_language_epoch_value("python", "test").unwrap();
        let snapshot = store
            .sync_workspace_inputs_with_unavailable_configuration(
                &WorkspaceId("d".repeat(64)),
                "python",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[WorkspaceConfigurationInput::new(
                    "ok/pyproject.toml".into(),
                    b"[project]".to_vec().into_boxed_slice(),
                )],
                &[gap(
                    "pkg/pyproject.toml",
                    UnavailableConfigurationCause::Refused,
                )],
                &[],
                &[],
                &[],
                None,
            )
            .unwrap();
        let planted = snapshot.clone();
        store.execute_selection_publication(move |conn| {
            conn.execute(
                "INSERT INTO workspace_unavailable_configuration_inputs(
                     workspace_id, lang, generation, rel_path, cause, valid_from)
                 VALUES(?1, ?2, ?3, 'far/away/pyproject.toml', 'not-a-cause', ?4)",
                rusqlite::params![
                    planted.workspace_id.as_str(),
                    planted.lang,
                    planted.generation.0,
                    planted.revision
                ],
            )
            .unwrap();
        });
        // The planted row really is undecodable: a whole-relation read fails.
        assert!(
            store
                .selected_unavailable_configuration_inputs(
                    &snapshot,
                    &crate::CancellationToken::new()
                )
                .is_err(),
            "the planted row must be invalid for the control to mean anything"
        );
        let selected = SelectedConfigurationProject::new(
            Arc::clone(&project),
            Language::Python,
            store.clone(),
            snapshot,
            None,
        );
        assert_eq!(
            selected
                .source
                .bytes("ok/pyproject.toml")
                .unwrap()
                .as_deref(),
            Some(b"[project]".as_slice()),
            "a healthy manifest reads despite an invalid row for another path"
        );
        assert_eq!(
            selected.source.byte_len("ok/pyproject.toml").unwrap(),
            Some(9)
        );
        assert_eq!(
            selected.source.byte_len("absent/pyproject.toml").unwrap(),
            None
        );
        assert_unavailable(
            selected.source.bytes("pkg/pyproject.toml"),
            "the unavailable path itself still fails closed",
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: a language without the opt-in read the unavailable relation on every selected read"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: the test drives the borrowed pinned-read surface with the raw connection"
    )]
    fn a_selected_read_for_a_language_without_the_opt_in_touches_no_unavailable_relation() {
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
        use std::sync::Mutex;

        let _language =
            brokk_bifrost_resolution::language_support::neutral_fixture::demand_installer_fixture(
                Language::Python,
                &NoOptIn,
            );
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let store =
            Arc::new(crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap());
        let generation = store.ensure_language_epoch_value("python", "test").unwrap();
        let snapshot = store
            .sync_workspace_inputs_for_workspace(
                &WorkspaceId("f".repeat(64)),
                "python",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[WorkspaceConfigurationInput::new(
                    "pyproject.toml".into(),
                    b"[project]".to_vec().into_boxed_slice(),
                )],
                &[],
                &[],
            )
            .unwrap();
        let selected = SelectedConfigurationProject::new(
            project,
            Language::Python,
            store.clone(),
            snapshot,
            None,
        );
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured = Arc::clone(&seen);
        let reader = store.read_conn().unwrap();
        let _listener = attach_listener(
            &reader,
            Arc::new(move |event| {
                if let ListenerEvent::Statement { sql: Some(sql), .. } = event {
                    captured.lock().unwrap().push(sql.to_owned());
                }
            }),
        );
        assert_eq!(
            selected
                .source
                .bytes_with_conn(&reader, "pyproject.toml")
                .unwrap()
                .as_deref(),
            Some(b"[project]".as_slice())
        );
        assert!(matches!(
            selected.source.coordinate_status("pyproject.toml"),
            Ok(brokk_bifrost_core::analyzer::configuration::SelectedCoordinateStatus::Held)
        ));
        let statements = seen.lock().unwrap();
        assert!(
            statements
                .iter()
                .any(|sql| sql.contains("workspace_input_sources")
                    || sql.contains("workspace_configuration")),
            "the selected read ran: {statements:?}"
        );
        let touching: Vec<_> = statements
            .iter()
            .filter(|sql| sql.contains("workspace_unavailable_configuration_inputs"))
            .collect();
        assert!(touching.is_empty(), "{touching:?}");
    }
    /// The SQL one closure runs on the store's pooled readers. Several readers
    /// are held while their listeners attach, so whichever the store checks
    /// out next is observed.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: the test attaches listeners to the raw pooled readers"
    )]
    fn statements_of(
        store: &crate::analyzer::store::ConcreteAnalyzerStore,
        run: impl FnOnce(),
    ) -> Vec<String> {
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
        use std::sync::Mutex;

        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let readers = (0..3)
            .map(|_| store.read_conn().unwrap())
            .collect::<Vec<_>>();
        let _listeners = readers
            .iter()
            .map(|reader| {
                let captured = Arc::clone(&seen);
                attach_listener(
                    reader,
                    Arc::new(move |event| {
                        if let ListenerEvent::Statement { sql: Some(sql), .. } = event {
                            captured.lock().unwrap().push(sql.to_owned());
                        }
                    }),
                )
            })
            .collect::<Vec<_>>();
        drop(readers);
        run();
        seen.lock().unwrap().clone()
    }

    fn unavailable_relation_statements(statements: &[String]) -> usize {
        statements
            .iter()
            .filter(|sql| sql.contains("workspace_unavailable_configuration_inputs"))
            .count()
    }

    fn configuration_row_statements(statements: &[String]) -> usize {
        statements
            .iter()
            .filter(|sql| sql.contains("input_kind = 'configuration'"))
            .count()
    }

    fn selected_with_one_manifest(
        support: &'static dyn crate::analyzer::store::StoreLanguageSupport,
        opt_in: bool,
        workspace: &str,
    ) -> (
        tempfile::TempDir,
        Arc<crate::analyzer::store::ConcreteAnalyzerStore>,
        SelectedConfigurationProject,
        PathBuf,
        impl Sized,
    ) {
        let language =
            brokk_bifrost_resolution::language_support::neutral_fixture::demand_installer_fixture(
                Language::Python,
                support,
            );
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let store =
            Arc::new(crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap());
        let generation = store.ensure_language_epoch_value("python", "test").unwrap();
        let input = WorkspaceConfigurationInput::new(
            "ok/pyproject.toml".into(),
            b"[project]".to_vec().into_boxed_slice(),
        );
        let workspace = WorkspaceId(workspace.repeat(64));
        let snapshot = if opt_in {
            store
                .sync_workspace_inputs_with_unavailable_configuration(
                    &workspace,
                    "python",
                    generation,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[input],
                    &[],
                    &[],
                    &[],
                    &[],
                    None,
                )
                .unwrap()
        } else {
            store
                .sync_workspace_inputs_for_workspace(
                    &workspace,
                    "python",
                    generation,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[input],
                    &[],
                    &[],
                )
                .unwrap()
        };
        let selected = SelectedConfigurationProject::new(
            project,
            Language::Python,
            store.clone(),
            snapshot,
            None,
        );
        (dir, store, selected, root, language)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: a selected configuration decision ran the unavailable probe and the configuration read as two store reads"
    )]
    fn one_selected_configuration_decision_is_one_unavailable_probe_and_one_row_read() {
        let (_dir, store, selected, root, _language) =
            selected_with_one_manifest(&OptIn, true, "7");
        let file = |path: &str| ProjectFile::new(root.clone(), path);

        // The first decision of a snapshot reads its unavailable map once; every
        // later decision is one configuration-row read and no unavailable SQL.
        for (index, path) in ["ok/pyproject.toml", "absent/pyproject.toml"]
            .into_iter()
            .enumerate()
        {
            let observed = statements_of(&store, || {
                selected.observe_rel_path(Path::new(path));
            });
            let map_reads = usize::from(index == 0);
            assert_eq!(
                (
                    unavailable_relation_statements(&observed),
                    configuration_row_statements(&observed)
                ),
                (map_reads, 1),
                "observe_rel_path {path}: {observed:?}"
            );
            let looked_up = statements_of(&store, || {
                selected.file_by_rel_path(Path::new(path));
            });
            assert_eq!(
                (
                    unavailable_relation_statements(&looked_up),
                    configuration_row_statements(&looked_up)
                ),
                (0, 1),
                "file_by_rel_path {path}: {looked_up:?}"
            );
        }
        let bounded = statements_of(&store, || {
            let snapshot = selected
                .read_file_snapshot_limited(&file("ok/pyproject.toml"), 64)
                .unwrap()
                .unwrap();
            assert_eq!(snapshot.bytes(), b"[project]");
            assert!(
                selected
                    .read_file_snapshot_limited(&file("ok/pyproject.toml"), 8)
                    .unwrap()
                    .is_none(),
                "nine bytes exceed an eight byte bound"
            );
        });
        assert_eq!(
            unavailable_relation_statements(&bounded),
            0,
            "the snapshot's unavailable map is already read: {bounded:?}"
        );
        // An absent manifest stops at the length query: no body is fetched.
        let absent = statements_of(&store, || {
            let error = selected
                .read_file_snapshot_limited(&file("absent/pyproject.toml"), 64)
                .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        });
        assert_eq!(
            (
                unavailable_relation_statements(&absent),
                configuration_row_statements(&absent)
            ),
            (0, 1),
            "an absent bounded read is one length query: {absent:?}"
        );
    }

    #[test]
    fn a_selected_project_answers_any_coordinate_status_without_a_project_read() {
        use brokk_bifrost_core::analyzer::configuration::SelectedCoordinateStatus as Status;
        let (_dir, store, _selected, root, _language) =
            selected_with_one_manifest(&OptIn, true, "9");
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let generation = store.ensure_language_epoch_value("python", "test").unwrap();
        let snapshot = store
            .sync_workspace_inputs_with_unavailable_configuration(
                &WorkspaceId("8".repeat(64)),
                "python",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[WorkspaceConfigurationInput::new(
                    "pkg/__init__.py".into(),
                    b"".to_vec().into_boxed_slice(),
                )],
                &[crate::analyzer::store::UnavailableConfigurationInput {
                    rel_path: "big/pyproject.toml".to_owned(),
                    cause: crate::analyzer::store::UnavailableConfigurationCause::Oversized,
                }],
                &[],
                &[],
                &[],
                None,
            )
            .unwrap();
        let selected =
            SelectedConfigurationProject::new(project, Language::Python, store, snapshot, None);
        // `pkg/__init__.py` is no configuration path of its own, yet the selected
        // generation holds it, so the status still comes from the selected source.
        let (answers, io) = brokk_bifrost_core::analyzer::project_reads::measure_project_io(|| {
            ["pkg/__init__.py", "other/__init__.py", "big/pyproject.toml"]
                .map(|path| selected.selected_configuration_coordinate_status(Path::new(path)))
        });
        let [held, absent, unavailable] = answers.map(|answer| answer.unwrap());
        assert_eq!(held, Some(Status::Held));
        assert_eq!(absent, Some(Status::Absent));
        assert_eq!(
            unavailable,
            Some(Status::Unavailable(
                crate::analyzer::store::UnavailableConfigurationCause::Oversized
            ))
        );
        assert_eq!((io.source_reads, io.walks), (0, 0));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: a language without the opt-in read the unavailable relation on a bounded or decided selected read"
    )]
    fn a_language_without_the_opt_in_runs_no_unavailable_statement_for_any_selected_decision() {
        let (_dir, store, selected, _root, _language) =
            selected_with_one_manifest(&NoOptIn, false, "8");
        // Without the opt-in the project view does not route this path as
        // configuration, so the selected source is driven directly.
        let statements = statements_of(&store, || {
            assert!(matches!(
                selected.source.coordinate_status("ok/pyproject.toml"),
                Ok(brokk_bifrost_core::analyzer::configuration::SelectedCoordinateStatus::Held)
            ));
            assert!(matches!(
                selected.source.coordinate_status("absent/pyproject.toml"),
                Ok(brokk_bifrost_core::analyzer::configuration::SelectedCoordinateStatus::Absent)
            ));
            assert_eq!(
                selected.source.byte_len("ok/pyproject.toml").unwrap(),
                Some(9)
            );
            assert!(
                selected
                    .source
                    .bytes("ok/pyproject.toml")
                    .unwrap()
                    .is_some()
            );
            assert!(matches!(
                selected.source.read_bounded("ok/pyproject.toml", 64),
                Ok(BoundedConfigurationRead::Bytes(_))
            ));
            assert!(matches!(
                selected.source.read_bounded("ok/pyproject.toml", 8),
                Ok(BoundedConfigurationRead::TooLarge)
            ));
        });
        assert!(
            configuration_row_statements(&statements) >= 6,
            "the reads ran and were observed: {statements:?}"
        );
        assert_eq!(
            unavailable_relation_statements(&statements),
            0,
            "{statements:?}"
        );
    }
}

#[cfg(test)]
mod issue_22308_manifest_naming_unavailable_tests {
    use super::*;
    use crate::analyzer::store::{
        StoreLanguageSupport, UnavailableConfigurationCause, UnavailableConfigurationInput,
        WorkspaceConfigurationInput, WorkspaceId,
    };
    use crate::analyzer::test_support::workspace_test_budget;
    use crate::analyzer::{AnalyzerQueryScope, WorkspaceAnalyzer};
    use brokk_bifrost_core::analyzer::project::{FilesystemProject, SelectedConfigurationView};
    use brokk_bifrost_core::attribution::{StatementObserver, observe_statements};
    use brokk_bifrost_resolution::language_support::neutral_fixture;
    use brokk_bifrost_resolution::store_api::AnalyzerStoreApi;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct RustSupport {
        opt_in: bool,
    }
    impl StoreLanguageSupport for RustSupport {
        fn captures_unavailable_configuration_inputs(&self) -> bool {
            self.opt_in
        }
        fn is_configuration_input_path(&self, path: &Path) -> bool {
            path.file_name()
                .is_some_and(|name| name == "Cargo.toml" || name == "main.rs")
        }
    }
    static OPT_IN: RustSupport = RustSupport { opt_in: true };
    static OPT_OUT: RustSupport = RustSupport { opt_in: false };

    /// Counts statements that touch the unavailable-input relation.
    #[derive(Default)]
    struct Relation(AtomicUsize);
    impl StatementObserver for Relation {
        fn statement(&self, sql: &str) {
            if sql.contains("workspace_unavailable_configuration_inputs") {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    /// Held configuration rows: a healthy manifest, a healthy layout root, and
    /// a layout root below a directory some tests mark unavailable.
    const HELD: [&str; 3] = [
        "other/Cargo.toml",
        "other/src/bin/bar/main.rs",
        "sub2/src/bin/baz/main.rs",
    ];

    fn open(
        capacity: Option<u64>,
        gaps: &[(&str, UnavailableConfigurationCause)],
    ) -> (
        tempfile::TempDir,
        Arc<crate::analyzer::store::ConcreteAnalyzerStore>,
        SelectedConfigurationProject,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let store = Arc::new(match capacity {
            None => crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap(),
            Some(capacity) => {
                let config = brokk_bifrost_core::analyzer::config::AnalyzerConfig::default();
                let budget =
                    brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
                        capacity,
                    );
                crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral_with_config(
                    &config, &budget,
                )
                .unwrap()
            }
        });
        let generation = store.ensure_language_epoch_value("rust", "test").unwrap();
        let held = HELD.map(|path| {
            WorkspaceConfigurationInput::new(
                path.to_owned(),
                b"[package]".to_vec().into_boxed_slice(),
            )
        });
        let gaps = gaps
            .iter()
            .map(|&(path, cause)| UnavailableConfigurationInput {
                rel_path: path.to_owned(),
                cause,
            })
            .collect::<Vec<_>>();
        let snapshot = store
            .sync_workspace_inputs_with_unavailable_configuration(
                &WorkspaceId("7".repeat(64)),
                "rust",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &held,
                &gaps,
                &[],
                &[],
                &[],
                None,
            )
            .unwrap();
        let selected = SelectedConfigurationProject::new(
            project,
            Language::Rust,
            store.clone(),
            snapshot,
            None,
        );
        (dir, store, selected)
    }

    fn view(selected: &SelectedConfigurationProject) -> StoredManifestView<'_> {
        selected
            .naming_source
            .as_ref()
            .expect("a Rust project has a naming source")
            .view()
    }

    /// A read of an unavailable path fails without reading as absence, and the
    /// view reports that it observed unavailable evidence.
    fn assert_unavailable_read<T: std::fmt::Debug>(
        read: impl FnOnce(&StoredManifestView<'_>) -> std::io::Result<T>,
        selected: &SelectedConfigurationProject,
        what: &str,
    ) {
        let view = view(selected);
        let error = read(&view).expect_err(what);
        assert_ne!(
            error.kind(),
            std::io::ErrorKind::NotFound,
            "{what}: {error:?}"
        );
        assert!(view.observed_unavailable(), "{what}");
    }

    fn is_cancelled(error: &std::io::Error) -> bool {
        error
            .get_ref()
            .and_then(|source| {
                source.downcast_ref::<brokk_bifrost_core::analyzer::store_error::StoreError>()
            })
            .is_some_and(|error| error.is_cancelled())
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: the Rust manifest naming source answered an unavailable manifest as absent"
    )]
    fn an_unavailable_manifest_fails_every_naming_read_and_siblings_still_read() {
        use UnavailableConfigurationCause::Refused;
        let _language = neutral_fixture::demand_installer_fixture(Language::Rust, &OPT_IN);
        let (_dir, store, selected) = open(None, &[("sub/Cargo.toml", Refused)]);
        let key = Path::new("sub/Cargo.toml");
        let naming = selected.naming_source.as_ref().unwrap();
        let naming_bytes = naming.retained_bytes();
        let counter = store.selected_failure_counter().current();

        assert_unavailable_read(|view| view.bytes(key), &selected, "view.bytes");
        assert_unavailable_read(|view| view.byte_len(key), &selected, "view.byte_len");
        assert!(selected.selected_configuration_bytes(key).is_err());
        assert_ne!(
            selected
                .selected_configuration_bytes(key)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );

        let healthy = view(&selected);
        assert_eq!(
            healthy.bytes(Path::new("other/Cargo.toml")).unwrap(),
            Some(b"[package]".to_vec())
        );
        assert_eq!(
            healthy.byte_len(Path::new("other/Cargo.toml")).unwrap(),
            Some(9)
        );
        assert!(!healthy.observed_unavailable());
        assert_eq!(
            store.selected_failure_counter().current(),
            counter,
            "an unavailable path is evidence, not a store failure"
        );

        // The map lives (and is charged) on the configuration source only.
        assert!(naming.unavailable.unavailable.get().is_some());
        assert_eq!(naming.retained_bytes(), naming_bytes);
        assert_eq!(
            selected.selected_configuration_retained_bytes(),
            naming_bytes
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: an unavailable Rust layout file or directory left its routes listed as known"
    )]
    fn an_unavailable_layout_file_or_ancestor_stops_listing_below_it() {
        use UnavailableConfigurationCause::{Oversized, Refused};
        let _language = neutral_fixture::demand_installer_fixture(Language::Rust, &OPT_IN);
        let (_dir, _store, selected) = open(
            None,
            &[
                ("sub/src/bin/foo/main.rs", Refused),
                ("sub2/src/bin", Oversized),
            ],
        );
        for path in ["sub/src/bin/foo/main.rs", "sub2/src/bin/baz/main.rs"] {
            let view = view(&selected);
            assert!(!view.lists_path(Path::new(path)), "{path}");
            assert!(view.observed_unavailable(), "{path}");
            assert!(
                !selected.selected_configuration_lists_path(Path::new(path)),
                "{path}"
            );
        }
        // A held root below an unavailable directory is no longer readable either.
        assert_unavailable_read(
            |view| view.bytes(Path::new("sub2/src/bin/baz/main.rs")),
            &selected,
            "ancestor bytes",
        );

        let healthy = view(&selected);
        assert!(healthy.lists_path(Path::new("other/src/bin/bar/main.rs")));
        assert!(!healthy.observed_unavailable());
        assert!(selected.selected_configuration_lists_path(Path::new("other/src/bin/bar/main.rs")));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: a refused unavailable map left the point-probe path answering as absent"
    )]
    fn the_point_probe_fallback_fails_closed_when_the_map_is_not_retained() {
        use UnavailableConfigurationCause::{Oversized, Refused};
        let _language = neutral_fixture::demand_installer_fixture(Language::Rust, &OPT_IN);
        // A budget that retains nothing: the first read loads the map, every
        // later read probes by path.
        let (_dir, _store, selected) = open(
            Some(1),
            &[("sub/Cargo.toml", Refused), ("sub2/src/bin", Oversized)],
        );
        for _ in 0..3 {
            assert_unavailable_read(
                |view| view.bytes(Path::new("sub/Cargo.toml")),
                &selected,
                "bytes",
            );
            assert_unavailable_read(
                |view| view.byte_len(Path::new("sub/Cargo.toml")),
                &selected,
                "byte_len",
            );
            let view = view(&selected);
            assert!(!view.lists_path(Path::new("sub2/src/bin/baz/main.rs")));
            assert!(view.observed_unavailable());
            let healthy = self::view(&selected);
            assert!(
                healthy
                    .bytes(Path::new("other/Cargo.toml"))
                    .unwrap()
                    .is_some()
            );
            assert!(!healthy.observed_unavailable());
        }
        assert!(
            selected
                .naming_source
                .as_ref()
                .unwrap()
                .unavailable
                .unavailable
                .get()
                .is_none()
        );
    }

    fn cancellable_workspace() -> (tempfile::TempDir, WorkspaceAnalyzer) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("a.rb"), "def a\nend\n").unwrap();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            Arc::new(FilesystemProject::new(&root).unwrap()),
            AnalyzerConfig::default(),
            &workspace_test_budget(),
        )
        .unwrap();
        (temp, workspace)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: a cancelled Rust manifest naming read was not reported as unavailable"
    )]
    fn a_cancelled_naming_read_propagates_cancellation_as_unavailable() {
        let _language = neutral_fixture::demand_installer_fixture(Language::Rust, &OPT_IN);
        let (_dir, _store, selected) = open(None, &[]);
        let (_temp, workspace) = cancellable_workspace();
        let token = crate::CancellationToken::new();
        token.cancel();
        let _scope = AnalyzerQueryScope::with_cancellation(workspace.analyzer(), &token);
        let key = Path::new("other/Cargo.toml");

        let bytes = view(&selected);
        assert!(is_cancelled(&bytes.bytes(key).unwrap_err()));
        assert!(bytes.observed_unavailable());
        let length = view(&selected);
        assert!(is_cancelled(&length.byte_len(key).unwrap_err()));
        assert!(length.observed_unavailable());
        let lists = view(&selected);
        assert!(!lists.lists_path(Path::new("other/src/bin/bar/main.rs")));
        assert!(lists.observed_unavailable());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: a Rust project that does not track unavailable inputs queried the relation"
    )]
    fn a_language_without_the_opt_in_reads_exactly_as_before_and_runs_no_unavailable_sql() {
        let _language = neutral_fixture::demand_installer_fixture(Language::Rust, &OPT_OUT);
        let (_dir, _store, selected) = open(None, &[]);
        let (_temp, workspace) = cancellable_workspace();
        let relation = Arc::new(Relation::default());
        let _observer = observe_statements(relation.clone());
        // Even a cancelled query reads: nothing here consults the relation.
        let token = crate::CancellationToken::new();
        token.cancel();
        let _scope = AnalyzerQueryScope::with_cancellation(workspace.analyzer(), &token);

        let view = view(&selected);
        assert_eq!(view.bytes(Path::new("sub/Cargo.toml")).unwrap(), None);
        assert_eq!(view.byte_len(Path::new("sub/Cargo.toml")).unwrap(), None);
        assert!(!view.lists_path(Path::new("sub/src/bin/foo/main.rs")));
        assert!(view.bytes(Path::new("other/Cargo.toml")).unwrap().is_some());
        assert!(view.lists_path(Path::new("other/src/bin/bar/main.rs")));
        assert!(!view.observed_unavailable());
        assert_eq!(relation.0.load(Ordering::SeqCst), 0);
    }
}

#[cfg(test)]
mod missing_configuration_error_tests {
    use super::*;
    use crate::analyzer::store::WorkspaceId;
    use crate::revision_input::image::{RevisionImageProject, RevisionObjectDatabase};
    use brokk_bifrost_core::analyzer::pinned_reads::{
        NativeConfigurationOverlayAuthority, PinnedSelectionReads, PinnedSnapshotRef,
    };
    use brokk_bifrost_core::analyzer::project::{
        BoundedTreeOmission, FilesystemProject, WorkspaceFileOmission, WorkspaceFileOmissionReason,
    };
    use brokk_bifrost_core::analyzer::project_reads::revision_view_unavailable;
    use brokk_bifrost_core::analyzer::tree_identity::HostExternalContext;

    struct PythonConfig;
    impl crate::analyzer::store::StoreLanguageSupport for PythonConfig {
        fn captures_unavailable_configuration_inputs(&self) -> bool {
            true
        }

        fn is_configuration_input_path(&self, path: &Path) -> bool {
            path.file_name()
                .is_some_and(|name| name == "pyproject.toml")
        }
    }

    struct EmptyReads;
    impl PinnedSelectionReads for EmptyReads {
        fn selected_module_name(
            &self,
            _: PinnedSnapshotRef<'_>,
            _: &str,
        ) -> Result<Option<String>, StoreError> {
            Ok(None)
        }
        fn selected_configuration_source(
            &self,
            _: PinnedSnapshotRef<'_>,
            _: &str,
        ) -> Result<Option<Vec<u8>>, StoreError> {
            Ok(None)
        }
        fn native_configuration_overlay_mismatch(
            &self,
            _: &dyn Project,
            _: &[(&str, PinnedSnapshotRef<'_>)],
            _: &str,
            _: Language,
            _: &crate::CancellationToken,
        ) -> Result<NativeConfigurationOverlayAuthority, StoreError> {
            Ok(NativeConfigurationOverlayAuthority::Current)
        }
    }

    fn selected_pair(project: Arc<dyn Project>) -> [SelectedConfigurationProject; 2] {
        let store =
            Arc::new(crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap());
        let generation = store.ensure_language_epoch_value("python", "test").unwrap();
        let snapshot = store
            .sync_workspace_inputs_for_workspace(
                &WorkspaceId("e".repeat(64)),
                "python",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
            )
            .unwrap();
        [
            SelectedConfigurationProject::new(
                Arc::clone(&project),
                Language::Python,
                store,
                snapshot,
                None,
            ),
            SelectedConfigurationProject::captured(
                project,
                Language::Python,
                Arc::new(vec![]),
                &[],
            ),
        ]
    }

    fn errors(project: &SelectedConfigurationProject, path: &str) -> Vec<std::io::Error> {
        let file = ProjectFile::new(project.root(), path);
        vec![
            project.read_file_snapshot(&file).unwrap_err(),
            project.read_source_snapshot(&file).unwrap_err(),
            project
                .read_source_snapshot_limited(&file, 1024)
                .unwrap_err(),
            project.read_file_snapshot_limited(&file, 1024).unwrap_err(),
            project
                .configuration_source_with_conn(&EmptyReads, Path::new(path))
                .unwrap_err(),
            project
                .selected_configuration_bytes_with_conn(&EmptyReads, Path::new(path))
                .unwrap_err(),
        ]
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: uncaptured bounded configuration coordinates cannot prove absence"
    )]
    fn missing_configuration_in_bounded_revision_is_indeterminate() {
        let _language =
            brokk_bifrost_resolution::language_support::neutral_fixture::demand_installer_fixture(
                Language::Python,
                &PythonConfig,
            );
        let root = tempfile::tempdir().unwrap();
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let missing = git2::Oid::from_str("1111111111111111111111111111111111111111").unwrap();
        let mut tree_entry = b"40000 missing\0".to_vec();
        tree_entry.extend_from_slice(missing.as_bytes());
        let tree = db
            .write_object(git2::ObjectType::Tree, &tree_entry)
            .unwrap();
        let omission = WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: PathBuf::new(),
            reason: WorkspaceFileOmissionReason::BoundedTree,
            bounded: Some(Arc::new(BoundedTreeOmission::new(
                tree,
                Vec::<String>::new(),
            ))),
        };
        let project: Arc<dyn Project> = Arc::new(
            RevisionImageProject::from_bounded_tree(
                db,
                tree.into(),
                root.path().to_path_buf(),
                vec![],
                vec![omission],
                HostExternalContext::default(),
                None,
            )
            .unwrap(),
        );
        for selected in selected_pair(project) {
            assert_eq!(
                selected
                    .lookup_literal(Path::new("missing/pyproject.toml"))
                    .1,
                WorkspacePathKind::Indeterminate
            );
            for error in errors(&selected, "missing/pyproject.toml") {
                assert!(revision_view_unavailable(&error), "{error:?}");
            }
            let analyzer = EmptyAnalyzer::new(Arc::new(selected));
            let scope =
                crate::analyzer::i_analyzer::AnalyzerQueryScope::capturing_read_incompleteness(
                    &analyzer,
                );
            assert!(
                crate::analyzer::workspace_authority::workspace_authority_file_input(
                    &analyzer,
                    Language::Python,
                    "missing/pyproject.toml",
                )
                .is_none()
            );
            assert!(scope.store_error().is_none());
        }
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: uncaptured refused and non-regular configuration paths cannot prove absence"
    )]
    fn missing_configuration_preserves_refusal_nonregular_and_selected_absence() {
        let _language =
            brokk_bifrost_resolution::language_support::neutral_fixture::demand_installer_fixture(
                Language::Python,
                &PythonConfig,
            );
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("pyproject.toml"), "outside").unwrap();
        std::fs::create_dir(root.path().join("dir")).unwrap();
        std::fs::create_dir(root.path().join("dir/pyproject.toml")).unwrap();
        std::fs::create_dir(root.path().join("link")).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("pyproject.toml"),
            root.path().join("link/pyproject.toml"),
        )
        .unwrap();
        std::fs::create_dir(root.path().join("live")).unwrap();
        std::fs::write(root.path().join("live/pyproject.toml"), "live").unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root.path()).unwrap());
        for selected in selected_pair(project) {
            for error in errors(&selected, "link/pyproject.toml") {
                assert!(
                    brokk_bifrost_core::contained_read::refusal(&error).is_some(),
                    "{error:?}"
                );
            }
            for error in errors(&selected, "dir/pyproject.toml") {
                assert!(
                    error.get_ref().is_some_and(|e| {
                        e.is::<brokk_bifrost_core::contained_read::NonRegularFile>()
                    }),
                    "{error:?}"
                );
            }
            for path in ["absent/pyproject.toml", "live/pyproject.toml"] {
                let file = ProjectFile::new(root.path(), path);
                assert_eq!(
                    selected.read_file_snapshot(&file).unwrap_err().kind(),
                    std::io::ErrorKind::NotFound
                );
                assert_eq!(
                    selected
                        .configuration_source_with_conn(&EmptyReads, Path::new(path))
                        .unwrap(),
                    None
                );
            }
        }
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: non-regular configuration coordinates must return None without recording a query \
         failure in workspace_authority_file_input"
    )]
    fn missing_configuration_authority_ignores_nonregular_and_refused_paths() {
        use crate::analyzer::store::{
            UnavailableConfigurationCause, UnavailableConfigurationInput,
        };

        let _language =
            brokk_bifrost_resolution::language_support::neutral_fixture::demand_installer_fixture(
                Language::Python,
                &PythonConfig,
            );
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("dir")).unwrap();
        std::fs::create_dir(root.path().join("dir/pyproject.toml")).unwrap();
        #[cfg(unix)]
        let outside = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            std::fs::write(outside.path().join("pyproject.toml"), "outside").unwrap();
            std::fs::create_dir(root.path().join("link")).unwrap();
            std::os::unix::fs::symlink(
                outside.path().join("pyproject.toml"),
                root.path().join("link/pyproject.toml"),
            )
            .unwrap();
        }
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let assert_authority = |selected: SelectedConfigurationProject, path: &str| {
            let file = ProjectFile::new(root.path(), path);
            let error = selected.read_file_snapshot(&file).unwrap_err();
            if path.starts_with("link/") {
                assert!(brokk_bifrost_core::contained_read::refusal(&error).is_some());
            } else {
                assert!(brokk_bifrost_core::contained_read::NonRegularFile::is(
                    &error
                ));
            }
            let analyzer = EmptyAnalyzer::new(Arc::new(selected));
            let scope =
                crate::analyzer::i_analyzer::AnalyzerQueryScope::capturing_read_incompleteness(
                    &analyzer,
                );
            assert!(
                crate::analyzer::workspace_authority::workspace_authority_file_input(
                    &analyzer,
                    Language::Python,
                    path,
                )
                .is_none()
            );
            assert!(scope.store_error().is_none());
        };
        for selected in selected_pair(Arc::clone(&project)) {
            assert_authority(selected, "dir/pyproject.toml");
        }
        #[cfg(unix)]
        for selected in selected_pair(Arc::clone(&project)) {
            assert_authority(selected, "link/pyproject.toml");
        }
        let store =
            Arc::new(crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap());
        let generation = store.ensure_language_epoch_value("python", "test").unwrap();
        let snapshot = store
            .sync_workspace_inputs_with_unavailable_configuration(
                &WorkspaceId("f".repeat(64)),
                "python",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[UnavailableConfigurationInput {
                    rel_path: "stored/pyproject.toml".to_owned(),
                    cause: UnavailableConfigurationCause::NonRegular,
                }],
                &[],
                &[],
                &[],
                None,
            )
            .unwrap();
        let selected =
            SelectedConfigurationProject::new(project, Language::Python, store, snapshot, None);
        assert_authority(selected, "stored/pyproject.toml");
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: unavailable selected configuration causes do not become store failures"
    )]
    fn stored_unavailable_causes_refuse_authority_without_failure() {
        use crate::analyzer::store::{
            UnavailableConfigurationCause as Cause, UnavailableConfigurationInput,
        };
        let _language =
            brokk_bifrost_resolution::language_support::neutral_fixture::demand_installer_fixture(
                Language::Python,
                &PythonConfig,
            );
        let root = tempfile::tempdir().unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let causes = [
            Cause::Refused,
            Cause::Oversized,
            Cause::NonRegular,
            Cause::Indeterminate,
            Cause::ReadUnavailable,
        ];
        let inputs: Vec<_> = causes
            .iter()
            .enumerate()
            .map(|(i, cause)| UnavailableConfigurationInput {
                rel_path: format!("case{i}/pyproject.toml"),
                cause: *cause,
            })
            .collect();
        let store =
            Arc::new(crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap());
        let generation = store.ensure_language_epoch_value("python", "test").unwrap();
        let snapshot = store
            .sync_workspace_inputs_with_unavailable_configuration(
                &WorkspaceId("a".repeat(64)),
                "python",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &inputs,
                &[],
                &[],
                &[],
                None,
            )
            .unwrap();
        let selected = Arc::new(SelectedConfigurationProject::new(
            project,
            Language::Python,
            store,
            snapshot,
            None,
        ));
        let analyzer = EmptyAnalyzer::new(selected.clone());
        for (i, cause) in causes.iter().enumerate() {
            let path = format!("case{i}/pyproject.toml");
            let file = ProjectFile::new(root.path(), &path);
            let error = selected.read_file_snapshot(&file).unwrap_err();
            assert!(selected.read_source_snapshot(&file).is_err());
            assert!(selected.read_source_snapshot_limited(&file, 1024).is_err());
            assert!(selected.read_file_snapshot_limited(&file, 1024).is_err());
            match cause {
                Cause::Refused => {
                    assert!(brokk_bifrost_core::contained_read::refusal(&error).is_some());
                }
                Cause::NonRegular => {
                    assert!(brokk_bifrost_core::contained_read::NonRegularFile::is(
                        &error
                    ));
                }
                _ => assert!(revision_view_unavailable(&error), "{error:?}"),
            }
            if *cause == Cause::Oversized {
                assert!(error.to_string().contains("Oversized"));
            }
            let scope =
                crate::analyzer::i_analyzer::AnalyzerQueryScope::capturing_read_incompleteness(
                    &analyzer,
                );
            assert!(
                crate::analyzer::workspace_authority::workspace_authority_file_input(
                    &analyzer,
                    Language::Python,
                    &path,
                )
                .is_none()
            );
            assert!(scope.store_error().is_none(), "{cause:?}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: owned and omitted configuration paths must not certify selected absence"
    )]
    fn missing_owned_and_omitted_paths_refuse_authority() {
        use brokk_bifrost_core::analyzer::project::{FileSetProject, SelectedPathAbsence};
        let _language =
            brokk_bifrost_resolution::language_support::neutral_fixture::demand_installer_fixture(
                Language::Python,
                &PythonConfig,
            );
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("dir")).unwrap();
        std::fs::create_dir(root.path().join("dir/pyproject.toml")).unwrap();
        std::fs::create_dir(root.path().join("live")).unwrap();
        std::fs::write(root.path().join("live/pyproject.toml"), "live").unwrap();
        let live: Arc<dyn Project> = Arc::new(FilesystemProject::new(root.path()).unwrap());
        for selected in selected_pair(live) {
            for path in ["dir/pyproject.toml", ".git/pyproject.toml"] {
                assert_eq!(
                    selected.probe_selected_path_absence(Path::new(path)),
                    SelectedPathAbsence::Unavailable
                );
            }
            for path in ["absent/pyproject.toml", "live/pyproject.toml"] {
                assert_eq!(
                    selected.probe_selected_path_absence(Path::new(path)),
                    SelectedPathAbsence::Absent
                );
            }
            for error in errors(&selected, ".git/pyproject.toml") {
                assert!(
                    brokk_bifrost_core::analyzer_owned_paths::analyzer_owned_refusal(&error)
                        .is_some(),
                    "{error:?}"
                );
            }
            let analyzer = EmptyAnalyzer::new(Arc::new(selected));
            let scope =
                crate::analyzer::i_analyzer::AnalyzerQueryScope::capturing_read_incompleteness(
                    &analyzer,
                );
            assert!(
                crate::analyzer::workspace_authority::workspace_authority_file_input(
                    &analyzer,
                    Language::Python,
                    ".git/pyproject.toml",
                )
                .is_none()
            );
            assert!(scope.store_error().is_none());
        }
        let omission = WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: PathBuf::from("omitted"),
            reason: WorkspaceFileOmissionReason::SymlinkToDirectory,
            bounded: None,
        };
        let project: Arc<dyn Project> = Arc::new(FileSetProject::from_listing(
            root.path(),
            Vec::<PathBuf>::new(),
            vec![omission],
        ));
        for selected in selected_pair(project) {
            for error in errors(&selected, "omitted/pyproject.toml") {
                assert!(
                    brokk_bifrost_core::contained_read::refusal(&error).is_some(),
                    "{error:?}"
                );
            }
            let analyzer = EmptyAnalyzer::new(Arc::new(selected));
            let scope =
                crate::analyzer::i_analyzer::AnalyzerQueryScope::capturing_read_incompleteness(
                    &analyzer,
                );
            assert!(
                crate::analyzer::workspace_authority::workspace_authority_file_input(
                    &analyzer,
                    Language::Python,
                    "omitted/pyproject.toml",
                )
                .is_none()
            );
            assert!(scope.store_error().is_none());
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: authority propagates operational errors and preserves store cancellation"
    )]
    fn authority_records_operational_and_cancelled_failures() {
        use brokk_bifrost_core::analyzer::project_reads::{ProjectReadSlot, ReadCapability};
        struct ErrorProject {
            delegate: FilesystemProject,
            project_reads: ProjectReadSlot,
            mode: u8,
        }
        impl Project for ErrorProject {
            fn root(&self) -> &Path {
                self.delegate.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.delegate.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.delegate.all_files()
            }
            fn analyzable_files(&self, lang: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.delegate.analyzable_files(lang)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.delegate.file_by_rel_path(path)
            }
            fn project_read_slot(&self) -> Option<&ProjectReadSlot> {
                Some(&self.project_reads)
            }
            fn install_read_recorder(&self, capability: ReadCapability) -> bool {
                self.project_reads.install(capability);
                true
            }
            fn read_file_snapshot(
                &self,
                _: &ProjectFile,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot>
            {
                Err(match self.mode {
                    0 => std::io::Error::other("disk boom"),
                    1 => std::io::Error::new(std::io::ErrorKind::PermissionDenied, "OS EACCES"),
                    _ => std::io::Error::other(StoreError::cancelled("cancelled read")),
                })
            }
        }
        let root = tempfile::tempdir().unwrap();
        for mode in 0..3 {
            let project = ErrorProject {
                delegate: FilesystemProject::new(root.path()).unwrap(),
                project_reads: ProjectReadSlot::default(),
                mode,
            };
            let analyzer = EmptyAnalyzer::new(Arc::new(project));
            let scope =
                crate::analyzer::i_analyzer::AnalyzerQueryScope::capturing_read_incompleteness(
                    &analyzer,
                );
            assert!(
                crate::analyzer::workspace_authority::workspace_authority_file_input(
                    &analyzer,
                    Language::Python,
                    "pyproject.toml",
                )
                .is_none()
            );
            let error = scope
                .store_error()
                .expect("operational error must be recorded");
            assert_eq!(error.is_cancelled(), mode == 2, "{error:?}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: borrowed selected configuration reads preserve store cancellation"
    )]
    fn held_configuration_read_preserves_cancellation() {
        struct CancelReads;
        impl PinnedSelectionReads for CancelReads {
            fn selected_module_name(
                &self,
                _: PinnedSnapshotRef<'_>,
                _: &str,
            ) -> Result<Option<String>, StoreError> {
                Ok(None)
            }
            fn selected_configuration_source(
                &self,
                _: PinnedSnapshotRef<'_>,
                _: &str,
            ) -> Result<Option<Vec<u8>>, StoreError> {
                Err(StoreError::cancelled("source cancelled"))
            }
            fn selected_configuration_unavailable_kind(
                &self,
                _: PinnedSnapshotRef<'_>,
                _: &str,
            ) -> Result<Option<WorkspacePathKind>, StoreError> {
                Ok(None)
            }
            fn native_configuration_overlay_mismatch(
                &self,
                _: &dyn Project,
                _: &[(&str, PinnedSnapshotRef<'_>)],
                _: &str,
                _: Language,
                _: &crate::CancellationToken,
            ) -> Result<NativeConfigurationOverlayAuthority, StoreError> {
                Ok(NativeConfigurationOverlayAuthority::Current)
            }
        }
        struct KindReads(Result<Option<WorkspacePathKind>, StoreError>);
        impl PinnedSelectionReads for KindReads {
            fn selected_module_name(
                &self,
                _: PinnedSnapshotRef<'_>,
                _: &str,
            ) -> Result<Option<String>, StoreError> {
                Ok(None)
            }
            fn selected_configuration_source(
                &self,
                _: PinnedSnapshotRef<'_>,
                _: &str,
            ) -> Result<Option<Vec<u8>>, StoreError> {
                Ok(None)
            }
            fn selected_configuration_unavailable_kind(
                &self,
                _: PinnedSnapshotRef<'_>,
                _: &str,
            ) -> Result<Option<WorkspacePathKind>, StoreError> {
                self.0.clone()
            }
            fn native_configuration_overlay_mismatch(
                &self,
                _: &dyn Project,
                _: &[(&str, PinnedSnapshotRef<'_>)],
                _: &str,
                _: Language,
                _: &crate::CancellationToken,
            ) -> Result<NativeConfigurationOverlayAuthority, StoreError> {
                Ok(NativeConfigurationOverlayAuthority::Current)
            }
        }
        let _language =
            brokk_bifrost_resolution::language_support::neutral_fixture::demand_installer_fixture(
                Language::Python,
                &PythonConfig,
            );
        let root = tempfile::tempdir().unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let [stored, _] = selected_pair(project);
        let error = stored
            .source
            .bytes_with_conn(&CancelReads, "pyproject.toml")
            .unwrap_err();
        assert!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<StoreError>())
                .is_some_and(StoreError::is_cancelled)
        );
        let refused = stored
            .source
            .bytes_with_conn(
                &KindReads(Ok(Some(WorkspacePathKind::Refused))),
                "pyproject.toml",
            )
            .unwrap_err();
        assert!(brokk_bifrost_core::contained_read::refusal(&refused).is_some());
        let before = stored.selected_failure_counter().unwrap().current();
        let cancel_kind = stored
            .selected_configuration_unavailable_kind_with_conn(
                &KindReads(Err(StoreError::cancelled("kind cancelled"))),
                Path::new("pyproject.toml"),
            )
            .unwrap_err();
        assert!(
            cancel_kind
                .get_ref()
                .and_then(|e| e.downcast_ref::<StoreError>())
                .is_some_and(StoreError::is_cancelled)
        );
        assert_eq!(stored.selected_failure_counter().unwrap().current(), before);
    }
}

#[cfg(test)]
mod captured_rust_unavailable_tests {
    use super::*;
    use crate::analyzer::store::StoreLanguageSupport;
    use brokk_bifrost_core::analyzer::project::FilesystemProject;
    use brokk_bifrost_resolution_api::workspace_inputs::{
        UnavailableConfigurationCause as Cause, UnavailableConfigurationInput,
        WorkspaceConfigurationInput,
    };

    struct RustSupport;
    impl StoreLanguageSupport for RustSupport {
        fn is_configuration_input_path(&self, path: &Path) -> bool {
            path.file_name()
                .is_some_and(|name| name == "Cargo.toml" || name == "main.rs")
        }
    }
    static SUPPORT: RustSupport = RustSupport;

    #[test]
    fn captured_configuration_unavailable_paths_and_ancestors() {
        let _language =
            brokk_bifrost_resolution::language_support::neutral_fixture::demand_installer_fixture(
                Language::Rust,
                &SUPPORT,
            );
        let root = tempfile::tempdir().unwrap();
        let names = [
            "refused/Cargo.toml",
            "large/Cargo.toml",
            "other-kind/Cargo.toml",
            "sub/Cargo.toml",
            "sub2/src/bin/baz/main.rs",
            "other/Cargo.toml",
            "other/src/bin/bar/main.rs",
        ];
        let files: Vec<_> = names
            .iter()
            .map(|name| ProjectFile::new(root.path(), name))
            .collect();
        let inputs = Arc::new(
            names
                .iter()
                .map(|name| {
                    WorkspaceConfigurationInput::new((*name).into(), b"content".as_slice().into())
                })
                .collect(),
        );
        let gaps: Vec<_> = [
            ("refused/Cargo.toml", Cause::Refused),
            ("large/Cargo.toml", Cause::Oversized),
            ("other-kind/Cargo.toml", Cause::NonRegular),
            ("sub", Cause::Refused),
            ("sub2/src/bin", Cause::Oversized),
        ]
        .into_iter()
        .map(|(path, cause)| UnavailableConfigurationInput {
            rel_path: path.into(),
            cause,
        })
        .collect();
        let source = CapturedConfigurationSource::new(Arc::clone(&inputs), &files, &gaps);
        for name in &names[..5] {
            assert!(!source.lists_path(name), "{name}");
            assert!(source.bytes(name).is_err(), "{name}");
            assert!(source.byte_len(name).is_err(), "{name}");
            assert!(source.presence(name).is_err(), "{name}");
        }
        for (name, cause) in [
            (names[0], Cause::Refused),
            (names[1], Cause::Oversized),
            (names[2], Cause::NonRegular),
            (names[3], Cause::Refused),
            (names[4], Cause::Indeterminate),
        ] {
            assert_eq!(
                source.coordinate_status(name).unwrap(),
                brokk_bifrost_core::analyzer::configuration::SelectedCoordinateStatus::Unavailable(
                    cause
                )
            );
        }
        assert!(!source.holds_file_below("sub"));
        assert!(!source.holds_file_below("sub2/src"));
        assert!(source.holds_file_below("other"));
        for name in &names[5..] {
            assert!(source.lists_path(name));
            assert_eq!(source.bytes(name).unwrap().unwrap(), b"content");
        }
        let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let selected = SelectedConfigurationProject::captured_with_unavailable(
            project,
            Language::Rust,
            Arc::clone(&inputs),
            &files,
            &gaps,
        );
        for name in &names[..5] {
            let view = selected.selected_configuration_view().unwrap();
            assert!(!view.lists_path(Path::new(name)));
            assert!(view.observed_unavailable());
            let view = selected.selected_configuration_view().unwrap();
            assert!(view.bytes(Path::new(name)).is_err());
            assert!(view.observed_unavailable());
        }
        let view = selected.selected_configuration_view().unwrap();
        assert!(!view.lists_path(Path::new("")));
        assert!(view.lists_path(Path::new(names[5])));
        assert!(view.bytes(Path::new(names[5])).unwrap().is_some());
        assert!(!view.observed_unavailable());
        let view = selected.selected_configuration_view().unwrap();
        assert!(!view.lists_path(Path::new("other/../Cargo.toml")));
        assert!(view.observed_unavailable());
        let view = selected.selected_configuration_view().unwrap();
        assert!(view.bytes(Path::new("other/../Cargo.toml")).is_err());
        assert!(view.observed_unavailable());
        let python = SelectedConfigurationProject::captured_with_unavailable(
            Arc::new(FilesystemProject::new(root.path()).unwrap()),
            Language::Python,
            Arc::clone(&inputs),
            &files,
            &gaps,
        );
        assert!(python.selected_configuration_view().is_none());
        for name in &names[..5] {
            assert!(!selected.selected_configuration_lists_path(Path::new(name)));
            assert!(
                selected
                    .selected_configuration_bytes(Path::new(name))
                    .is_err()
            );
            let file = ProjectFile::new(root.path(), name);
            assert!(selected.read_file_snapshot(&file).is_err());
            assert!(selected.read_file_snapshot_limited(&file, 100).is_err());
        }
        for (name, kind) in [
            (names[0], WorkspacePathKind::Refused),
            (names[1], WorkspacePathKind::File),
            (names[2], WorkspacePathKind::Other),
            (names[3], WorkspacePathKind::Refused),
            (names[4], WorkspacePathKind::Indeterminate),
        ] {
            assert_eq!(selected.path_kind(Path::new(name)), kind);
            assert_eq!(selected.observe_rel_path(Path::new(name)).kind, kind);
        }
        assert_eq!(
            selected.observe_directory(Path::new("sub")),
            WorkspacePathKind::Absent
        );
        assert_eq!(
            selected.observe_directory(Path::new("sub2/src")),
            WorkspacePathKind::Absent
        );
        assert_eq!(
            selected.observe_directory(Path::new("other")),
            WorkspacePathKind::Directory
        );
        let root_gap = [UnavailableConfigurationInput {
            rel_path: String::new(),
            cause: Cause::Indeterminate,
        }];
        let root_source = CapturedConfigurationSource::new(Arc::clone(&inputs), &files, &root_gap);
        assert!(root_source.bytes("other/Cargo.toml").is_err());
        assert!(!root_source.lists_path("other/Cargo.toml"));
        assert!(!root_source.holds_file_below("other"));
        let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let selected = SelectedConfigurationProject::captured_with_unavailable(
            project,
            Language::Rust,
            inputs,
            &files,
            &root_gap,
        );
        let path = Path::new("other/Cargo.toml");
        assert!(selected.selected_configuration_bytes(path).is_err());
        assert!(!selected.selected_configuration_lists_path(path));
        assert_eq!(
            selected.observe_rel_path(path).kind,
            WorkspacePathKind::Indeterminate
        );
        assert_eq!(
            selected.observe_directory(Path::new("other")),
            WorkspacePathKind::Absent
        );
    }
}
