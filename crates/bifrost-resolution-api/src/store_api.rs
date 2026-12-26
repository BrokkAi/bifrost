//! SQL-free aggregate contracts for analyzer consumers.
use crate::operation::{
    GoSelectedOperation, JvmSelectedOperation, PythonSelectedOperation, RustSelectedOperation,
};
use brokk_bifrost_store_api::traits::StoreApi;

/// Maximum accumulated JSON bytes in a mutation fact read or publication batch.
pub const MODULE_MUTATION_BATCH_BYTES: usize = 8 * 1024 * 1024;

/// Identity of a file-local mutation document.
pub type ModuleMutationKey = (
    brokk_bifrost_core::gitblob::BlobKey,
    brokk_bifrost_core::analyzer::model::LanguageDialect,
);

/// A selected source placement and its content identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedPlacement {
    pub storage_language: String,
    pub rel_path: String,
    pub blob_oid: brokk_bifrost_store_api::Oid,
    pub parse_variant: brokk_bifrost_core::gitblob::ParseVariant,
}

/// All selected-operation language capabilities on one object.
pub trait FullSelectedOperation<'input>:
    GoSelectedOperation<'input>
    + RustSelectedOperation<'input>
    + JvmSelectedOperation<'input>
    + PythonSelectedOperation<'input>
{
}
impl<
    'input,
    T: GoSelectedOperation<'input>
        + RustSelectedOperation<'input>
        + JvmSelectedOperation<'input>
        + PythonSelectedOperation<'input>
        + ?Sized,
> FullSelectedOperation<'input> for T
{
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicationCommitWitness {
    pub write_epoch: u64,
    pub data_version: i64,
    pub quiescent_stamp: Option<(u64, i64)>,
}

/// Ordered checks sharing one pinned Rust readiness snapshot.
pub trait RustReadinessSnapshot {
    fn head_ready(&mut self) -> Result<bool>;
    fn distinct_from_head(&mut self) -> Result<Option<bool>>;
    fn roster_unpublished(&mut self) -> Result<bool>;
    fn damaged(&mut self) -> Result<bool>;
    fn non_rs_probes_changed(
        &mut self,
        probe: brokk_bifrost_store_api::rust_crates::NonRsModuleProbe<'_>,
        cancellation: &CancellationToken,
    ) -> Result<bool>;
    fn pending_paths_need_reconcile(&mut self, paths: &[String]) -> Result<bool>;
}

/// Engine-dependent store capabilities.
pub trait AnalyzerStoreApi:
    StoreApi
    + brokk_bifrost_store_api::ruby_signatures::RubySignatureStorage
    + crate::backend::AnalyzerStoreGcApi
    + crate::store_residual_api::AnalyzerStoreResidualApi
    + crate::store_csharp_api::AnalyzerStoreCsharpApi
    + crate::store_jvm_python_api::AnalyzerStoreJvmPythonApi
    + crate::store_declaration_api::AnalyzerStoreDeclarationIndexApi
    + crate::store_dependency_evidence_api::AnalyzerStoreDependencyEvidenceApi
    + crate::store_rust_go_api::AnalyzerStoreRustGoApi
    + crate::store_relational_api::AnalyzerStoreRelationalApi
    + crate::operation::open::SelectedResolutionOperationOpenApi
{
    fn selected_failure_counter(
        &self,
    ) -> &brokk_bifrost_core::analyzer::configuration::SelectedFailureCounter;

    /// Process-local count of canonical source withdrawals for this backing store.
    fn source_withdrawal_epoch(&self) -> u64;

    fn selected_placements(
        &self,
        snapshot: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
        paths: &[String],
        cancellation: &CancellationToken,
    ) -> Result<Vec<SelectedPlacement>>;
    /// Enumerate selected configuration paths and their recorded presence.
    fn selected_configuration_input_paths(
        &self,
        snapshot: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
        cancellation: &CancellationToken,
    ) -> Result<Vec<(String, Option<bool>)>>;
    fn selected_configuration_inputs_at_paths(
        &self,
        snapshot: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
        paths: &[String],
        cancellation: &CancellationToken,
    ) -> Result<Vec<brokk_bifrost_store_api::snapshot::PinnedWorkspaceInputRow>>;
    /// The configuration inputs a language that opts in to
    /// `captures_unavailable_configuration_inputs` could neither capture nor
    /// prove absent at `snapshot`, in path order. Empty, with no store read,
    /// for a language that does not opt in.
    fn selected_unavailable_configuration_inputs(
        &self,
        snapshot: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
        cancellation: &CancellationToken,
    ) -> Result<Vec<crate::workspace_inputs::UnavailableConfigurationInput>>;
    /// The cause `rel_path` is unavailable with at `snapshot`, by a point seek
    /// that reads no other path's row. `None`, with no store read, for a path
    /// that is not unavailable and for a language that does not opt in.
    fn selected_unavailable_configuration_input_at_path(
        &self,
        _snapshot: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
        _rel_path: &str,
        _cancellation: &CancellationToken,
    ) -> Result<Option<crate::workspace_inputs::UnavailableConfigurationCause>> {
        Ok(None)
    }
    /// [`Self::selected_configuration_source`] that first checks, in one pinned
    /// read, whether the selected revision holds the path as unavailable. The
    /// default composes the two reads; a store answers both from one revision.
    fn selected_configuration_source_or_unavailable(
        &self,
        snapshot: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<crate::workspace_inputs::SelectedConfigurationLookup<Vec<u8>>> {
        use crate::workspace_inputs::SelectedConfigurationLookup as Lookup;
        if let Some(cause) = self.selected_unavailable_configuration_input_at_path(
            snapshot,
            relative_path,
            &CancellationToken::new(),
        )? {
            return Ok(Lookup::Unavailable(cause));
        }
        self.selected_configuration_source(snapshot, relative_path)
            .map(Lookup::Selected)
    }
    /// The length sibling of [`Self::selected_configuration_source_or_unavailable`].
    fn selected_configuration_source_length_or_unavailable(
        &self,
        snapshot: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<crate::workspace_inputs::SelectedConfigurationLookup<u64>> {
        use crate::workspace_inputs::SelectedConfigurationLookup as Lookup;
        if let Some(cause) = self.selected_unavailable_configuration_input_at_path(
            snapshot,
            relative_path,
            &CancellationToken::new(),
        )? {
            return Ok(Lookup::Unavailable(cause));
        }
        self.selected_configuration_source_length(snapshot, relative_path)
            .map(Lookup::Selected)
    }
    /// The selected bytes when they fit `max_bytes`, decided on the stored
    /// length before any body is fetched, with the same unavailable check.
    fn selected_configuration_source_bounded_or_unavailable(
        &self,
        snapshot: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
        relative_path: &str,
        max_bytes: usize,
    ) -> Result<crate::workspace_inputs::SelectedConfigurationBoundedRead> {
        use crate::workspace_inputs::{
            SelectedConfigurationBoundedRead as Read, SelectedConfigurationLookup as Lookup,
        };
        let max = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        match self.selected_configuration_source_length_or_unavailable(snapshot, relative_path)? {
            Lookup::Unavailable(cause) => Ok(Read::Unavailable(cause)),
            Lookup::Selected(None) => Ok(Read::Selected(None)),
            Lookup::Selected(Some(length)) if length > max => Ok(Read::TooLarge(length)),
            Lookup::Selected(Some(_)) => self
                .selected_configuration_source(snapshot, relative_path)
                .map(Read::Selected),
        }
    }
    /// Whether capture of the storage language `lang` records unavailable
    /// configuration inputs. A language that does not holds none, so a reader
    /// need not load or retain a map for it.
    #[doc(hidden)]
    fn tracks_unavailable_configuration(&self, _lang: &str) -> bool {
        true
    }
    /// Load all unavailable inputs, or decline the map and use point probes.
    #[doc(hidden)]
    fn selected_unavailable_configuration_map(
        &self,
        _snapshot: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
        _cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<
        Option<
            brokk_bifrost_core::hash::HashMap<
                String,
                crate::workspace_inputs::UnavailableConfigurationCause,
            >,
        >,
    > {
        Ok(None)
    }
    /// [`Self::selected_configuration_source`] for a caller that already holds
    /// the snapshot's unavailable map.
    #[doc(hidden)]
    fn selected_configuration_source_for_revision(
        &self,
        snapshot: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<Vec<u8>>> {
        self.selected_configuration_source(snapshot, relative_path)
    }
    /// The length sibling of [`Self::selected_configuration_source_for_revision`].
    #[doc(hidden)]
    fn selected_configuration_source_length_for_revision(
        &self,
        snapshot: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<u64>> {
        self.selected_configuration_source_length(snapshot, relative_path)
    }
    /// The bounded sibling of [`Self::selected_configuration_source_for_revision`].
    #[doc(hidden)]
    fn selected_configuration_source_bounded_for_revision(
        &self,
        snapshot: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
        relative_path: &str,
        max_bytes: usize,
    ) -> Result<crate::workspace_inputs::SelectedConfigurationBoundedRead> {
        use crate::workspace_inputs::SelectedConfigurationBoundedRead as Read;
        let max = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        match self.selected_configuration_source_length_for_revision(snapshot, relative_path)? {
            None => Ok(Read::Selected(None)),
            Some(length) if length > max => Ok(Read::TooLarge(length)),
            Some(_) => self
                .selected_configuration_source_for_revision(snapshot, relative_path)
                .map(Read::Selected),
        }
    }
    #[doc(hidden)]
    fn as_store_any(&self) -> Option<&dyn std::any::Any> {
        None
    }

    /// Wait until no in-process candidate fence owns this store's writer
    /// connection, or until `cancellation` fires. The writer connection
    /// identity is captured once; the loop observes the in-memory fence
    /// registry without submitting a writer job per poll. Returns false when
    /// the cancellation fired first.
    #[doc(hidden)]
    fn wait_for_active_candidate_fence(&self, cancellation: &CancellationToken) -> bool;

    /// Stable `(local_write_epoch, main_data_version)` publication stamp.
    ///
    /// Shared with [`brokk_bifrost_store_api::traits::RustStoreApi::rust_drop_proof_publication_stamp`]:
    /// it changes on every local write, GC, or delete and on every
    /// cross-process SQLite commit, and is `None` while a local write is in
    /// flight. Deriving a cached readiness proof from it makes the proof
    /// linearizable against every publication change.
    #[doc(hidden)]
    fn publication_stamp(&self) -> Option<(u64, i64)>;

    #[doc(hidden)]
    fn with_rust_readiness_snapshot(
        &self,
        _snapshot: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
        _cancellation: &CancellationToken,
        _action: &mut dyn FnMut(&mut dyn RustReadinessSnapshot) -> Result<bool>,
    ) -> Result<bool> {
        Ok(false)
    }

    #[doc(hidden)]
    fn rust_pending_paths_readiness(
        &self,
        _snapshot: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
        _paths: &[String],
        _cancellation: &CancellationToken,
    ) -> Result<bool> {
        Ok(true)
    }

    #[doc(hidden)]
    fn rust_pending_paths_force_reconcile(&self, _paths: &[String]) -> bool {
        false
    }

    #[doc(hidden)]
    fn witness_data_version(&self) -> Option<(u64, i64)> {
        None
    }

    #[doc(hidden)]
    fn wait_for_rust_resolution_idle(
        &self,
        _workspace: &brokk_bifrost_store_api::snapshot::WorkspaceId,
        _cancellation: &CancellationToken,
    ) -> Option<u64> {
        None
    }

    #[doc(hidden)]
    fn rust_snapshot_is_non_head(
        &self,
        _snapshot: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
    ) -> Result<Option<bool>> {
        Ok(None)
    }

    #[doc(hidden)]
    fn local_write_epoch(&self) -> u64;

    fn wait_for_idle_writer(
        &self,
        workspace: &brokk_bifrost_store_api::snapshot::WorkspaceId,
        expected: u64,
        cancellation: &CancellationToken,
    ) -> bool;

    #[doc(hidden)]
    fn publication_commit_witness(&self) -> Option<PublicationCommitWitness>;

    #[allow(clippy::too_many_arguments)]
    fn ensure_resolution_producer_epoch_value(
        &self,
        storage_language: &str,
        semantic_language: Language,
        producer_epoch: &'static str,
    ) -> Result<bool>;

    fn publish_selected_parsed_content(
        &self,
        owner: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
        path: &str,
        prepared: PreparedParsedBlob,
        cancellation: &CancellationToken,
    ) -> Result<crate::operation::publication::ResolutionContentPublicationOutcome>;

    #[allow(clippy::too_many_arguments)]
    fn replace_configuration_input(
        &self,
        workspace_id: &brokk_bifrost_store_api::snapshot::WorkspaceId,
        base_snapshots: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshots,
        base_incarnations: &brokk_bifrost_store_api::snapshot::WorkspaceProjectionIncarnations,
        storage_langs: &[String],
        generations: &brokk_bifrost_core::hash::HashMap<
            String,
            brokk_bifrost_store_api::snapshot::GenerationId,
        >,
        input: crate::workspace_inputs::WorkspaceConfigurationInput,
        rust_listing: Option<&brokk_bifrost_store_api::workspace_inputs::RustListingInput>,
    ) -> brokk_bifrost_store_api::error::Result<(
        brokk_bifrost_store_api::snapshot::WorkspaceSnapshots,
        brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest,
    )>;

    #[allow(clippy::too_many_arguments)]
    fn replace_configuration_input_with_acquired(
        &self,
        workspace_id: &brokk_bifrost_store_api::snapshot::WorkspaceId,
        base_snapshots: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshots,
        base_incarnations: &brokk_bifrost_store_api::snapshot::WorkspaceProjectionIncarnations,
        storage_langs: &[String],
        generations: &brokk_bifrost_core::hash::HashMap<
            String,
            brokk_bifrost_store_api::snapshot::GenerationId,
        >,
        input: crate::workspace_inputs::WorkspaceConfigurationInput,
        rust_listing: Option<&brokk_bifrost_store_api::workspace_inputs::RustListingInput>,
        acquired: Option<&brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView>,
    ) -> brokk_bifrost_store_api::error::Result<(
        brokk_bifrost_store_api::snapshot::WorkspaceSnapshots,
        brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest,
    )>;

    #[allow(clippy::too_many_arguments)]
    fn prepare_parsed_blob_payload(
        &self,
        syntax: &PreparedSyntaxTree,
        key: &BlobKey,
        generations: &HashMap<String, GenerationId>,
        adapter: &dyn StoreLanguageAdapter,
        state: Arc<FileState>,
        required_existing_additional_storage_languages: &[String],
        cancellation: &CancellationToken,
    ) -> Result<PreparedParsedBlobPreparation>;
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    fn prepare_canonical_source_blob_rows(
        &self,
        syntax: &PreparedSyntaxTree,
        key: &BlobKey,
        generations: &HashMap<String, GenerationId>,
        adapter: &dyn StoreLanguageAdapter,
        state: Arc<FileState>,
        required_existing_additional_storage_languages: &[String],
        cancellation: &CancellationToken,
    ) -> Result<PreparedParsedBlobPreparation>;
    fn persist_prepared_blobs(
        &self,
        prepared: Vec<PreparedParsedBlob>,
        limits: PersistBatchTargets,
    ) -> Result<(
        Vec<PersistPreparedOutcome<PreparedParsedBlob>>,
        PersistBatchStats,
    )>;
    fn persist_prepared_blobs_with_cancellation(
        &self,
        prepared: Vec<PreparedParsedBlob>,
        cancellation: &CancellationToken,
        limits: PersistBatchTargets,
    ) -> Result<(
        Vec<PersistPreparedOutcome<PreparedParsedBlob>>,
        PersistBatchStats,
    )>;
    fn ensure_prepared_resolution_epochs(&self, prepared: &[PreparedParsedBlob]) -> Result<()>;
    fn repair_prepared_blob(&self, prepared: PreparedParsedBlob) -> Result<()>;
    fn persist_prepared_analysis_publications_with_cancellation(
        &self,
        prepared: Vec<PreparedAnalysisPublication>,
        cancellation: &CancellationToken,
        limits: PersistBatchTargets,
    ) -> Result<(
        Vec<PersistPreparedOutcome<PreparedAnalysisPublication>>,
        PersistBatchStats,
    )>;

    #[doc(hidden)]
    fn missing_source_publication_blob_keys_at_generations(
        &self,
        requests: &[CompleteAnalysisBlobRequest],
        generations: &HashMap<String, GenerationId>,
        semantic_language: Language,
    ) -> Result<Vec<MissingCompleteAnalysisBlob>>;
    #[doc(hidden)]
    fn missing_resolution_publication_blob_keys_at_generations(
        &self,
        requests: &[CompleteAnalysisBlobRequest],
        generations: &HashMap<String, GenerationId>,
        semantic_language: Language,
        resolution_epoch: &str,
    ) -> Result<Vec<BlobKey>>;
    #[doc(hidden)]
    fn missing_admitted_resolution_publication_blob_keys_at_generations(
        &self,
        requests: &[CompleteAnalysisBlobRequest],
        generations: &HashMap<String, GenerationId>,
        semantic_language: Language,
        resolution_epoch: &str,
    ) -> Result<Vec<BlobKey>>;

    fn missing_published_complete_analysis_blob_keys_at_generations(
        &self,
        requests: &[CompleteAnalysisBlobRequest],
        generations: &brokk_bifrost_core::hash::HashMap<String, GenerationId>,
        semantic_language: brokk_bifrost_core::analyzer::Language,
    ) -> brokk_bifrost_store_api::error::Result<Vec<MissingCompleteAnalysisBlob>>;

    fn missing_published_complete_analysis_blob_keys_at_generations_for_epoch(
        &self,
        requests: &[CompleteAnalysisBlobRequest],
        generations: &brokk_bifrost_core::hash::HashMap<String, GenerationId>,
        semantic_language: brokk_bifrost_core::analyzer::Language,
        resolution_epoch: &'static str,
    ) -> brokk_bifrost_store_api::error::Result<Vec<MissingCompleteAnalysisBlob>>;

    /// The size of the selected workspace's index, per storage language.
    fn workspace_index_counts(
        &self,
        snapshots: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshots,
    ) -> Result<Vec<IndexedLanguageCounts>>;

    /// The requested primary blobs whose canonical source facts are complete
    /// and which have no `semantic_ir_publications` head at
    /// `semantic_ir_producer_epoch`. Any sealed terminal outcome (complete,
    /// budget-exhausted, unsupported, incomplete, error or panic) counts as
    /// present, so a deterministically failing blob never retries.
    #[doc(hidden)]
    fn missing_semantic_ir_publication_blob_keys_at_generation(
        &self,
        requests: &[CompleteAnalysisBlobRequest],
        generations: &brokk_bifrost_core::hash::HashMap<String, GenerationId>,
        language: brokk_bifrost_core::analyzer::Language,
        semantic_ir_producer_epoch: &str,
    ) -> brokk_bifrost_store_api::error::Result<Vec<BlobKey>>;

    /// The exact canonical source publication witnesses for `keys`, in input
    /// order. Keys without a healthy current source publication are omitted,
    /// so the caller must treat a missing witness as a moved source.
    #[doc(hidden)]
    fn source_publications(
        &self,
        keys: &[BlobKey],
    ) -> brokk_bifrost_store_api::error::Result<Vec<(BlobKey, SourcePublicationWitness)>>;

    /// Read current producer documents using bounded batched key lookups.
    fn module_member_mutation_facts(
        &self,
        keys: &[ModuleMutationKey],
    ) -> Result<(usize, Vec<(ModuleMutationKey, String)>)>;

    /// Read current producer keys without loading their documents.
    fn module_member_mutation_fact_keys(
        &self,
        keys: &[ModuleMutationKey],
    ) -> Result<Vec<ModuleMutationKey>>;

    /// Publish complete file-local documents after validating their source witnesses.
    fn publish_module_member_mutation_facts(
        &self,
        facts: Vec<(
            SourcePublicationWitness,
            brokk_bifrost_core::analyzer::model::LanguageDialect,
            String,
        )>,
        cancellation: &CancellationToken,
    ) -> Result<()>;

    /// The subset of `requests` that currently have a healthy, complete
    /// canonical source publication at `generations` yet lack a sealed
    /// semantic IR head at `semantic_ir_producer_epoch`. Both source admission
    /// and IR completeness are checked inside one SQLite read transaction; a
    /// moved generation fails closed with `StaleGeneration`.
    #[doc(hidden)]
    fn missing_admitted_semantic_ir_publication_blob_keys_at_generation(
        &self,
        requests: &[CompleteAnalysisBlobRequest],
        generations: &brokk_bifrost_core::hash::HashMap<String, GenerationId>,
        language: brokk_bifrost_core::analyzer::Language,
        semantic_ir_producer_epoch: &str,
    ) -> brokk_bifrost_store_api::error::Result<Vec<BlobKey>>;

    /// Prepare the resolution product independently of source publication.
    #[doc(hidden)]
    fn prepare_resolution_bundle_rows(
        &self,
        syntax: &PreparedSyntaxTree,
        key: &BlobKey,
        adapter: &dyn StoreLanguageAdapter,
        state: Arc<FileState>,
        cancellation: &CancellationToken,
    ) -> Result<Option<PreparedResolutionRows>>;

    #[doc(hidden)]
    fn publish_prepared_resolutions(
        &self,
        prepared: Vec<(SourcePublicationWitness, PreparedResolutionRows)>,
        cancellation: &CancellationToken,
        limits: PersistBatchTargets,
    ) -> Result<Vec<ResolutionPublicationOutcome>>;

    /// Lower one prepared syntax tree to semantic IR rows outside any writer
    /// transaction or build lock. The rows stay opaque here; the store that
    /// produced them publishes them.
    #[doc(hidden)]
    fn prepare_semantic_ir_for_publication(
        &self,
        lowerer: &dyn brokk_bifrost_semantic::analyzer::semantic::service::ProgramSemanticsLowerer,
        file: &ProjectFile,
        syntax: &PreparedSyntaxTree,
        key: &BlobKey,
        cancellation: &CancellationToken,
    ) -> Result<Option<PreparedSemanticIrRows>>;

    /// Publish prepared semantic IR rows under their validated source
    /// publication witness, replacing any head at another producer epoch.
    #[doc(hidden)]
    fn publish_prepared_semantic_ir(
        &self,
        witness: &SourcePublicationWitness,
        prepared: PreparedSemanticIrRows,
        cancellation: &CancellationToken,
    ) -> Result<SemanticIrPublicationOutcome>;

    /// Publish in bounded writer batches, acquiring the cross-process build
    /// lock once per batch and releasing it between batches.
    #[doc(hidden)]
    fn publish_prepared_semantic_irs(
        &self,
        prepared: Vec<(SourcePublicationWitness, PreparedSemanticIrRows)>,
        cancellation: &CancellationToken,
        limits: PersistBatchTargets,
    ) -> Result<Vec<SemanticIrPublicationOutcome>>;

    fn preparation_cache(&self) -> &dyn ParsedBlobPreparationCache;
    fn base_epoch_for(
        &self,
        language: brokk_bifrost_core::analyzer::Language,
        grammar: &tree_sitter::Language,
    ) -> &'static str;
}

/// The result of publishing one prepared semantic IR head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum SemanticIrPublicationOutcome {
    /// The head was replaced or inserted from the prepared rows.
    Published,
    /// A complete head at the prepared producer epoch already exists.
    UnchangedComplete,
    /// A sealed terminal failure at the prepared producer epoch already
    /// exists, so lowering must not be retried.
    UnchangedTerminalFailure,
    /// The canonical source publication moved before this batch could write.
    StaleSource,
    /// Another writer advanced the storage language's active producer epoch
    /// after these rows were lowered. Readers would not select the result.
    StaleEpoch,
    /// A candidate-build writer owns the workspace connection.
    CandidateBuildActive,
    /// The caller's cancellation fired before this head could publish.
    Cancelled,
}

/// Semantic IR rows lowered from a prepared syntax tree, carried opaquely so
/// a caller can lower outside the build lock and publish later.
///
/// The row encoding belongs to the store; the resolution API only carries the
/// allocation and its estimated costs across the boundary.
#[doc(hidden)]
pub struct PreparedSemanticIrRows {
    key: BlobKey,
    rows: Box<dyn std::any::Any + Send>,
    logical_rows: usize,
    payload_bytes: usize,
}

impl PreparedSemanticIrRows {
    #[doc(hidden)]
    pub fn new<T>(key: BlobKey, rows: T, logical_rows: usize, payload_bytes: usize) -> Self
    where
        T: std::any::Any + Send,
    {
        Self {
            key,
            rows: Box::new(rows),
            logical_rows,
            payload_bytes,
        }
    }

    /// The exact blob these rows were lowered from. Publishing must reject a
    /// witness for another blob.
    #[doc(hidden)]
    pub fn key(&self) -> &BlobKey {
        &self.key
    }

    /// The store's own prepared row encoding.
    #[doc(hidden)]
    pub fn into_inner(self) -> Box<dyn std::any::Any + Send> {
        self.rows
    }

    #[doc(hidden)]
    pub fn logical_rows(&self) -> usize {
        self.logical_rows
    }

    #[doc(hidden)]
    pub fn payload_bytes(&self) -> usize {
        self.payload_bytes
    }
}

impl std::fmt::Debug for PreparedSemanticIrRows {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PreparedSemanticIrRows")
            .field("key", &self.key)
            .field("logical_rows", &self.logical_rows)
            .field("payload_bytes", &self.payload_bytes)
            .finish_non_exhaustive()
    }
}

/// Prepared resolution rows carried opaquely across the store API boundary.
#[doc(hidden)]
pub struct PreparedResolutionRows {
    key: BlobKey,
    rows: Box<dyn std::any::Any + Send>,
    logical_rows: usize,
    payload_bytes: usize,
}

impl PreparedResolutionRows {
    #[doc(hidden)]
    pub fn new<T>(key: BlobKey, rows: T, logical_rows: usize, payload_bytes: usize) -> Self
    where
        T: std::any::Any + Send,
    {
        Self {
            key,
            rows: Box::new(rows),
            logical_rows,
            payload_bytes,
        }
    }

    /// The exact blob these rows were lowered from. Publishing must reject a
    /// witness for another blob.
    #[doc(hidden)]
    pub fn key(&self) -> &BlobKey {
        &self.key
    }

    #[doc(hidden)]
    pub fn inner_ref(&self) -> &(dyn std::any::Any + Send) {
        self.rows.as_ref()
    }

    /// The store's own prepared row encoding.
    #[doc(hidden)]
    pub fn into_inner(self) -> Box<dyn std::any::Any + Send> {
        self.rows
    }

    #[doc(hidden)]
    pub fn logical_rows(&self) -> usize {
        self.logical_rows
    }

    #[doc(hidden)]
    pub fn payload_bytes(&self) -> usize {
        self.payload_bytes
    }
}

impl std::fmt::Debug for PreparedResolutionRows {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PreparedResolutionRows")
            .field("key", &self.key)
            .field("logical_rows", &self.logical_rows)
            .field("payload_bytes", &self.payload_bytes)
            .finish_non_exhaustive()
    }
}

/// Outcome of publishing a prepared resolution under a source witness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum ResolutionPublicationOutcome {
    Published,
    UnchangedComplete,
    StaleSource,
    StaleEpoch,
    CandidateBuildActive,
    Cancelled,
}

/// One storage language's share of [`AnalyzerStoreApi::workspace_index_counts`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedLanguageCounts {
    /// The storage language key the files are indexed under.
    pub lang: String,
    /// Source files in the selection.
    pub files: u64,
    /// Declaration units the index stores for those files.
    pub declarations: u64,
    /// Reference-identifier entries for those files: the distinct names each
    /// file's reference lookup records, summed. Which names a language
    /// records is its own, so the figure compares within one language.
    pub references: u64,
}

// Compile the store-trait upcasts.
const _: for<'a> fn(&'a dyn AnalyzerStoreApi) = |store| {
    let _: &dyn crate::store_dependency_evidence_api::AnalyzerStoreDependencyEvidenceApi = store;
    let _: &dyn crate::store_residual_api::AnalyzerStoreResidualApi = store;
};

// Compile every upcast, including transitive supertraits.
const _: for<'a, 'input> fn(&'a dyn FullSelectedOperation<'input>) = |operation| {
    let _: &dyn GoSelectedOperation<'_> = operation;
    let _: &dyn RustSelectedOperation<'_> = operation;
    let _: &dyn JvmSelectedOperation<'_> = operation;
    let _: &dyn PythonSelectedOperation<'_> = operation;
    let _: &dyn crate::operation::stage::GraphStageOperation<'_> = operation;
    let _: &dyn crate::operation::SelectedOperation<'_> = operation;
};

// Compile every relational query method on the object-safe aggregate.
const _: for<'a> fn(
    &'a dyn AnalyzerStoreApi,
    &'a dyn brokk_bifrost_store_api::language_adapter::StoreLanguageAdapter,
    &'a brokk_bifrost_store_api::snapshot::WorkspaceSnapshots,
) = |store, adapter, snapshots| {
    let project_root = std::path::Path::new("");
    let generations = brokk_bifrost_core::hash::HashMap::default();
    let cancellation = brokk_bifrost_core::CancellationToken::default();
    let memo = brokk_bifrost_store_api::candidate_fq_memo::CandidateFqMemo::default();
    let _ = store.relational_definition_values(
        adapter,
        project_root,
        &generations,
        &[],
        snapshots,
        &[],
        &cancellation,
        &memo,
        &mut |_| {},
    );
    let _ = store.relational_definition_values_with_placement_overlay(
        adapter,
        project_root,
        &generations,
        &[],
        snapshots,
        &[],
        &cancellation,
        &memo,
        None,
        &mut |_| {},
    );
    let _ = store.relational_exact_definition_order_rows(
        adapter,
        project_root,
        &generations,
        &[],
        snapshots,
        &[],
        &cancellation,
        &memo,
    );
};

/// Shared retained semantic artifact value; ownership stays with the semantic engine.
pub use brokk_bifrost_semantic::analyzer::semantic::service::CachedSemanticArtifact;

/// Retained resources used by parse-time preparation, without store memo internals.
pub trait ParsedBlobPreparationCache: Send + Sync {
    fn composition_cache_stats(&self) -> crate::cache_budget::CompositionCacheStats;
    fn composition_cache(&self) -> &crate::cache_budget::SemanticCompositionCacheBudget;
    fn owner(&self) -> &brokk_bifrost_core::retention_budget::RetentionBudget;
    fn partial_flows(&self) -> &brokk_bifrost_semantic::analyzer::semantic::partial_flow::fixpoint::ParseTimePartialFlowCache;
}

use brokk_bifrost_core::gitblob::BlobKey;
use brokk_bifrost_store_api::Oid;
use brokk_bifrost_store_api::snapshot::GenerationId;

/// Authority to retain one exact canonical source publication. This proves no
/// resolution or IR product: those have independent producer epochs.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct SourcePublicationWitness {
    key: BlobKey,
    generation: GenerationId,
    blob_id: i64,
    publication_witness: i64,
    store_nonce: Vec<u8>,
    source_bytes: Option<u64>,
}

impl PartialEq for SourcePublicationWitness {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
            && self.generation == other.generation
            && self.blob_id == other.blob_id
            && self.publication_witness == other.publication_witness
            && self.store_nonce == other.store_nonce
    }
}
impl Eq for SourcePublicationWitness {}

impl SourcePublicationWitness {
    /// Construct a candidate witness; persistence revalidates every scalar against the store.
    #[doc(hidden)]
    pub fn new(
        key: BlobKey,
        generation: GenerationId,
        blob_id: i64,
        publication_witness: i64,
        store_nonce: Vec<u8>,
    ) -> Self {
        Self {
            key,
            generation,
            blob_id,
            publication_witness,
            store_nonce,
            source_bytes: None,
        }
    }
    #[doc(hidden)]
    pub fn with_source_bytes(mut self, source_bytes: Option<u64>) -> Self {
        self.source_bytes = source_bytes;
        self
    }
    pub fn source_bytes(&self) -> Option<u64> {
        self.source_bytes
    }
    pub fn key(&self) -> &BlobKey {
        &self.key
    }
    pub fn generation(&self) -> GenerationId {
        self.generation
    }
    pub fn blob_id(&self) -> i64 {
        self.blob_id
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct CompleteAnalysisBlobRequest {
    key: BlobKey,
    possible_additional_storage_languages: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct MissingCompleteAnalysisBlob {
    #[doc(hidden)]
    pub key: BlobKey,
    #[doc(hidden)]
    pub required_existing_additional_storage_languages: Vec<String>,
    /// Canonical publications that need only their producer products rebuilt.
    #[doc(hidden)]
    pub source_publications: Vec<SourcePublicationWitness>,
}

impl MissingCompleteAnalysisBlob {
    #[doc(hidden)]
    pub fn primary_only(key: BlobKey) -> Self {
        Self {
            key,
            required_existing_additional_storage_languages: Vec::new(),
            source_publications: Vec::new(),
        }
    }

    pub fn key(&self) -> &BlobKey {
        &self.key
    }

    #[doc(hidden)]
    pub const fn oid(&self) -> Oid {
        self.key.oid
    }

    #[doc(hidden)]
    pub fn storage_language(&self) -> &str {
        &self.key.lang
    }

    #[doc(hidden)]
    pub fn required_existing_additional_storage_languages(&self) -> &[String] {
        &self.required_existing_additional_storage_languages
    }
}

impl CompleteAnalysisBlobRequest {
    #[doc(hidden)]
    pub fn new(
        key: BlobKey,
        possible_additional_storage_languages: impl IntoIterator<Item = String>,
    ) -> Self {
        let storage_language = &key.lang;
        assert!(!storage_language.is_empty());
        let mut possible_additional_storage_languages = possible_additional_storage_languages
            .into_iter()
            .collect::<Vec<_>>();
        possible_additional_storage_languages.sort();
        possible_additional_storage_languages.dedup();
        assert!(
            possible_additional_storage_languages
                .iter()
                .all(|candidate| !candidate.is_empty() && candidate != storage_language),
            "additional storage languages must be nonempty and distinct from the primary"
        );
        Self {
            key,
            possible_additional_storage_languages,
        }
    }

    pub fn key(&self) -> &BlobKey {
        &self.key
    }

    #[doc(hidden)]
    pub const fn oid(&self) -> Oid {
        self.key.oid
    }

    #[doc(hidden)]
    pub fn storage_language(&self) -> &str {
        &self.key.lang
    }

    #[doc(hidden)]
    pub fn possible_additional_storage_languages(&self) -> &[String] {
        &self.possible_additional_storage_languages
    }
}

use crate::prepared_publication::{
    PreparedAnalysisPublication, PreparedParsedBlob, PreparedParsedBlobPreparation,
};
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::analyzer::model::{Language, ProjectFile};
use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;
use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_store_api::blob_declaration::{
    PersistBatchStats, PersistBatchTargets, PersistPreparedOutcome,
};
use brokk_bifrost_store_api::error::Result;
use brokk_bifrost_store_api::file_state::FileState;
use brokk_bifrost_store_api::language_adapter::StoreLanguageAdapter;
use std::sync::Arc;

const _: fn(&dyn AnalyzerStoreApi) = |store| {
    let _open = |input, cancellation: &brokk_bifrost_core::CancellationToken| {
        store.open_selected_operation(input, cancellation)
    };
};

#[allow(dead_code)]
fn configuration_input_canary(store: &dyn AnalyzerStoreApi) {
    let _ = store;
    let _ = <dyn AnalyzerStoreApi>::replace_configuration_input;
}

const _: fn(&dyn AnalyzerStoreApi) = |_| {
    let _ = <dyn AnalyzerStoreApi>::publication_commit_witness;
    let _ = <dyn AnalyzerStoreApi>::admit_cached_selected_content;
    let _ = <dyn AnalyzerStoreApi>::admit_cached_selected_content_for_epoch;
    let _ = <dyn AnalyzerStoreApi>::open_selected_mount_inventory_with_content_mounts;
    let _ = <dyn AnalyzerStoreApi>::replace_configuration_input;
};
