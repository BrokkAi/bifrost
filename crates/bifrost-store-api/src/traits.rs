use crate::{
    blob_declaration::PathSymbolRow, error::Result, import_graph::*, policy_units::*,
    semantic_ir::*, snapshot::*, workspace_inputs::*,
};
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::{
    analyzer::Language,
    cache_gc::{GcOutcome, PlannerStatisticsRefresh},
    gitblob::BlobKey,
    hash::{HashMap, HashSet},
};
use brokk_bifrost_semantic_api::analyzer::semantic::{
    ContentIdentity, ProcedureId, ProcedureSemanticsParts, StableDigest,
    partial_flow::fixpoint::ProcedurePartialFlows, service::SemanticAdapterIdentity,
};
use git2::Oid;
use std::{path::Path, sync::Arc};
mod class_set;
mod csharp;
mod declaration_index;
mod go;
mod jvm;
mod rust;
mod workspace_inputs;
pub use class_set::ClassSetStoreApi;
pub use csharp::CSharpStoreApi;
pub use declaration_index::StoreDeclarationIndexApi;
pub use go::GoStoreApi;
pub use jvm::JvmStoreApi;
pub use rust::RustStoreApi;
pub use workspace_inputs::StoreWorkspaceInputsApi;

/// Complete SQL-free storage capability surface.
pub trait StoreApi:
    crate::source_storage::RubySourceStorage
    + crate::source_storage::PythonSourceStorage
    + crate::source_storage::JavaSourceStorage
    + crate::source_storage::GoSourceStorage
    + crate::source_storage::PhpSourceStorage
    + crate::source_storage::ScalaSourceStorage
    + crate::source_storage::JsTsSourceStorage
    + crate::source_storage::CppSourceStorage
    + crate::source_storage::RustSourceStorage
    + crate::gc::StoreGcApi
    + StoreLifecycleApi
    + StoreBlobApi
    + StoreDeclarationIndexApi
    + StoreWorkspaceInputsApi
    + StoreImportGraphApi
    + StoreSemanticIrApi
    + RustStoreApi
    + GoStoreApi
    + JvmStoreApi
    + CSharpStoreApi
    + ClassSetStoreApi
    + PolicyUnitStoreApi
    + Send
    + Sync
{
}

/// One retained listing's share of [`StoreLifecycleApi::listing_fence`].
#[doc(hidden)]
pub struct ListingFenceInput<'a> {
    /// Every `(storage language, generation)` the listing was derived at.
    pub generations: &'a [(String, GenerationId)],
    /// The keys whose presence the listing depends on.
    pub keys: &'a [BlobKey],
}

/// The store's answer to [`StoreLifecycleApi::listing_fence`].
#[doc(hidden)]
pub struct ListingFenceAnswer {
    /// Per input, in order: whether any expected generation moved.
    pub generation_moved: Vec<bool>,
    /// The keys of every input whose generations held that are present now.
    pub present: HashSet<BlobKey>,
}

/// Restores the full verification predicate on the read path when set to
/// `full`.
#[doc(hidden)]
pub const STORE_INTEGRITY_ENV: &str = "BIFROST_STORE_INTEGRITY";

#[doc(hidden)]
pub fn full_read_path_integrity_requested(value: Option<&std::ffi::OsStr>) -> bool {
    value.is_some_and(|value| value.eq_ignore_ascii_case("full"))
}

/// Whether `BIFROST_STORE_INTEGRITY=full` puts the verification predicate on
/// the read path, which a retained listing must not outlive.
#[doc(hidden)]
pub fn full_read_path_integrity() -> bool {
    full_read_path_integrity_requested(std::env::var_os(STORE_INTEGRITY_ENV).as_deref())
}

/// Storage-neutral guard for a pending candidate publication fence.
///
/// Dropping the guard without calling [`Self::commit`] rolls back every
/// candidate revision opened under the fence.
#[doc(hidden)]
pub trait PendingCandidateFence: Send + Sync {
    /// Commit in place so a holder can still observe the installed publication.
    fn commit_in_place(&mut self) -> Result<()>;

    /// Roll back in place so a failed rollback can be retried by the caller.
    fn discard_in_place(&mut self) -> Result<()>;

    /// Finish post-publication work after a successful commit.
    fn finish_installed_publication(&mut self);

    /// Mark the current thread as reading under this fence.
    fn enter_read_scope(
        &self,
    ) -> brokk_bifrost_core::analyzer::carried_context::CarriedContextGuard;

    fn commit(mut self: Box<Self>) -> Result<()> {
        self.commit_in_place()
    }

    fn discard(mut self: Box<Self>) -> Result<()> {
        self.discard_in_place()
    }
}

/// Storage-neutral capability implemented by the analyzer store.
#[doc(hidden)]
pub trait FrozenProjectionGuard: Send + Sync {}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub trait StoreLifecycleApi: Send + Sync {
    fn current_generation(&self, lang: &str) -> Result<GenerationId>;
    fn db_path(&self) -> Option<&Path>;
    fn is_ephemeral(&self) -> bool;
    fn lifetime(&self) -> std::sync::Weak<()>;
    fn retention_budget(&self) -> &brokk_bifrost_core::retention_budget::RetentionBudget;
    fn content_digests(&self) -> brokk_bifrost_core::content_digest::ContentDigestCache;
    fn toolchain_verifications(
        &self,
    ) -> Arc<brokk_bifrost_core::analyzer::external_selection::ToolchainVerifications>;
    fn require_current_generation(&self, lang: &str, generation: GenerationId) -> Result<()>;
    fn last_background_gc(&self) -> Option<GcOutcome>;
    fn refresh_planner_statistics_if_stale(&self) -> Result<Option<PlannerStatisticsRefresh>>;
    #[doc(hidden)]
    fn mark_pending_resolution_statistics(&self);
    #[doc(hidden)]
    fn pending_resolution_statistics_version(&self) -> u64;
    #[doc(hidden)]
    fn clear_pending_resolution_statistics(&self, expected: u64);
    fn capture_workspace_projection_incarnation(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<WorkspaceProjectionIncarnation>;
    fn capture_workspace_projection_incarnations(
        &self,
        snapshots: &WorkspaceSnapshots,
    ) -> Result<WorkspaceProjectionIncarnations>;
    fn begin_streaming_read(&self);
    fn end_streaming_read(&self);
    fn delete_workspace_projection(&self, workspace_id: &WorkspaceId) -> Result<usize>;
    /// Remove workspace heads while leaving revision rows for lease-aware GC.
    fn clear_workspace_heads(&self, workspace_id: &WorkspaceId) -> Result<usize>;
    fn freeze_workspace_projection(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Box<dyn FrozenProjectionGuard>;
    /// Copy the selected source revisions into a fresh headless workspace.
    ///
    /// The destination starts as an exact copy of the selected source input,
    /// including overlays; callers apply its own subsequent changes as deltas.
    /// The caller must ensure both workspaces share the same host environment
    /// (`HostExternalContext`). Hold the returned pin until publishing heads or
    /// completing all headless reads.
    fn seed_workspace(
        &self,
        source: &WorkspaceSnapshots,
        destination: &WorkspaceId,
        epochs: &[SeedWorkspaceEpochs],
        cancellation: &CancellationToken,
    ) -> Result<SeedWorkspaceOutcome>;
    /// Publish already pinned snapshots as heads atomically. The caller must
    /// retain their revision pin until this method returns.
    fn publish_workspace_heads(
        &self,
        snapshots: &WorkspaceSnapshots,
    ) -> Result<std::result::Result<(), PublishWorkspaceHeadsRefusal>>;
    fn active_file_state_payload_bytes(
        &self,
        generations: &HashMap<String, GenerationId>,
    ) -> Result<usize>;
    fn retained_input_source_bytes(&self, content_oid: git2::Oid) -> Result<Option<Vec<u8>>>;
    fn workspace_snapshots_for_current_languages(
        &self,
        workspace_id: &WorkspaceId,
        langs: &[String],
    ) -> Result<WorkspaceSnapshots>;
    fn workspace_snapshots_for_langs(
        &self,
        workspace_id: &WorkspaceId,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
    ) -> Result<WorkspaceSnapshots>;
    fn workspace_inventories_needed(
        &self,
        workspace_id: &WorkspaceId,
        lang: &str,
        generation: GenerationId,
        files: &[WorkspaceFileRow],
        path_symbols: &[PathSymbolRow],
        package_files: &[WorkspacePackageFileRow],
        package_edges: &[WorkspacePackageEdgeRow],
        anchors: &[WorkspaceAnchorRow],
        foreign_source_paths: &[String],
    ) -> Result<HashSet<String>> {
        self.workspace_mount_inventories_needed(
            workspace_id,
            lang,
            generation,
            files,
            path_symbols,
            package_files,
            package_edges,
            anchors,
            &HashSet::default(),
            foreign_source_paths,
        )
    }
    fn workspace_mount_inventories_needed(
        &self,
        workspace_id: &WorkspaceId,
        lang: &str,
        generation: GenerationId,
        files: &[WorkspaceFileRow],
        path_symbols: &[PathSymbolRow],
        package_files: &[WorkspacePackageFileRow],
        package_edges: &[WorkspacePackageEdgeRow],
        anchors: &[WorkspaceAnchorRow],
        withheld_paths: &HashSet<String>,
        foreign_source_paths: &[String],
    ) -> Result<HashSet<String>>;
    fn begin_pending_candidate_fence_boxed(
        self: Arc<Self>,
        workspace_id: &WorkspaceId,
        published: &WorkspaceSnapshots,
    ) -> Result<Box<dyn PendingCandidateFence>>;
    fn building_candidate_fence_id(&self, workspace_id: &WorkspaceId) -> Option<String>;
    /// A non-blocking Rust placement witness, absent while Rust writes run.
    fn rust_resolution_write_epoch(&self) -> Option<u64>;
    fn rust_resolution_write_epoch_for_workspace(&self, workspace_id: &WorkspaceId) -> Option<u64>;
    fn try_rust_resolution_write_epoch_for_workspace(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Option<u64>;
    #[doc(hidden)]
    fn rust_derivation_override_generation(&self) -> u64;
    /// Return the carried candidate fence only if it is live and its registry is available.
    fn try_building_candidate_fence_id(&self, workspace_id: &WorkspaceId) -> Option<String>;
    /// Current carried candidate identity; actual store access still validates its fence.
    fn current_candidate_fence_id(&self, workspace_id: &WorkspaceId) -> Option<String>;
    fn candidate_context_is_reversible(&self, snapshot: &WorkspaceSnapshotId) -> Result<bool>;
    fn prepare_candidate_context(
        &self,
        workspace_id: &WorkspaceId,
        work: Box<dyn FnOnce() -> Result<()> + Send>,
    ) -> Result<()>;
    fn run_candidate_context_preparations(&self, workspace_id: &WorkspaceId) -> Result<()>;
    fn after_candidate_commit(
        &self,
        workspace_id: &WorkspaceId,
        work: Box<dyn FnOnce() + Send + Sync>,
    );
    fn initialize_candidate_build_epochs(
        &self,
        sources: &[(String, String)],
        resolution: &str,
        semantic_ir: Option<&str>,
    ) -> Result<HashMap<String, GenerationId>>;
    fn require_matching_build_epochs(
        &self,
        sources: &[(String, String)],
        resolution: &str,
        semantic_ir: Option<&str>,
    ) -> Result<HashMap<String, GenerationId>>;
    fn workspace_snapshots_for_build(
        &self,
        workspace_id: &WorkspaceId,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
    ) -> Result<WorkspaceSnapshots>;
    fn listing_fence(&self, inputs: &[ListingFenceInput<'_>]) -> Result<ListingFenceAnswer>;
    fn rust_candidate_context_unchanged(
        &self,
        snapshot: &WorkspaceSnapshotId,
        changed_paths: &[String],
        probe: crate::rust_crates::NonRsModuleProbe<'_>,
    ) -> Result<bool>;
    fn carry_rust_sources_for_candidate_context(
        &self,
        snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
    ) -> Result<WorkspaceSnapshotId>;
}

/// Storage-neutral capability implemented by the analyzer store.
#[doc(hidden)]
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
// Persistence is deferred to L2: PreparedParsedBlob embeds store-owned prepared
// resolution and semantic-IR rows; PreparedAnalysisPublication also contains
// PreparedPersistenceEnvelope. The complete-analysis missing-blob query uses
// CompleteAnalysisBlobRequest and MissingCompleteAnalysisBlob, still store-owned.
pub trait StoreBlobApi: Send + Sync {
    fn contains_blob(&self, key: &BlobKey) -> Result<bool>;
    fn contains_parsed_blob_at_generation(
        &self,
        key: &BlobKey,
        generation: GenerationId,
    ) -> Result<bool>;
    fn parsed_blob_keys_at_generations(
        &self,
        entries: &[BlobKey],
        generations: &HashMap<String, GenerationId>,
    ) -> Result<HashSet<BlobKey>>;
    fn structural_recovered_blob_inventory(
        &self,
        entries: &[BlobKey],
        generations: &HashMap<String, GenerationId>,
        cancellation: &CancellationToken,
    ) -> Result<crate::structural_vocabulary::StructuralRecoveredBlobInventory>;
    /// Live blobs of `langs` that store one of `words` (#21856). Only blobs of
    /// the selected workspace are read.
    fn malformed_blobs_with_words(
        &self,
        snapshots: &WorkspaceSnapshots,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        words: &[&str],
        cancellation: &CancellationToken,
    ) -> Result<Vec<BlobKey>>;
    /// Every malformed blob of `langs`, whatever its words.
    fn malformed_blobs(
        &self,
        snapshots: &WorkspaceSnapshots,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        cancellation: &CancellationToken,
    ) -> Result<Vec<BlobKey>>;
    /// Every malformed blob of `langs` with its whole word set.
    fn malformed_blob_vocabulary(
        &self,
        snapshots: &WorkspaceSnapshots,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        cancellation: &CancellationToken,
    ) -> Result<Vec<(BlobKey, Vec<Box<str>>)>>;
    fn ensure_language_epoch_values(
        &self,
        entries: &[(String, String)],
    ) -> Result<HashMap<String, GenerationId>>;

    fn blobs_with_structured_imports_by_keys(
        &self,
        entries: &[BlobKey],
        generations: &HashMap<String, GenerationId>,
    ) -> Result<HashSet<BlobKey>>;
    fn blobs_with_rust_facts(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        oids: &[Oid],
    ) -> Result<HashSet<Oid>>;
}

/// Storage-neutral capability implemented by the analyzer store.
#[doc(hidden)]
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub trait StoreImportGraphApi: Send + Sync {
    fn advance_workspace_import_graph_identity(
        &self,
        workspace_id: &WorkspaceId,
        content_identity: &[u8; 32],
        resolver_identity: &[u8; 32],
        plan: &WorkspaceImportGraphRefreshPlan,
        sources: &[WorkspaceImportGraphSource],
    ) -> Result<bool>;
    fn plan_workspace_import_graph_refresh(
        &self,
        workspace_id: &WorkspaceId,
        content_identity: &[u8; 32],
        resolver_identity: &[u8; 32],
        sources: &[WorkspaceImportGraphSource],
    ) -> Result<WorkspaceImportGraphRefreshPlan>;
    fn publish_workspace_import_graph_refresh(
        &self,
        workspace_id: &WorkspaceId,
        content_identity: &[u8; 32],
        resolver_identity: &[u8; 32],
        plan: &WorkspaceImportGraphRefreshPlan,
        source_count: usize,
        changed_sources: &[WorkspaceImportGraphSource],
        edges: &[WorkspaceImportGraphEdge],
        dependencies: &[WorkspaceImportGraphDependencies],
    ) -> Result<bool>;
    fn read_dynamic_import_sources(
        &self,
        snapshots: &WorkspaceSnapshots,
        seed_paths: Option<&[(String, String)]>,
    ) -> Result<Vec<(String, String)>>;
    fn read_workspace_import_graph(
        &self,
        workspace_id: &WorkspaceId,
        content_identity: &[u8; 32],
        config_debug: &str,
        languages: &[String],
        direction: WorkspaceImportDirection,
        paths: &[String],
        edge_limit: usize,
    ) -> Result<Option<WorkspaceImportGraphRead>>;
    fn read_workspace_reverse_import_edges(
        &self,
        workspace_id: &WorkspaceId,
        content_identity: &[u8; 32],
        config_debug: &str,
        languages: &[String],
        paths: &[String],
        edge_limit: usize,
    ) -> Result<Option<WorkspaceImportGraphRead>>;
    fn workspace_import_graph_base(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Option<([u8; 32], [u8; 32])>>;
    fn workspace_import_resolver_identity(
        &self,
        config_debug: String,
        languages: &[String],
    ) -> Result<[u8; 32]>;
}

/// Storage-neutral capability implemented by the analyzer store.
#[doc(hidden)]
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub trait StoreSemanticIrApi: Send + Sync {
    fn ensure_semantic_ir_producer_epoch(
        &self,
        storage_language: &str,
        producer_epoch: &str,
    ) -> Result<bool>;
    fn read_call_control_coverage(
        &self,
        key: &BlobKey,
        content: ContentIdentity,
        procedure: ProcedureId,
    ) -> Result<StoredFootprintCoverage>;
    fn read_footprint_coverage_with_observation(
        &self,
        key: &BlobKey,
        content: ContentIdentity,
        procedure: ProcedureId,
    ) -> Result<(SemanticIrHeadObservation, Option<StoredFootprintCoverage>)>;
    fn read_partial_flows_with_observation(
        &self,
        key: &BlobKey,
        scope: &SemanticIrMountScope,
        procedure: ProcedureId,
    ) -> Result<(SemanticIrHeadObservation, Option<ProcedurePartialFlows>)>;
    fn read_semantic_ir_procedure_with_observation(
        &self,
        key: &BlobKey,
        scope: &SemanticIrMountScope,
        procedure: ProcedureId,
    ) -> Result<(SemanticIrHeadObservation, Option<ProcedureSemanticsParts>)>;
    fn read_semantic_ir_with_observed_scope(
        &self,
        key: &BlobKey,
        fields: &SemanticIrMountFields,
    ) -> Result<(
        SemanticIrHeadObservation,
        Option<Vec<ProcedureSemanticsParts>>,
    )>;
    fn read_semantic_ir_with_peak(
        &self,
        key: &BlobKey,
        fields: &SemanticIrMountFields,
    ) -> Result<(
        SemanticIrHeadObservation,
        Option<(Vec<ProcedureSemanticsParts>, u64)>,
    )>;
    fn read_semantic_ir_with_peak_admitted(
        &self,
        key: &BlobKey,
        fields: &SemanticIrMountFields,
        admit: &mut dyn FnMut(
            usize,
        ) -> std::result::Result<
            (),
            brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
        >,
    ) -> Result<(SemanticIrHeadObservation, Option<AdmittedSemanticIrRows>)>;
    fn semantic_ir_candidate_macro_alternate(
        &self,
        key: &BlobKey,
        scope: &SemanticIrMountScope,
        resident_base: Option<StableDigest>,
    ) -> Result<(SemanticIrHeadObservation, Option<GuardedBaseRead>)>;
    fn semantic_ir_candidate_macro_presence(
        &self,
        key: &BlobKey,
        procedure: ProcedureId,
    ) -> Result<(SemanticIrHeadObservation, Option<bool>)>;
    fn semantic_ir_head_observation(&self, key: &BlobKey) -> Result<SemanticIrHeadObservation>;
}

/// Storage-neutral capability implemented by the analyzer store.
#[doc(hidden)]
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub trait PolicyUnitStoreApi: Send + Sync {
    fn attest_policy_units(&self, attestations: Vec<PolicyUnitAttestation>) -> Result<usize>;
    fn policy_evaluation_for_key(
        &self,
        key: &PolicyEvaluationRowKey,
        hint_digest: &[u8; 32],
    ) -> Result<Option<LoadedPolicyEvaluation>>;
    fn policy_units_for_keys_with_limits(
        &self,
        keys: &[PolicyUnitRowKey],
        max_peak: Option<usize>,
        max_batch_bytes: Option<usize>,
    ) -> Result<(Vec<Option<PolicyUnitRow>>, bool)>;
    /// Returns true when a row was written, false when an export row was retained.
    fn publish_policy_evaluation(
        &self,
        evaluation: brokk_bifrost_core::analyzer::reuse_verdict::Admitted<PolicyEvaluationRow>,
    ) -> Result<bool>;
    fn publish_policy_units(&self, units: Vec<PolicyUnitRow>) -> Result<usize>;
}

/// Identities backed by the implementation crate identity levers.
#[doc(hidden)]
pub trait StoreIdentities: Send + Sync {
    fn csharp_trial_bundle_epoch(&self) -> &'static str;
    fn structural_format_identity(
        &self,
        language: Language,
    ) -> crate::structural_vocabulary::StructuralFormatIdentity;
    fn resolution_bundle_epoch(&self, language: Language) -> &'static str;
    fn semantic_ir_producer_epoch(
        &self,
        language: Language,
        identity: &SemanticAdapterIdentity,
    ) -> String;
    fn rust_unit_summary_derivation_identity(&self) -> [u8; 32];
    fn rust_source_listing_derivation_identity(&self) -> [u8; 32];
}

#[cfg(test)]
mod tests {
    trait SubA {
        fn a(&self) -> u8;
    }
    trait SubB {
        fn b(&self) -> u8;
    }
    trait TestRoot: SubA + SubB {}
    struct Probe;
    impl SubA for Probe {
        fn a(&self) -> u8 {
            1
        }
    }
    impl SubB for Probe {
        fn b(&self) -> u8 {
            2
        }
    }
    impl TestRoot for Probe {}
    mod consumer {
        use super::TestRoot;
        pub fn read(root: &dyn TestRoot) -> (u8, u8) {
            (root.a(), root.b())
        }
    }
    #[test]
    fn supertrait_methods_need_only_root_import() {
        assert_eq!(consumer::read(&Probe), (1, 2));
    }
}
