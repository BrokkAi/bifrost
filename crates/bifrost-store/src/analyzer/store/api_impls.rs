use super::*;
use brokk_bifrost_core::cache_gc::{GcOutcome, PlannerStatisticsRefresh};
use brokk_bifrost_semantic::analyzer::semantic::{
    ProcedureId, ProcedureSemanticsParts, StableDigest,
};
use brokk_bifrost_store_api::semantic_ir::GuardedBaseRead;
mod capabilities;
use brokk_bifrost_store_api::traits::*;
use brokk_bifrost_store_api::{import_graph::*, policy_units::*, semantic_ir::*, snapshot::*};

impl PendingCandidateFence for PendingCandidateFenceGuard {
    fn commit_in_place(&mut self) -> Result<()> {
        PendingCandidateFenceGuard::commit(self)
    }

    fn discard_in_place(&mut self) -> Result<()> {
        PendingCandidateFenceGuard::discard(self)
    }

    fn finish_installed_publication(&mut self) {
        PendingCandidateFenceGuard::finish_installed_publication(self)
    }

    fn enter_read_scope(
        &self,
    ) -> brokk_bifrost_core::analyzer::carried_context::CarriedContextGuard {
        PendingCandidateFenceGuard::enter_read_scope(self)
    }
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
impl StoreApi for AnalyzerStore {}

impl StoreLifecycleApi for AnalyzerStore {
    fn current_generation(&self, lang: &str) -> Result<GenerationId> {
        AnalyzerStore::current_generation(self, lang)
    }
    fn db_path(&self) -> Option<&Path> {
        AnalyzerStore::db_path(self)
    }
    fn is_ephemeral(&self) -> bool {
        AnalyzerStore::is_ephemeral(self)
    }
    fn lifetime(&self) -> std::sync::Weak<()> {
        AnalyzerStore::lifetime(self)
    }
    fn retention_budget(&self) -> &brokk_bifrost_core::retention_budget::RetentionBudget {
        AnalyzerStore::retention_budget(self)
    }
    fn content_digests(&self) -> brokk_bifrost_core::content_digest::ContentDigestCache {
        AnalyzerStore::content_digests(self)
    }
    fn toolchain_verifications(
        &self,
    ) -> Arc<brokk_bifrost_core::analyzer::external_selection::ToolchainVerifications> {
        AnalyzerStore::toolchain_verifications(self)
    }
    fn require_current_generation(&self, lang: &str, generation: GenerationId) -> Result<()> {
        AnalyzerStore::require_current_generation(self, lang, generation)
    }
    fn last_background_gc(&self) -> Option<GcOutcome> {
        AnalyzerStore::last_background_gc(self)
    }
    fn refresh_planner_statistics_if_stale(&self) -> Result<Option<PlannerStatisticsRefresh>> {
        AnalyzerStore::refresh_planner_statistics_if_stale(self)
    }
    fn mark_pending_resolution_statistics(&self) {
        use std::sync::atomic::Ordering;
        let mut generation = self
            .next_resolution_statistics_generation
            .fetch_add(1, Ordering::Relaxed);
        if generation == 0 {
            generation = self
                .next_resolution_statistics_generation
                .fetch_add(1, Ordering::Relaxed);
        }
        self.pending_resolution_statistics
            .store(generation, Ordering::Release);
    }
    fn pending_resolution_statistics_version(&self) -> u64 {
        self.pending_resolution_statistics
            .load(std::sync::atomic::Ordering::Acquire)
    }
    fn clear_pending_resolution_statistics(&self, expected: u64) {
        if self
            .pending_resolution_statistics
            .compare_exchange(
                expected,
                0,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_err()
        {
            // Another publication installed a newer obligation.
        }
    }
    fn capture_workspace_projection_incarnation(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<WorkspaceProjectionIncarnation> {
        AnalyzerStore::capture_workspace_projection_incarnation(self, snapshot)
    }
    fn capture_workspace_projection_incarnations(
        &self,
        snapshots: &WorkspaceSnapshots,
    ) -> Result<WorkspaceProjectionIncarnations> {
        AnalyzerStore::capture_workspace_projection_incarnations(self, snapshots)
    }
    fn begin_streaming_read(&self) {
        AnalyzerStore::begin_streaming_read(self)
    }
    fn end_streaming_read(&self) {
        AnalyzerStore::end_streaming_read(self)
    }
    fn delete_workspace_projection(&self, workspace_id: &WorkspaceId) -> Result<usize> {
        AnalyzerStore::delete_workspace_projection(self, workspace_id)
    }
    fn clear_workspace_heads(&self, workspace_id: &WorkspaceId) -> Result<usize> {
        AnalyzerStore::clear_workspace_heads(self, workspace_id)
    }
    fn freeze_workspace_projection(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Box<dyn FrozenProjectionGuard> {
        Box::new(AnalyzerStore::freeze_workspace_projection(
            self,
            workspace_id,
        ))
    }
    fn seed_workspace(
        &self,
        source: &WorkspaceSnapshots,
        destination: &WorkspaceId,
        epochs: &[SeedWorkspaceEpochs],
        cancellation: &CancellationToken,
    ) -> Result<SeedWorkspaceOutcome> {
        AnalyzerStore::seed_workspace_cancellable(self, source, destination, epochs, cancellation)
    }
    fn publish_workspace_heads(
        &self,
        snapshots: &WorkspaceSnapshots,
    ) -> Result<std::result::Result<(), PublishWorkspaceHeadsRefusal>> {
        AnalyzerStore::publish_workspace_heads(self, snapshots)
    }
    fn active_file_state_payload_bytes(
        &self,
        generations: &HashMap<String, GenerationId>,
    ) -> Result<usize> {
        AnalyzerStore::active_file_state_payload_bytes(self, generations)
    }
    fn retained_input_source_bytes(&self, content_oid: git2::Oid) -> Result<Option<Vec<u8>>> {
        AnalyzerStore::retained_input_source_bytes(self, content_oid)
    }
    fn workspace_snapshots_for_current_languages(
        &self,
        workspace_id: &WorkspaceId,
        langs: &[String],
    ) -> Result<WorkspaceSnapshots> {
        AnalyzerStore::workspace_snapshots_for_current_languages(self, workspace_id, langs)
    }
    fn workspace_snapshots_for_langs(
        &self,
        workspace_id: &WorkspaceId,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
    ) -> Result<WorkspaceSnapshots> {
        AnalyzerStore::workspace_snapshots_for_langs(self, workspace_id, langs, generations)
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
    ) -> Result<HashSet<String>> {
        AnalyzerStore::workspace_inventories_needed(
            self,
            workspace_id,
            lang,
            generation,
            files,
            path_symbols,
            package_files,
            package_edges,
            anchors,
            withheld_paths,
            foreign_source_paths,
        )
    }
    fn begin_pending_candidate_fence_boxed(
        self: Arc<Self>,
        workspace_id: &WorkspaceId,
        published: &WorkspaceSnapshots,
    ) -> Result<Box<dyn PendingCandidateFence>> {
        Ok(Box::new(AnalyzerStore::begin_pending_candidate_fence(
            &self,
            workspace_id,
            published,
        )?))
    }
    fn building_candidate_fence_id(&self, workspace_id: &WorkspaceId) -> Option<String> {
        AnalyzerStore::building_candidate_fence_id(self, workspace_id)
    }
    fn rust_resolution_write_epoch(&self) -> Option<u64> {
        AnalyzerStore::rust_resolution_write_epoch(self)
    }
    fn rust_resolution_write_epoch_for_workspace(&self, workspace_id: &WorkspaceId) -> Option<u64> {
        AnalyzerStore::rust_resolution_write_epoch_for_workspace(self, workspace_id)
    }
    fn try_rust_resolution_write_epoch_for_workspace(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Option<u64> {
        AnalyzerStore::try_rust_resolution_write_epoch_for_workspace(self, workspace_id)
    }
    fn rust_derivation_override_generation(&self) -> u64 {
        super::rust_crates::derivation_identity_override_generation()
    }
    fn try_building_candidate_fence_id(&self, workspace_id: &WorkspaceId) -> Option<String> {
        AnalyzerStore::try_building_candidate_fence_id(self, workspace_id)
    }
    fn current_candidate_fence_id(&self, workspace_id: &WorkspaceId) -> Option<String> {
        super::candidate_isolation::current_candidate_read_owner()
            .filter(|owner| owner.workspace == *workspace_id)
            .map(|owner| owner.fence_id.clone())
    }
    fn candidate_context_is_reversible(&self, snapshot: &WorkspaceSnapshotId) -> Result<bool> {
        AnalyzerStore::candidate_context_is_reversible(self, snapshot)
    }
    fn prepare_candidate_context(
        &self,
        workspace_id: &WorkspaceId,
        work: Box<dyn FnOnce() -> Result<()> + Send>,
    ) -> Result<()> {
        AnalyzerStore::prepare_candidate_context(self, workspace_id, work)
    }
    fn run_candidate_context_preparations(&self, workspace_id: &WorkspaceId) -> Result<()> {
        AnalyzerStore::run_candidate_context_preparations(self, workspace_id)
    }
    fn after_candidate_commit(
        &self,
        workspace_id: &WorkspaceId,
        work: Box<dyn FnOnce() + Send + Sync>,
    ) {
        AnalyzerStore::after_candidate_commit(self, workspace_id, work)
    }
    fn initialize_candidate_build_epochs(
        &self,
        sources: &[(String, String)],
        resolution: &str,
        semantic_ir: Option<&str>,
    ) -> Result<HashMap<String, GenerationId>> {
        AnalyzerStore::initialize_candidate_build_epochs(self, sources, resolution, semantic_ir)
    }
    fn require_matching_build_epochs(
        &self,
        sources: &[(String, String)],
        resolution: &str,
        semantic_ir: Option<&str>,
    ) -> Result<HashMap<String, GenerationId>> {
        AnalyzerStore::require_matching_build_epochs(self, sources, resolution, semantic_ir)
    }
    fn workspace_snapshots_for_build(
        &self,
        workspace_id: &WorkspaceId,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
    ) -> Result<WorkspaceSnapshots> {
        AnalyzerStore::workspace_snapshots_for_build(self, workspace_id, langs, generations)
    }
    fn listing_fence(&self, inputs: &[ListingFenceInput<'_>]) -> Result<ListingFenceAnswer> {
        AnalyzerStore::listing_fence(self, inputs)
    }
    fn rust_candidate_context_unchanged(
        &self,
        snapshot: &WorkspaceSnapshotId,
        changed_paths: &[String],
        probe: brokk_bifrost_store_api::rust_crates::NonRsModuleProbe<'_>,
    ) -> Result<bool> {
        AnalyzerStore::rust_candidate_context_unchanged(self, snapshot, changed_paths, probe)
    }
    fn carry_rust_sources_for_candidate_context(
        &self,
        snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
    ) -> Result<WorkspaceSnapshotId> {
        AnalyzerStore::carry_rust_sources_for_candidate_context(self, snapshot, incarnation)
    }
}
const _: fn(&AnalyzerStore) -> &dyn StoreLifecycleApi = |s| s;

impl StoreBlobApi for AnalyzerStore {
    fn structural_recovered_blob_inventory(
        &self,
        entries: &[BlobKey],
        generations: &HashMap<String, GenerationId>,
        cancellation: &CancellationToken,
    ) -> Result<brokk_bifrost_store_api::structural_vocabulary::StructuralRecoveredBlobInventory>
    {
        AnalyzerStore::structural_recovered_blob_inventory(self, entries, generations, cancellation)
    }
    fn malformed_blobs_with_words(
        &self,
        snapshots: &WorkspaceSnapshots,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        words: &[&str],
        cancellation: &CancellationToken,
    ) -> Result<Vec<BlobKey>> {
        AnalyzerStore::malformed_blobs_with_words(
            self,
            snapshots,
            langs,
            generations,
            words,
            cancellation,
        )
    }
    fn malformed_blobs(
        &self,
        snapshots: &WorkspaceSnapshots,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        cancellation: &CancellationToken,
    ) -> Result<Vec<BlobKey>> {
        AnalyzerStore::malformed_blobs(self, snapshots, langs, generations, cancellation)
    }
    fn malformed_blob_vocabulary(
        &self,
        snapshots: &WorkspaceSnapshots,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        cancellation: &CancellationToken,
    ) -> Result<Vec<(BlobKey, Vec<Box<str>>)>> {
        AnalyzerStore::malformed_blob_vocabulary(self, snapshots, langs, generations, cancellation)
    }
    fn contains_blob(&self, key: &BlobKey) -> Result<bool> {
        AnalyzerStore::contains_blob(self, key)
    }
    fn contains_parsed_blob_at_generation(
        &self,
        key: &BlobKey,
        generation: GenerationId,
    ) -> Result<bool> {
        AnalyzerStore::contains_parsed_blob_at_generation(self, key, generation)
    }
    fn parsed_blob_keys_at_generations(
        &self,
        entries: &[BlobKey],
        generations: &HashMap<String, GenerationId>,
    ) -> Result<HashSet<BlobKey>> {
        AnalyzerStore::parsed_blob_keys_at_generations(self, entries, generations)
    }
    fn ensure_language_epoch_values(
        &self,
        entries: &[(String, String)],
    ) -> Result<HashMap<String, GenerationId>> {
        AnalyzerStore::ensure_language_epoch_values(self, entries)
    }

    fn blobs_with_structured_imports_by_keys(
        &self,
        entries: &[BlobKey],
        generations: &HashMap<String, GenerationId>,
    ) -> Result<HashSet<BlobKey>> {
        AnalyzerStore::blobs_with_structured_imports_by_keys(self, entries, generations)
    }
    fn blobs_with_rust_facts(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        oids: &[Oid],
    ) -> Result<HashSet<Oid>> {
        AnalyzerStore::blobs_with_rust_facts(self, key, generation, oids)
    }
}
const _: fn(&AnalyzerStore) -> &dyn StoreBlobApi = |s| s;

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
impl StoreImportGraphApi for AnalyzerStore {
    fn advance_workspace_import_graph_identity(
        &self,
        workspace_id: &WorkspaceId,
        content_identity: &[u8; 32],
        resolver_identity: &[u8; 32],
        plan: &WorkspaceImportGraphRefreshPlan,
        sources: &[WorkspaceImportGraphSource],
    ) -> Result<bool> {
        AnalyzerStore::advance_workspace_import_graph_identity(
            self,
            workspace_id,
            content_identity,
            resolver_identity,
            plan,
            sources,
        )
    }
    fn plan_workspace_import_graph_refresh(
        &self,
        workspace_id: &WorkspaceId,
        content_identity: &[u8; 32],
        resolver_identity: &[u8; 32],
        sources: &[WorkspaceImportGraphSource],
    ) -> Result<WorkspaceImportGraphRefreshPlan> {
        AnalyzerStore::plan_workspace_import_graph_refresh(
            self,
            workspace_id,
            content_identity,
            resolver_identity,
            sources,
        )
    }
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
    ) -> Result<bool> {
        AnalyzerStore::publish_workspace_import_graph_refresh(
            self,
            workspace_id,
            content_identity,
            resolver_identity,
            plan,
            source_count,
            changed_sources,
            edges,
            dependencies,
        )
    }
    fn read_dynamic_import_sources(
        &self,
        snapshots: &WorkspaceSnapshots,
        seed_paths: Option<&[(String, String)]>,
    ) -> Result<Vec<(String, String)>> {
        AnalyzerStore::read_dynamic_import_sources(self, snapshots, seed_paths)
    }
    fn read_workspace_import_graph(
        &self,
        workspace_id: &WorkspaceId,
        content_identity: &[u8; 32],
        config_debug: &str,
        languages: &[String],
        direction: WorkspaceImportDirection,
        paths: &[String],
        edge_limit: usize,
    ) -> Result<Option<WorkspaceImportGraphRead>> {
        AnalyzerStore::read_workspace_import_graph(
            self,
            workspace_id,
            content_identity,
            config_debug,
            languages,
            direction,
            paths,
            edge_limit,
        )
    }
    fn read_workspace_reverse_import_edges(
        &self,
        workspace_id: &WorkspaceId,
        content_identity: &[u8; 32],
        config_debug: &str,
        languages: &[String],
        paths: &[String],
        edge_limit: usize,
    ) -> Result<Option<WorkspaceImportGraphRead>> {
        AnalyzerStore::read_workspace_reverse_import_edges(
            self,
            workspace_id,
            content_identity,
            config_debug,
            languages,
            paths,
            edge_limit,
        )
    }
    fn workspace_import_graph_base(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Option<([u8; 32], [u8; 32])>> {
        AnalyzerStore::workspace_import_graph_base(self, workspace_id)
    }
    fn workspace_import_resolver_identity(
        &self,
        config_debug: String,
        languages: &[String],
    ) -> Result<[u8; 32]> {
        AnalyzerStore::workspace_import_resolver_identity(self, config_debug, languages)
    }
}
const _: fn(&AnalyzerStore) -> &dyn StoreImportGraphApi = |s| s;

#[allow(clippy::type_complexity)]
impl StoreSemanticIrApi for AnalyzerStore {
    fn ensure_semantic_ir_producer_epoch(
        &self,
        storage_language: &str,
        producer_epoch: &str,
    ) -> Result<bool> {
        AnalyzerStore::ensure_semantic_ir_producer_epoch(self, storage_language, producer_epoch)
    }
    fn read_call_control_coverage(
        &self,
        key: &BlobKey,
        content: ContentIdentity,
        procedure: ProcedureId,
    ) -> Result<StoredFootprintCoverage> {
        AnalyzerStore::read_call_control_coverage(self, key, content, procedure)
    }
    fn read_footprint_coverage_with_observation(
        &self,
        key: &BlobKey,
        content: ContentIdentity,
        procedure: ProcedureId,
    ) -> Result<(SemanticIrHeadObservation, Option<StoredFootprintCoverage>)> {
        AnalyzerStore::read_footprint_coverage_with_observation(self, key, content, procedure)
    }
    fn read_partial_flows_with_observation(
        &self,
        key: &BlobKey,
        scope: &SemanticIrMountScope,
        procedure: ProcedureId,
    ) -> Result<(SemanticIrHeadObservation, Option<ProcedurePartialFlows>)> {
        AnalyzerStore::read_partial_flows_with_observation(self, key, scope, procedure)
    }
    fn read_semantic_ir_procedure_with_observation(
        &self,
        key: &BlobKey,
        scope: &SemanticIrMountScope,
        procedure: ProcedureId,
    ) -> Result<(SemanticIrHeadObservation, Option<ProcedureSemanticsParts>)> {
        AnalyzerStore::read_semantic_ir_procedure_with_observation(self, key, scope, procedure)
    }
    fn read_semantic_ir_with_observed_scope(
        &self,
        key: &BlobKey,
        fields: &SemanticIrMountFields,
    ) -> Result<(
        SemanticIrHeadObservation,
        Option<Vec<ProcedureSemanticsParts>>,
    )> {
        AnalyzerStore::read_semantic_ir_with_observed_scope(self, key, fields)
    }
    fn read_semantic_ir_with_peak(
        &self,
        key: &BlobKey,
        fields: &SemanticIrMountFields,
    ) -> Result<(
        SemanticIrHeadObservation,
        Option<(Vec<ProcedureSemanticsParts>, u64)>,
    )> {
        AnalyzerStore::read_semantic_ir_with_peak(self, key, fields)
    }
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
    ) -> Result<(
        SemanticIrHeadObservation,
        Option<brokk_bifrost_store_api::semantic_ir::AdmittedSemanticIrRows>,
    )> {
        AnalyzerStore::read_semantic_ir_with_peak_admitted(self, key, fields, admit)
    }
    fn semantic_ir_candidate_macro_alternate(
        &self,
        key: &BlobKey,
        scope: &SemanticIrMountScope,
        resident_base: Option<StableDigest>,
    ) -> Result<(SemanticIrHeadObservation, Option<GuardedBaseRead>)> {
        AnalyzerStore::semantic_ir_candidate_macro_alternate(self, key, scope, resident_base)
    }
    fn semantic_ir_candidate_macro_presence(
        &self,
        key: &BlobKey,
        procedure: ProcedureId,
    ) -> Result<(SemanticIrHeadObservation, Option<bool>)> {
        AnalyzerStore::semantic_ir_candidate_macro_presence(self, key, procedure)
    }
    fn semantic_ir_head_observation(&self, key: &BlobKey) -> Result<SemanticIrHeadObservation> {
        AnalyzerStore::semantic_ir_head_observation(self, key)
    }
}
const _: fn(&AnalyzerStore) -> &dyn StoreSemanticIrApi = |s| s;

impl PolicyUnitStoreApi for AnalyzerStore {
    fn attest_policy_units(&self, attestations: Vec<PolicyUnitAttestation>) -> Result<usize> {
        AnalyzerStore::attest_policy_units(self, attestations)
    }
    fn policy_evaluation_for_key(
        &self,
        key: &PolicyEvaluationRowKey,
        hint_digest: &[u8; 32],
    ) -> Result<Option<LoadedPolicyEvaluation>> {
        AnalyzerStore::policy_evaluation_for_key(self, key, hint_digest)
    }
    fn policy_units_for_keys_with_limits(
        &self,
        keys: &[PolicyUnitRowKey],
        max_peak: Option<usize>,
        max_batch_bytes: Option<usize>,
    ) -> Result<(Vec<Option<PolicyUnitRow>>, bool)> {
        AnalyzerStore::policy_units_for_keys_with_limits(self, keys, max_peak, max_batch_bytes)
    }
    fn publish_policy_evaluation(
        &self,
        evaluation: brokk_bifrost_core::analyzer::reuse_verdict::Admitted<PolicyEvaluationRow>,
    ) -> Result<bool> {
        AnalyzerStore::publish_policy_evaluation(self, evaluation)
    }
    fn publish_policy_units(&self, units: Vec<PolicyUnitRow>) -> Result<usize> {
        AnalyzerStore::publish_policy_units(self, units)
    }
}
const _: fn(&AnalyzerStore) -> &dyn PolicyUnitStoreApi = |s| s;

use brokk_bifrost_semantic::analyzer::semantic::service::SemanticAdapterIdentity;
/// Stateless access to store derivation identities.
#[doc(hidden)]
pub struct StoreIdentitiesImpl;
impl StoreIdentities for StoreIdentitiesImpl {
    fn csharp_trial_bundle_epoch(&self) -> &'static str {
        resolution::csharp_trial_bundle_epoch()
    }
    fn structural_format_identity(
        &self,
        language: Language,
    ) -> brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity {
        brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(language)
    }
    fn resolution_bundle_epoch(&self, language: Language) -> &'static str {
        resolution::resolution_bundle_epoch(language)
    }
    fn semantic_ir_producer_epoch(
        &self,
        language: Language,
        identity: &SemanticAdapterIdentity,
    ) -> String {
        semantic_ir::semantic_ir_producer_epoch(language, identity)
    }
    fn rust_unit_summary_derivation_identity(&self) -> [u8; 32] {
        rust_unit_summaries::rust_unit_summary_derivation_identity()
    }
    fn rust_source_listing_derivation_identity(&self) -> [u8; 32] {
        rust_source_listing_derivation_identity()
    }
}
const _: fn(&StoreIdentitiesImpl) -> &dyn StoreIdentities = |s| s;

pub(super) const SELECTED_CONFIGURATION_INPUT_PATHS_SQL: &str = "SELECT rel_path, file_present FROM workspace_file_versions INDEXED BY idx_workspace_file_versions_snapshot_kind WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3 AND input_kind = 'configuration' AND valid_from <= ?4 AND (valid_until IS NULL OR ?4 < valid_until) ORDER BY rel_path";

impl brokk_bifrost_resolution::store_api::AnalyzerStoreApi for AnalyzerStore {
    fn selected_failure_counter(
        &self,
    ) -> &brokk_bifrost_core::analyzer::configuration::SelectedFailureCounter {
        &self.selected_failure_counter
    }

    fn source_withdrawal_epoch(&self) -> u64 {
        AnalyzerStore::source_withdrawal_epoch(self)
    }

    fn selected_configuration_input_paths(
        &self,
        snapshot: &WorkspaceSnapshotId,
        cancellation: &CancellationToken,
    ) -> Result<Vec<(String, Option<bool>)>> {
        let result = (|| {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("selected configuration path read"));
            }
            let mut conn = self.revision_read(&WorkspaceSnapshots::from_iter([(
                snapshot.lang.clone(),
                snapshot.clone(),
            )]))?;
            conn.with_read_transaction(|conn| {
                let mut statement = conn.prepare_cached(SELECTED_CONFIGURATION_INPUT_PATHS_SQL)?;
                let rows = statement.query_map(
                    params![
                        snapshot.workspace_id.as_str(),
                        snapshot.lang,
                        snapshot.generation.0,
                        snapshot.revision
                    ],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                let mut result = Vec::new();
                for row in rows {
                    if cancellation.is_cancelled() {
                        return Err(StoreError::cancelled("selected configuration path read"));
                    }
                    result.push(row?);
                }
                Ok(result)
            })
        })();
        result.inspect_err(|error: &StoreError| {
            if !error.is_cancelled() {
                self.selected_failure_counter.bump();
            }
        })
    }
    fn selected_configuration_inputs_at_paths(
        &self,
        snapshot: &WorkspaceSnapshotId,
        paths: &[String],
        cancellation: &CancellationToken,
    ) -> Result<Vec<PinnedWorkspaceInputRow>> {
        let result = (|| {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled(
                    "selected configuration presence read",
                ));
            }
            let paths = serde_json::to_string(paths).map_err(|e| StoreError::new(e.to_string()))?;
            let conn = self.checkout_read_conn()?;
            let mut statement = conn.prepare_cached(concat!(
            pinned_workspace_inputs_sql!(),
            " AND input_kind='configuration' AND rel_path IN (SELECT value FROM json_each(?5)) ORDER BY input_kind, rel_path"
        ))?;
            let rows = statement.query_map(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.lang,
                    snapshot.generation.0,
                    snapshot.revision,
                    paths
                ],
                |row| {
                    Ok((
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<bool>>(3)?,
                    ))
                },
            )?;
            let mut result = Vec::new();
            for row in rows {
                if cancellation.is_cancelled() {
                    return Err(StoreError::cancelled(
                        "selected configuration presence read",
                    ));
                }
                let (rel_path, oid, file_present) = row?;
                result.push(PinnedWorkspaceInputRow {
                    input_kind: PinnedWorkspaceInputKind::Configuration,
                    rel_path,
                    blob_oid: git2::Oid::from_str(&oid)?,
                    file_present,
                });
            }
            Ok(result)
        })();
        result.inspect_err(|error: &StoreError| {
            if !error.is_cancelled() {
                self.selected_failure_counter.bump();
            }
        })
    }
    fn selected_unavailable_configuration_inputs(
        &self,
        snapshot: &WorkspaceSnapshotId,
        cancellation: &CancellationToken,
    ) -> Result<Vec<brokk_bifrost_resolution::workspace_inputs::UnavailableConfigurationInput>>
    {
        if !super::workspace_inputs::tracks_unavailable_configuration(&snapshot.lang) {
            return Ok(Vec::new());
        }
        let result = (|| {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled(
                    "selected unavailable configuration read",
                ));
            }
            let mut conn = self.revision_read(&WorkspaceSnapshots::from_iter([(
                snapshot.lang.clone(),
                snapshot.clone(),
            )]))?;
            conn.with_read_transaction(|conn| {
                super::workspace_inputs::read_selected_unavailable_configuration(conn, snapshot)
            })
        })();
        result.inspect_err(|error: &StoreError| {
            if !error.is_cancelled() {
                self.selected_failure_counter.bump();
            }
        })
    }
    fn selected_unavailable_configuration_input_at_path(
        &self,
        snapshot: &WorkspaceSnapshotId,
        rel_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<brokk_bifrost_resolution::workspace_inputs::UnavailableConfigurationCause>>
    {
        if !super::workspace_inputs::tracks_unavailable_configuration(&snapshot.lang) {
            return Ok(None);
        }
        let result = (|| {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled(
                    "selected unavailable configuration path read",
                ));
            }
            let mut conn = self.revision_read(&WorkspaceSnapshots::from_iter([(
                snapshot.lang.clone(),
                snapshot.clone(),
            )]))?;
            conn.with_read_transaction(|conn| {
                super::workspace_inputs::read_selected_unavailable_configuration_for_path(
                    conn, snapshot, rel_path,
                )
            })
        })();
        result.inspect_err(|error: &StoreError| {
            if !error.is_cancelled() {
                self.selected_failure_counter.bump();
            }
        })
    }
    fn selected_configuration_source_or_unavailable(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<brokk_bifrost_resolution::workspace_inputs::SelectedConfigurationLookup<Vec<u8>>>
    {
        AnalyzerStore::selected_configuration_source_or_unavailable(self, snapshot, relative_path)
    }
    fn selected_configuration_source_length_or_unavailable(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<brokk_bifrost_resolution::workspace_inputs::SelectedConfigurationLookup<u64>> {
        AnalyzerStore::selected_configuration_source_length_or_unavailable(
            self,
            snapshot,
            relative_path,
        )
    }
    fn selected_configuration_source_bounded_or_unavailable(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
        max_bytes: usize,
    ) -> Result<brokk_bifrost_resolution::workspace_inputs::SelectedConfigurationBoundedRead> {
        AnalyzerStore::selected_configuration_source_bounded_or_unavailable(
            self,
            snapshot,
            relative_path,
            max_bytes,
        )
    }
    fn tracks_unavailable_configuration(&self, lang: &str) -> bool {
        super::workspace_inputs::tracks_unavailable_configuration(lang)
    }
    fn selected_unavailable_configuration_map(
        &self,
        snapshot: &WorkspaceSnapshotId,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<
        Option<
            brokk_bifrost_core::hash::HashMap<
                String,
                brokk_bifrost_resolution::workspace_inputs::UnavailableConfigurationCause,
            >,
        >,
    > {
        AnalyzerStore::selected_unavailable_configuration_map(self, snapshot, cancellation)
    }
    fn selected_configuration_source_for_revision(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<Vec<u8>>> {
        AnalyzerStore::selected_configuration_source_for_revision(self, snapshot, relative_path)
    }
    fn selected_configuration_source_length_for_revision(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<u64>> {
        AnalyzerStore::selected_configuration_source_length_for_revision(
            self,
            snapshot,
            relative_path,
        )
    }
    fn selected_configuration_source_bounded_for_revision(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
        max_bytes: usize,
    ) -> Result<brokk_bifrost_resolution::workspace_inputs::SelectedConfigurationBoundedRead> {
        AnalyzerStore::selected_configuration_source_bounded_for_revision(
            self,
            snapshot,
            relative_path,
            max_bytes,
        )
    }
    fn selected_placements(
        &self,
        snapshot: &WorkspaceSnapshotId,
        paths: &[String],
        cancellation: &CancellationToken,
    ) -> Result<Vec<brokk_bifrost_resolution::store_api::SelectedPlacement>> {
        source_facts::check_cancelled(cancellation)?;
        let paths =
            serde_json::to_string(paths).map_err(|error| StoreError::new(error.to_string()))?;
        let conn = self.checkout_read_conn()?;
        let mut stmt = conn.prepare_cached(
            "SELECT v.lang, v.rel_path, v.blob_oid, COALESCE(v.decision_digest, x''), v.decision_digest IS NOT NULL
             FROM workspace_file_versions v
             WHERE v.workspace_id=?1 AND v.lang=?2 AND v.generation=?3 AND v.input_kind='source'
               AND v.valid_from<=?4 AND (v.valid_until IS NULL OR ?4<v.valid_until)
               AND v.rel_path IN (SELECT value FROM json_each(?5)) ORDER BY v.lang, v.rel_path",
        )?;
        let rows = stmt.query_map(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.lang,
                snapshot.generation.0,
                snapshot.revision,
                paths
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, brokk_bifrost_core::gitblob::ParseVariant>(3)?,
                    row.get::<_, bool>(4)?,
                ))
            },
        )?;
        let mut placements = Vec::new();
        for row in rows {
            source_facts::check_cancelled(cancellation)?;
            let (storage_language, rel_path, oid, parse_variant, has_decision) = row?;
            if Language::from_config_label(&storage_language)
                .is_some_and(Language::uses_configured_parse_variants)
                && !has_decision
            {
                return Err(StoreError::corrupt(format!(
                    "missing configured parse decision for {storage_language} source {rel_path}"
                )));
            }
            placements.push(brokk_bifrost_resolution::store_api::SelectedPlacement {
                storage_language,
                rel_path,
                blob_oid: git2::Oid::from_str(&oid)?,
                parse_variant,
            });
        }
        Ok(placements)
    }
    fn workspace_index_counts(
        &self,
        snapshots: &WorkspaceSnapshots,
    ) -> Result<Vec<brokk_bifrost_resolution::store_api::IndexedLanguageCounts>> {
        AnalyzerStore::workspace_index_counts(self, snapshots)
    }

    fn publish_selected_parsed_content(
        &self,
        owner: &WorkspaceSnapshotId,
        path: &str,
        prepared: PreparedParsedBlob,
        cancellation: &CancellationToken,
    ) -> Result<brokk_bifrost_resolution::operation::publication::ResolutionContentPublicationOutcome>
    {
        AnalyzerStore::publish_selected_parsed_content(self, owner, path, prepared, cancellation)
    }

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
        input: brokk_bifrost_resolution::workspace_inputs::WorkspaceConfigurationInput,
        rust_listing: Option<&brokk_bifrost_store_api::workspace_inputs::RustListingInput>,
    ) -> brokk_bifrost_store_api::error::Result<(
        brokk_bifrost_store_api::snapshot::WorkspaceSnapshots,
        brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest,
    )> {
        AnalyzerStore::replace_configuration_input(
            self,
            workspace_id,
            base_snapshots,
            base_incarnations,
            storage_langs,
            generations,
            input,
            rust_listing,
        )
    }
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
        input: brokk_bifrost_resolution::workspace_inputs::WorkspaceConfigurationInput,
        rust_listing: Option<&brokk_bifrost_store_api::workspace_inputs::RustListingInput>,
        acquired: Option<&brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView>,
    ) -> brokk_bifrost_store_api::error::Result<(
        brokk_bifrost_store_api::snapshot::WorkspaceSnapshots,
        brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest,
    )> {
        AnalyzerStore::replace_configuration_input_with_acquired(
            self,
            workspace_id,
            base_snapshots,
            base_incarnations,
            storage_langs,
            generations,
            input,
            rust_listing,
            acquired,
        )
    }
    fn as_store_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn wait_for_active_candidate_fence(&self, cancellation: &CancellationToken) -> bool {
        AnalyzerStore::wait_for_active_candidate_fence(self, cancellation)
    }
    #[doc(hidden)]
    fn publication_stamp(&self) -> Option<(u64, i64)> {
        AnalyzerStore::publication_stamp(self)
    }
    fn with_rust_readiness_snapshot(
        &self,
        snapshot: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
        action: &mut dyn FnMut(
            &mut dyn brokk_bifrost_resolution::store_api::RustReadinessSnapshot,
        ) -> Result<bool>,
    ) -> Result<bool> {
        AnalyzerStore::with_rust_readiness_snapshot(self, snapshot, cancellation, action)
    }
    fn rust_pending_paths_readiness(
        &self,
        snapshot: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
        paths: &[String],
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<bool> {
        AnalyzerStore::rust_pending_paths_readiness(self, snapshot, paths, cancellation)
    }
    fn rust_pending_paths_force_reconcile(&self, paths: &[String]) -> bool {
        AnalyzerStore::rust_pending_paths_force_reconcile(self, paths)
    }
    fn witness_data_version(&self) -> Option<(u64, i64)> {
        AnalyzerStore::witness_data_version(self)
    }
    fn wait_for_rust_resolution_idle(
        &self,
        workspace: &brokk_bifrost_store_api::snapshot::WorkspaceId,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Option<u64> {
        AnalyzerStore::wait_for_rust_resolution_idle(self, workspace, cancellation)
    }
    fn rust_snapshot_is_non_head(
        &self,
        snapshot: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
    ) -> Result<Option<bool>> {
        AnalyzerStore::rust_snapshot_is_non_head(self, snapshot)
    }
    fn local_write_epoch(&self) -> u64 {
        AnalyzerStore::local_write_epoch(self)
    }

    fn wait_for_idle_writer(
        &self,
        workspace: &brokk_bifrost_store_api::snapshot::WorkspaceId,
        expected: u64,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> bool {
        AnalyzerStore::wait_for_idle_writer(self, workspace, expected, cancellation)
    }
    fn publication_commit_witness(
        &self,
    ) -> Option<brokk_bifrost_resolution::store_api::PublicationCommitWitness> {
        AnalyzerStore::publication_commit_witness(self)
    }

    fn ensure_resolution_producer_epoch_value(
        &self,
        storage_language: &str,
        semantic_language: Language,
        producer_epoch: &'static str,
    ) -> Result<bool> {
        AnalyzerStore::ensure_resolution_producer_epoch_value(
            self,
            storage_language,
            semantic_language,
            producer_epoch,
        )
    }

    fn prepare_parsed_blob_payload(
        &self,
        syntax: &PreparedSyntaxTree,
        key: &BlobKey,
        generations: &HashMap<String, GenerationId>,
        adapter: &dyn StoreLanguageAdapter,
        state: Arc<FileState>,
        required_existing_additional_storage_languages: &[String],
        cancellation: &CancellationToken,
    ) -> Result<PreparedParsedBlobPreparation> {
        prepared_api::prepare_parsed_blob_at_generations(
            syntax,
            key,
            generations,
            adapter,
            state,
            required_existing_additional_storage_languages,
            cancellation,
        )
    }
    fn prepare_canonical_source_blob_rows(
        &self,
        syntax: &PreparedSyntaxTree,
        key: &BlobKey,
        generations: &HashMap<String, GenerationId>,
        adapter: &dyn StoreLanguageAdapter,
        state: Arc<FileState>,
        required_existing_additional_storage_languages: &[String],
        cancellation: &CancellationToken,
    ) -> Result<PreparedParsedBlobPreparation> {
        AnalyzerStore::prepare_canonical_source_blob_rows(
            self,
            syntax,
            key,
            generations,
            adapter,
            state,
            required_existing_additional_storage_languages,
            cancellation,
        )
    }
    fn persist_prepared_blobs(
        &self,
        prepared: Vec<PreparedParsedBlob>,
        limits: PersistBatchTargets,
    ) -> Result<(
        Vec<PersistPreparedOutcome<PreparedParsedBlob>>,
        PersistBatchStats,
    )> {
        AnalyzerStore::persist_prepared_blobs(self, prepared, limits)
    }
    fn persist_prepared_blobs_with_cancellation(
        &self,
        prepared: Vec<PreparedParsedBlob>,
        cancellation: &CancellationToken,
        limits: PersistBatchTargets,
    ) -> Result<(
        Vec<PersistPreparedOutcome<PreparedParsedBlob>>,
        PersistBatchStats,
    )> {
        AnalyzerStore::persist_prepared_blobs_with_cancellation(
            self,
            prepared,
            cancellation,
            limits,
        )
    }
    fn ensure_prepared_resolution_epochs(&self, prepared: &[PreparedParsedBlob]) -> Result<()> {
        AnalyzerStore::ensure_prepared_resolution_epochs(self, prepared)
    }
    fn repair_prepared_blob(&self, prepared: PreparedParsedBlob) -> Result<()> {
        AnalyzerStore::repair_prepared_blob(self, prepared)
    }
    fn persist_prepared_analysis_publications_with_cancellation(
        &self,
        prepared: Vec<PreparedAnalysisPublication>,
        cancellation: &CancellationToken,
        limits: PersistBatchTargets,
    ) -> Result<(
        Vec<PersistPreparedOutcome<PreparedAnalysisPublication>>,
        PersistBatchStats,
    )> {
        AnalyzerStore::persist_prepared_analysis_publications_with_cancellation(
            self,
            prepared,
            cancellation,
            limits,
        )
    }
    fn missing_source_publication_blob_keys_at_generations(
        &self,
        requests: &[CompleteAnalysisBlobRequest],
        generations: &HashMap<String, GenerationId>,
        semantic_language: Language,
    ) -> Result<Vec<MissingCompleteAnalysisBlob>> {
        AnalyzerStore::missing_source_publication_blob_keys_at_generations(
            self,
            requests,
            generations,
            semantic_language,
        )
    }
    fn missing_resolution_publication_blob_keys_at_generations(
        &self,
        requests: &[CompleteAnalysisBlobRequest],
        generations: &HashMap<String, GenerationId>,
        semantic_language: Language,
        resolution_epoch: &str,
    ) -> Result<Vec<BlobKey>> {
        AnalyzerStore::missing_resolution_publication_blob_keys_at_generations(
            self,
            requests,
            generations,
            semantic_language,
            resolution_epoch,
        )
    }
    fn missing_admitted_resolution_publication_blob_keys_at_generations(
        &self,
        requests: &[CompleteAnalysisBlobRequest],
        generations: &HashMap<String, GenerationId>,
        semantic_language: Language,
        resolution_epoch: &str,
    ) -> Result<Vec<BlobKey>> {
        AnalyzerStore::missing_admitted_resolution_publication_blob_keys_at_generations(
            self,
            requests,
            generations,
            semantic_language,
            resolution_epoch,
        )
    }
    fn missing_published_complete_analysis_blob_keys_at_generations(
        &self,
        requests: &[CompleteAnalysisBlobRequest],
        generations: &brokk_bifrost_core::hash::HashMap<String, GenerationId>,
        semantic_language: brokk_bifrost_core::analyzer::Language,
    ) -> brokk_bifrost_store_api::error::Result<Vec<MissingCompleteAnalysisBlob>> {
        AnalyzerStore::missing_published_complete_analysis_blob_keys_at_generations(
            self,
            requests,
            generations,
            semantic_language,
        )
    }
    fn missing_published_complete_analysis_blob_keys_at_generations_for_epoch(
        &self,
        requests: &[CompleteAnalysisBlobRequest],
        generations: &brokk_bifrost_core::hash::HashMap<String, GenerationId>,
        semantic_language: brokk_bifrost_core::analyzer::Language,
        resolution_epoch: &'static str,
    ) -> brokk_bifrost_store_api::error::Result<Vec<MissingCompleteAnalysisBlob>> {
        AnalyzerStore::missing_published_complete_analysis_blob_keys_at_generations_for_epoch(
            self,
            requests,
            generations,
            semantic_language,
            resolution_epoch,
        )
    }

    fn missing_semantic_ir_publication_blob_keys_at_generation(
        &self,
        requests: &[CompleteAnalysisBlobRequest],
        generations: &brokk_bifrost_core::hash::HashMap<String, GenerationId>,
        language: Language,
        semantic_ir_producer_epoch: &str,
    ) -> Result<Vec<brokk_bifrost_core::gitblob::BlobKey>> {
        AnalyzerStore::missing_semantic_ir_publication_blob_keys_at_generation(
            self,
            requests,
            generations,
            language,
            semantic_ir_producer_epoch,
        )
    }

    fn source_publications(
        &self,
        keys: &[brokk_bifrost_core::gitblob::BlobKey],
    ) -> Result<
        Vec<(
            brokk_bifrost_core::gitblob::BlobKey,
            brokk_bifrost_resolution::store_api::SourcePublicationWitness,
        )>,
    > {
        AnalyzerStore::source_publications(self, keys)
    }

    fn module_member_mutation_facts(
        &self,
        keys: &[brokk_bifrost_resolution::store_api::ModuleMutationKey],
    ) -> Result<(
        usize,
        Vec<(
            brokk_bifrost_resolution::store_api::ModuleMutationKey,
            String,
        )>,
    )> {
        AnalyzerStore::module_member_mutation_facts(self, keys)
    }

    fn module_member_mutation_fact_keys(
        &self,
        keys: &[brokk_bifrost_resolution::store_api::ModuleMutationKey],
    ) -> Result<Vec<brokk_bifrost_resolution::store_api::ModuleMutationKey>> {
        AnalyzerStore::module_member_mutation_fact_keys(self, keys)
    }

    fn publish_module_member_mutation_facts(
        &self,
        facts: Vec<(
            brokk_bifrost_resolution::store_api::SourcePublicationWitness,
            brokk_bifrost_core::analyzer::model::LanguageDialect,
            String,
        )>,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        AnalyzerStore::publish_module_member_mutation_facts(self, facts, cancellation)
    }

    fn missing_admitted_semantic_ir_publication_blob_keys_at_generation(
        &self,
        requests: &[CompleteAnalysisBlobRequest],
        generations: &brokk_bifrost_core::hash::HashMap<String, GenerationId>,
        language: Language,
        semantic_ir_producer_epoch: &str,
    ) -> Result<Vec<brokk_bifrost_core::gitblob::BlobKey>> {
        AnalyzerStore::missing_admitted_semantic_ir_publication_blob_keys_at_generation(
            self,
            requests,
            generations,
            language,
            semantic_ir_producer_epoch,
        )
    }

    fn prepare_resolution_bundle_rows(
        &self,
        syntax: &PreparedSyntaxTree,
        key: &BlobKey,
        adapter: &dyn StoreLanguageAdapter,
        state: Arc<FileState>,
        cancellation: &CancellationToken,
    ) -> Result<Option<brokk_bifrost_resolution::store_api::PreparedResolutionRows>> {
        AnalyzerStore::prepare_resolution_bundle_rows(
            self,
            syntax,
            key,
            adapter,
            state,
            cancellation,
        )
    }

    fn publish_prepared_resolutions(
        &self,
        prepared: Vec<(
            SourcePublicationWitness,
            brokk_bifrost_resolution::store_api::PreparedResolutionRows,
        )>,
        cancellation: &CancellationToken,
        limits: PersistBatchTargets,
    ) -> Result<Vec<brokk_bifrost_resolution::store_api::ResolutionPublicationOutcome>> {
        AnalyzerStore::publish_prepared_resolutions(self, prepared, cancellation, limits)
    }

    fn prepare_semantic_ir_for_publication(
        &self,
        lowerer: &dyn brokk_bifrost_semantic::analyzer::semantic::service::ProgramSemanticsLowerer,
        file: &crate::analyzer::model::ProjectFile,
        syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        key: &brokk_bifrost_core::gitblob::BlobKey,
        cancellation: &CancellationToken,
    ) -> Result<Option<brokk_bifrost_resolution::store_api::PreparedSemanticIrRows>> {
        AnalyzerStore::prepare_semantic_ir_for_publication(
            self,
            lowerer,
            file,
            syntax,
            key,
            cancellation,
        )
    }

    fn publish_prepared_semantic_ir(
        &self,
        witness: &brokk_bifrost_resolution::store_api::SourcePublicationWitness,
        prepared: brokk_bifrost_resolution::store_api::PreparedSemanticIrRows,
        cancellation: &CancellationToken,
    ) -> Result<brokk_bifrost_resolution::store_api::SemanticIrPublicationOutcome> {
        AnalyzerStore::publish_prepared_semantic_ir(self, witness, prepared, cancellation)
    }

    fn publish_prepared_semantic_irs(
        &self,
        prepared: Vec<(
            brokk_bifrost_resolution::store_api::SourcePublicationWitness,
            brokk_bifrost_resolution::store_api::PreparedSemanticIrRows,
        )>,
        cancellation: &CancellationToken,
        limits: PersistBatchTargets,
    ) -> Result<Vec<brokk_bifrost_resolution::store_api::SemanticIrPublicationOutcome>> {
        AnalyzerStore::publish_prepared_semantic_irs(self, prepared, cancellation, limits)
    }

    fn preparation_cache(
        &self,
    ) -> &dyn brokk_bifrost_resolution::store_api::ParsedBlobPreparationCache {
        &self.cache_budget
    }
    fn base_epoch_for(&self, language: Language, grammar: &tree_sitter::Language) -> &'static str {
        epoch::base_epoch_for(language, grammar)
    }
}
const _: fn(&AnalyzerStore) -> &dyn brokk_bifrost_resolution::store_api::AnalyzerStoreApi =
    |store| store;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn api_impls_trait_objects_and_identities() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let root: &dyn brokk_bifrost_resolution::store_api::AnalyzerStoreApi = &store;
        assert!(root.is_ephemeral());
        assert!(
            root.missing_published_complete_analysis_blob_keys_at_generations(
                &[],
                &HashMap::default(),
                Language::Rust,
            )
            .unwrap()
            .is_empty()
        );
        assert!(
            root.missing_published_complete_analysis_blob_keys_at_generations_for_epoch(
                &[],
                &HashMap::default(),
                Language::Rust,
                resolution::resolution_bundle_epoch(Language::Rust),
            )
            .unwrap()
            .is_empty()
        );
        assert_eq!(
            StoreIdentitiesImpl.structural_format_identity(Language::Rust),
            brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
                Language::Rust
            )
        );
        let _: &dyn StoreLifecycleApi = root;
        let _: &dyn StoreBlobApi = &store;
        let _: &dyn StoreImportGraphApi = &store;
        let _: &dyn StoreSemanticIrApi = &store;
        let _: &dyn PolicyUnitStoreApi = &store;
        let _: &dyn StoreDeclarationIndexApi = &store;
        let _: &dyn StoreWorkspaceInputsApi = &store;
        let _: &dyn RustStoreApi = &store;
        let _: &dyn GoStoreApi = &store;
        let _: &dyn CSharpStoreApi = &store;
        let _: &dyn JvmStoreApi = &store;
        let _: &dyn ClassSetStoreApi = &store;
        let workspace = WorkspaceId::for_session();
        let snapshots = WorkspaceSnapshots::default();
        let no_langs: [String; 0] = [];
        let no_generations = HashMap::<String, GenerationId>::default();
        let decl: &dyn StoreDeclarationIndexApi = &store;
        assert!(
            !decl
                .workspace_package_exists_for_langs(&no_langs, &no_generations, &snapshots, "p")
                .unwrap()
        );
        let mut polls = 0;
        let rows = decl
            .path_symbol_rows_by_fqn_for_langs_limited_at_snapshots(
                &snapshots,
                &no_langs,
                &no_generations,
                ("a", "a"),
                1,
                &mut || {
                    polls += 1;
                    true
                },
            )
            .unwrap();
        assert!(rows.rows.is_empty());
        let csharp: &dyn CSharpStoreApi = &store;
        assert_eq!(
            csharp
                .csharp_missing_decision_count(&workspace, GenerationId::BOOTSTRAP)
                .unwrap(),
            store
                .csharp_missing_decision_count(&workspace, GenerationId::BOOTSTRAP)
                .unwrap()
        );
        let jvm: &dyn JvmStoreApi = &store;
        assert_eq!(
            jvm.jvm_external_inventory_generation().unwrap(),
            store.jvm_external_inventory_generation().unwrap()
        );
        assert_eq!(
            jvm.jvm_inventory_writable().unwrap(),
            store.jvm_inventory_writable().unwrap()
        );
        let mut visited = 0;
        assert!(
            jvm.visit_jvm_inventory_snapshot(&[], &mut |_| {
                visited += 1;
                Ok(())
            })
            .unwrap()
            .is_empty()
        );
        assert_eq!(visited, 0);
        let rust: &dyn RustStoreApi = &store;
        assert_eq!(
            rust.rust_drop_proof_publication_stamp(),
            store.rust_drop_proof_publication_stamp()
        );
        let ids: &dyn StoreIdentities = &StoreIdentitiesImpl;
        let identity = SemanticAdapterIdentity::for_adapter(
            "rust",
            b"probe",
            b"configuration",
            brokk_bifrost_semantic::analyzer::semantic::DependencyFingerprint::hash_bytes(
                b"dependencies",
            ),
        );
        assert_eq!(
            ids.semantic_ir_producer_epoch(Language::Rust, &identity),
            semantic_ir::semantic_ir_producer_epoch(Language::Rust, &identity)
        );
        assert_eq!(
            ids.resolution_bundle_epoch(Language::Rust),
            resolution::resolution_bundle_epoch(Language::Rust)
        );
        assert_eq!(
            ids.rust_unit_summary_derivation_identity(),
            rust_unit_summaries::rust_unit_summary_derivation_identity()
        );
        assert_eq!(
            ids.rust_source_listing_derivation_identity(),
            rust_source_listing_derivation_identity()
        );
    }

    #[test]
    fn api_impls_pending_candidate_fence_commit_and_discard() {
        let store: Arc<dyn StoreLifecycleApi> = Arc::new(AnalyzerStore::open_ephemeral().unwrap());
        let workspace_id = WorkspaceId::for_root(Path::new("/tmp/s3i2a-fence-test"));
        let published = WorkspaceSnapshots::default();

        let fence = Arc::clone(&store)
            .begin_pending_candidate_fence_boxed(&workspace_id, &published)
            .unwrap();
        fence.commit().unwrap();

        let fence = store
            .begin_pending_candidate_fence_boxed(&workspace_id, &published)
            .unwrap();
        fence.discard().unwrap();
    }
}
