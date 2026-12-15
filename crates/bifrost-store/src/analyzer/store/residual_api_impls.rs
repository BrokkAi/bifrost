//! Concrete forwarding for SQL-free residual analyzer reads.
use super::*;
use brokk_bifrost_core::analyzer::model::ImportInfo;
use brokk_bifrost_core::gitblob::BlobKey;
use brokk_bifrost_resolution::store_residual_api::{
    AnalyzerStoreResidualApi, EvidenceReadRecorder,
};
use brokk_bifrost_semantic_model::analyzer::semantic_model::{
    DependencyEvidenceLocation, DependencyFileEvidence,
};
use std::path::Path;

use brokk_bifrost_core::{
    analyzer::{CodeUnit, ProjectFile, Range},
    hash::HashMap,
};
use brokk_bifrost_store_api::{
    IndexEntryDigest,
    blob_declaration::{ImportFacts, PathSymbolRow},
    file_state::FileState,
    language_adapter::StoreLanguageAdapter,
    snapshot::GenerationId,
};

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
impl AnalyzerStoreResidualApi for AnalyzerStore {
    fn analysis_epochs(&self) -> Result<std::collections::HashMap<String, i64>> {
        AnalyzerStore::analysis_epochs(self)
    }

    fn selected_rust_cargo_configuration(
        &self,
        snapshot: &WorkspaceSnapshotId,
        recorder: &dyn EvidenceReadRecorder,
    ) -> Result<brokk_bifrost_rust::cargo_config::RustCargoConfiguration> {
        AnalyzerStore::selected_rust_cargo_configuration(self, snapshot, recorder)
    }
    fn rust_declaration_properties(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        adapter: &dyn StoreLanguageAdapter,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<
        Option<
            Vec<(
                CodeUnit,
                brokk_bifrost_core::analyzer::rust_facts::RustDeclarationPropertyFact,
            )>,
        >,
    > {
        AnalyzerStore::rust_declaration_properties(self, key, generation, adapter, file, keep_going)
    }
    fn place_rust_declaration(
        &self,
        adapter: &dyn StoreLanguageAdapter,
        unit: CodeUnit,
        placements: &[brokk_bifrost_store_api::rust_crates::RustDeclarationPlacement],
    ) -> Vec<CodeUnit> {
        super::rust_crates::declaration_placements::place_declaration(adapter, unit, placements)
    }

    fn recorded_rust_unit_closure(
        &self,
        inventory: &dyn brokk_bifrost_resolution::inventory::SelectedMountInventory,
        services: &dyn brokk_bifrost_resolution::operation::services::SelectedAnalyzerServices,
        path: &str,
        roots: &[[u8; 32]],
    ) -> Result<Vec<[u8; 32]>> {
        super::selected_read::SelectedRead::from_inventory(inventory, services)?
            .rust_unit_closure(path, roots)
    }

    fn native_configuration_overlay_mismatch(
        &self,
        project: &dyn brokk_bifrost_core::analyzer::project::Project,
        snapshots: &WorkspaceSnapshots,
        storage_language: &str,
        language: Language,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<brokk_bifrost_core::analyzer::pinned_reads::NativeConfigurationOverlayAuthority>
    {
        AnalyzerStore::native_configuration_overlay_mismatch(
            self,
            project,
            snapshots,
            storage_language,
            language,
            cancellation,
        )
    }
    fn selected_parse_variants_for_paths(
        &self,
        snapshot: &WorkspaceSnapshotId,
        paths: &[String],
    ) -> Result<Vec<Option<brokk_bifrost_core::gitblob::ParseVariant>>> {
        AnalyzerStore::selected_parse_variants_for_paths(self, snapshot, paths)
    }
    fn selected_module_names_set(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_paths: &[String],
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<Option<Vec<Option<String>>>> {
        AnalyzerStore::selected_module_names_set(self, snapshot, relative_paths, cancellation)
    }
    fn selected_module_name(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<String>> {
        AnalyzerStore::selected_module_name(self, snapshot, relative_path)
    }
    fn selected_rust_target_roots(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<std::collections::HashSet<String>> {
        AnalyzerStore::selected_rust_target_roots(self, snapshot)
    }
    fn selected_cargo_manifests(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<HashMap<String, Vec<u8>>> {
        AnalyzerStore::selected_cargo_manifests(self, snapshot)
    }
    fn selected_configuration_source(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<Vec<u8>>> {
        AnalyzerStore::selected_configuration_source(self, snapshot, relative_path)
    }
    fn selected_configuration_source_length(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<u64>> {
        AnalyzerStore::selected_configuration_source_length(self, snapshot, relative_path)
    }
    fn reference_names_in_files(
        &self,
        files: &[(WorkspaceSnapshotId, String)],
        names: &[String],
    ) -> Result<HashMap<String, usize>> {
        AnalyzerStore::reference_names_in_files(self, files, names)
    }
    fn go_prior_context_heads(
        &self,
        selected: &WorkspaceSnapshotId,
    ) -> Result<Vec<([u8; 32], GoContextIdentity)>> {
        AnalyzerStore::go_prior_context_heads(self, selected)
    }
    fn go_discovery_domain_inputs(
        &self,
        snapshot: &WorkspaceSnapshotId,
        root: &Path,
    ) -> Result<
        Vec<(
            brokk_bifrost_go::package_discovery::GoDiscoveryDomain,
            [u8; 32],
        )>,
    > {
        AnalyzerStore::go_discovery_domain_inputs(self, snapshot, root)
    }
    fn go_context_base_profile_digest(
        &self,
        snapshot: &WorkspaceSnapshotId,
        profile: [u8; 32],
    ) -> Result<Option<[u8; 32]>> {
        AnalyzerStore::go_context_base_profile_digest(self, snapshot, profile)
    }
    fn rust_unresolved_trait_impl_files(
        &self,
        snapshots: &WorkspaceSnapshots,
        spelling: &str,
    ) -> Result<Vec<(Oid, String, Option<u32>)>> {
        AnalyzerStore::rust_unresolved_trait_impl_files(self, snapshots, spelling)
    }
    fn rust_module_import_candidate_blobs(&self, lang: &str, component: &str) -> Result<Vec<Oid>> {
        AnalyzerStore::rust_module_import_candidate_blobs(self, lang, component)
    }
    fn rust_identifier_occurrence_blobs(
        &self,
        lang: &str,
        identifier: &str,
    ) -> Result<Vec<(Oid, u32)>> {
        AnalyzerStore::rust_identifier_occurrence_blobs(self, lang, identifier)
    }
    fn ensure_language_epoch_value(
        &self,
        lang: &str,
        analysis_epoch: &str,
    ) -> Result<GenerationId> {
        AnalyzerStore::ensure_language_epoch_value(self, lang, analysis_epoch)
    }
    fn selected_dependency_evidence_digest(
        &self,
        snapshots: &WorkspaceSnapshots,
        language: brokk_bifrost_core::analyzer::Language,
        recorder: &dyn EvidenceReadRecorder,
    ) -> Result<Option<brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest>> {
        AnalyzerStore::selected_dependency_evidence_digest(self, snapshots, language, recorder)
    }
    fn persisted_source_admission_refusal_rows(
        &self,
        snapshots: &WorkspaceSnapshots,
        storage_languages: &[String],
    ) -> Result<Vec<(String, Oid, String)>> {
        AnalyzerStore::persisted_source_admission_refusal_rows(self, snapshots, storage_languages)
    }
    fn persisted_source_admission_refusal_for_path(
        &self,
        snapshots: &WorkspaceSnapshots,
        lang: &str,
        rel_path: &str,
    ) -> Result<Option<(Oid, String)>> {
        AnalyzerStore::persisted_source_admission_refusal_for_path(self, snapshots, lang, rel_path)
    }
    fn summary_file_projection(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        adapter: &dyn StoreLanguageAdapter,
        file: &ProjectFile,
        source: &str,
    ) -> Result<Option<brokk_bifrost_core::analyzer::model::SummaryFileProjection>> {
        AnalyzerStore::summary_file_projection(self, key, generation, adapter, file, source)
    }
    fn type_aliases_for_file(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        adapter: &dyn StoreLanguageAdapter,
        file: &ProjectFile,
    ) -> Result<Option<Vec<CodeUnit>>> {
        AnalyzerStore::type_aliases_for_file(self, key, generation, adapter, file)
    }
    fn hydrate_import_packages_by_key(
        &self,
        entries: &[(ProjectFile, BlobKey)],
        generations: &HashMap<String, GenerationId>,
        adapter: &dyn StoreLanguageAdapter,
    ) -> Result<HashMap<ProjectFile, String>> {
        AnalyzerStore::hydrate_import_packages_by_key(self, entries, generations, adapter)
    }
    fn hydrate_canonical_import_infos_by_key(
        &self,
        entries: &[(ProjectFile, BlobKey)],
        generations: &HashMap<String, GenerationId>,
        adapter: &dyn StoreLanguageAdapter,
    ) -> Result<HashMap<ProjectFile, Vec<ImportInfo>>> {
        AnalyzerStore::hydrate_canonical_import_infos_by_key(self, entries, generations, adapter)
    }
    fn hydrate_canonical_import_facts_by_key(
        &self,
        entries: &[(ProjectFile, BlobKey)],
        generations: &HashMap<String, GenerationId>,
        adapter: &dyn StoreLanguageAdapter,
    ) -> Result<HashMap<ProjectFile, ImportFacts>> {
        AnalyzerStore::hydrate_canonical_import_facts_by_key(self, entries, generations, adapter)
    }
    fn close_absent_go_domains(
        &self,
        snapshot: &WorkspaceSnapshotId,
        incarnation: brokk_bifrost_store_api::snapshot::WorkspaceProjectionIncarnation,
        base: [u8; 32],
        domains: &[(
            brokk_bifrost_go::package_discovery::GoDiscoveryDomain,
            [u8; 32],
        )],
    ) -> Result<()> {
        AnalyzerStore::close_absent_go_domains(self, snapshot, incarnation, base, domains)
    }
    fn begin_update_projection_read_handle(
        &self,
    ) -> Result<Box<dyn brokk_bifrost_resolution::store_residual_api::UpdateProjectionReadApi + '_>>
    {
        Ok(Box::new(self.begin_update_projection_read()?))
    }
    fn dependency_file_evidence(
        &self,
        snapshots: &WorkspaceSnapshots,
        language: crate::analyzer::Language,
        recorder: &dyn EvidenceReadRecorder,
    ) -> Result<DependencyFileEvidence> {
        AnalyzerStore::dependency_file_evidence(self, snapshots, language, recorder)
    }
    fn dependency_file_locations(
        &self,
        snapshots: &WorkspaceSnapshots,
        language: crate::analyzer::Language,
        recorder: &dyn EvidenceReadRecorder,
    ) -> Result<Vec<(String, DependencyEvidenceLocation)>> {
        AnalyzerStore::dependency_file_locations(self, snapshots, language, recorder)
    }

    fn hydrate_file_state_with_source(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        adapter: &dyn StoreLanguageAdapter,
        file: &ProjectFile,
        source: &str,
    ) -> Result<Option<FileState>> {
        AnalyzerStore::hydrate_file_state_with_source(self, key, generation, adapter, file, source)
    }
    fn hydrate_file_states_by_key(
        &self,
        entries: &[(ProjectFile, BlobKey)],
        generations: &HashMap<String, GenerationId>,
        adapter: &dyn StoreLanguageAdapter,
        source_by_file: &HashMap<ProjectFile, String>,
    ) -> Result<HashMap<ProjectFile, FileState>> {
        AnalyzerStore::hydrate_file_states_by_key(
            self,
            entries,
            generations,
            adapter,
            source_by_file,
        )
    }
    fn canonical_import_infos_set_at_snapshots(
        &self,
        snapshots: &WorkspaceSnapshots,
        entries: &[(ProjectFile, BlobKey)],
        generations: &HashMap<String, GenerationId>,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<Option<HashMap<ProjectFile, Vec<ImportInfo>>>> {
        AnalyzerStore::canonical_import_infos_set_at_snapshots(
            self,
            snapshots,
            entries,
            generations,
            cancellation,
        )
    }
    fn hydrate_import_infos_by_key(
        &self,
        entries: &[(ProjectFile, BlobKey)],
        generations: &HashMap<String, GenerationId>,
        adapter: &dyn StoreLanguageAdapter,
    ) -> Result<HashMap<ProjectFile, Vec<ImportInfo>>> {
        AnalyzerStore::hydrate_import_infos_by_key(self, entries, generations, adapter)
    }
    fn hydrate_import_facts_by_key(
        &self,
        entries: &[(ProjectFile, BlobKey)],
        generations: &HashMap<String, GenerationId>,
        adapter: &dyn StoreLanguageAdapter,
    ) -> Result<HashMap<ProjectFile, ImportFacts>> {
        AnalyzerStore::hydrate_import_facts_by_key(self, entries, generations, adapter)
    }
    fn enclosing_declarations_for_file(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        adapter: &dyn StoreLanguageAdapter,
        file: &ProjectFile,
    ) -> Result<Option<Vec<(CodeUnit, Range)>>> {
        AnalyzerStore::enclosing_declarations_for_file(self, key, generation, adapter, file)
    }
    fn file_state_index_digests(
        &self,
        adapter: &dyn StoreLanguageAdapter,
        state: &FileState,
        blob: &BlobKey,
        generation: GenerationId,
        path_symbol: Option<&PathSymbolRow>,
        packages: &[String],
    ) -> Result<Option<Vec<IndexEntryDigest>>> {
        AnalyzerStore::file_state_index_digests(
            self,
            adapter,
            state,
            blob,
            generation,
            path_symbol,
            packages,
        )
    }
}

impl AnalyzerStore {
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn analysis_epochs(&self) -> Result<std::collections::HashMap<String, i64>> {
        let connection = self.read_conn()?;
        let mut statement = connection.prepare("SELECT lang, generation FROM analysis_epochs")?;
        let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<std::collections::HashMap<_, _>>>()?)
    }
}
