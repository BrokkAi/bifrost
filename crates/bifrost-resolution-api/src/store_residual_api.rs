//! SQL-free residual analyzer capabilities.
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::model::ImportInfo;
use brokk_bifrost_core::gitblob::BlobKey;
use brokk_bifrost_semantic_model::analyzer::semantic_model::{
    DependencyEvidenceLocation, DependencyFileEvidence,
};
use brokk_bifrost_store_api::{
    Oid, go_package_context::GoContextIdentity, snapshot::WorkspaceSnapshotId,
};
use brokk_bifrost_store_api::{error::Result, read_ledger::ReadKey, snapshot::WorkspaceSnapshots};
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

/// Frozen SQL-free authority for update certification and projection.
pub use crate::inventory::UpdateProjectionReads as UpdateProjectionReadApi;

/// Attributes dependency evidence reads to the requesting query.
pub trait EvidenceReadRecorder {
    fn record(&self, key: ReadKey);
    fn refuse_reuse(&self);
}

/// Dependency evidence read under one selected workspace snapshot.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub trait AnalyzerStoreResidualApi: Send + Sync {
    fn analysis_epochs(&self) -> Result<std::collections::HashMap<String, i64>>;

    fn selected_rust_cargo_configuration(
        &self,
        snapshot: &WorkspaceSnapshotId,
        recorder: &dyn EvidenceReadRecorder,
    ) -> Result<brokk_bifrost_rust::cargo_config::RustCargoConfiguration>;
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
    >;
    fn place_rust_declaration(
        &self,
        adapter: &dyn StoreLanguageAdapter,
        unit: CodeUnit,
        placements: &[brokk_bifrost_store_api::rust_crates::RustDeclarationPlacement],
    ) -> Vec<CodeUnit>;

    fn recorded_rust_unit_closure(
        &self,
        inventory: &dyn crate::inventory::SelectedMountInventory,
        services: &dyn crate::operation::services::SelectedAnalyzerServices,
        path: &str,
        roots: &[[u8; 32]],
    ) -> Result<Vec<[u8; 32]>>;

    fn native_configuration_overlay_mismatch(
        &self,
        project: &dyn brokk_bifrost_core::analyzer::project::Project,
        snapshots: &WorkspaceSnapshots,
        storage_language: &str,
        language: Language,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<brokk_bifrost_core::analyzer::pinned_reads::NativeConfigurationOverlayAuthority>;
    fn selected_parse_variants_for_paths(
        &self,
        snapshot: &WorkspaceSnapshotId,
        paths: &[String],
    ) -> Result<Vec<Option<brokk_bifrost_core::gitblob::ParseVariant>>>;
    fn selected_module_names_set(
        &self,
        _snapshot: &WorkspaceSnapshotId,
        _relative_paths: &[String],
        _cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<Option<Vec<Option<String>>>> {
        Ok(None)
    }
    fn selected_module_name(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<String>>;
    fn selected_rust_target_roots(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<std::collections::HashSet<String>>;
    fn selected_cargo_manifests(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<HashMap<String, Vec<u8>>>;
    fn selected_configuration_source(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<Vec<u8>>>;
    /// The selected configuration answer's byte length, from SQL, without
    /// materializing the retained BLOB.
    fn selected_configuration_source_length(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<u64>>;
    fn reference_names_in_files(
        &self,
        files: &[(WorkspaceSnapshotId, String)],
        names: &[String],
    ) -> Result<HashMap<String, usize>>;
    fn go_prior_context_heads(
        &self,
        selected: &WorkspaceSnapshotId,
    ) -> Result<Vec<([u8; 32], GoContextIdentity)>>;
    fn go_discovery_domain_inputs(
        &self,
        snapshot: &WorkspaceSnapshotId,
        root: &Path,
    ) -> Result<
        Vec<(
            brokk_bifrost_go::package_discovery::GoDiscoveryDomain,
            [u8; 32],
        )>,
    >;
    fn go_context_base_profile_digest(
        &self,
        snapshot: &WorkspaceSnapshotId,
        profile: [u8; 32],
    ) -> Result<Option<[u8; 32]>>;
    fn rust_unresolved_trait_impl_files(
        &self,
        snapshots: &WorkspaceSnapshots,
        spelling: &str,
    ) -> Result<Vec<(Oid, String, Option<u32>)>>;
    fn rust_module_import_candidate_blobs(&self, lang: &str, component: &str) -> Result<Vec<Oid>>;
    fn rust_identifier_occurrence_blobs(
        &self,
        lang: &str,
        identifier: &str,
    ) -> Result<Vec<(Oid, u32)>>;
    fn ensure_language_epoch_value(&self, lang: &str, analysis_epoch: &str)
    -> Result<GenerationId>;
    fn selected_dependency_evidence_digest(
        &self,
        snapshots: &WorkspaceSnapshots,
        language: brokk_bifrost_core::analyzer::Language,
        recorder: &dyn EvidenceReadRecorder,
    ) -> Result<Option<brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest>>;
    fn persisted_source_admission_refusal_rows(
        &self,
        snapshots: &WorkspaceSnapshots,
        storage_languages: &[String],
    ) -> Result<Vec<(String, Oid, String)>>;
    fn persisted_source_admission_refusal_for_path(
        &self,
        snapshots: &WorkspaceSnapshots,
        lang: &str,
        rel_path: &str,
    ) -> Result<Option<(Oid, String)>>;
    fn summary_file_projection(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        adapter: &dyn StoreLanguageAdapter,
        file: &ProjectFile,
        source: &str,
    ) -> Result<Option<brokk_bifrost_core::analyzer::model::SummaryFileProjection>>;
    fn type_aliases_for_file(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        adapter: &dyn StoreLanguageAdapter,
        file: &ProjectFile,
    ) -> Result<Option<Vec<CodeUnit>>>;
    fn hydrate_import_packages_by_key(
        &self,
        entries: &[(ProjectFile, BlobKey)],
        generations: &HashMap<String, GenerationId>,
        adapter: &dyn StoreLanguageAdapter,
    ) -> Result<HashMap<ProjectFile, String>>;
    fn hydrate_canonical_import_infos_by_key(
        &self,
        entries: &[(ProjectFile, BlobKey)],
        generations: &HashMap<String, GenerationId>,
        adapter: &dyn StoreLanguageAdapter,
    ) -> Result<HashMap<ProjectFile, Vec<ImportInfo>>>;
    fn hydrate_canonical_import_facts_by_key(
        &self,
        entries: &[(ProjectFile, BlobKey)],
        generations: &HashMap<String, GenerationId>,
        adapter: &dyn StoreLanguageAdapter,
    ) -> Result<HashMap<ProjectFile, ImportFacts>>;
    fn close_absent_go_domains(
        &self,
        snapshot: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
        incarnation: brokk_bifrost_store_api::snapshot::WorkspaceProjectionIncarnation,
        base: [u8; 32],
        domains: &[(
            brokk_bifrost_go::package_discovery::GoDiscoveryDomain,
            [u8; 32],
        )],
    ) -> Result<()>;
    fn begin_update_projection_read_handle(&self) -> Result<Box<dyn UpdateProjectionReadApi + '_>>;
    fn hydrate_file_state_with_source(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        adapter: &dyn StoreLanguageAdapter,
        file: &ProjectFile,
        source: &str,
    ) -> Result<Option<FileState>>;
    fn hydrate_file_states_by_key(
        &self,
        entries: &[(ProjectFile, BlobKey)],
        generations: &HashMap<String, GenerationId>,
        adapter: &dyn StoreLanguageAdapter,
        source_by_file: &HashMap<ProjectFile, String>,
    ) -> Result<HashMap<ProjectFile, FileState>>;
    fn canonical_import_infos_set_at_snapshots(
        &self,
        _snapshots: &WorkspaceSnapshots,
        _entries: &[(ProjectFile, BlobKey)],
        _generations: &HashMap<String, GenerationId>,
        _cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<Option<HashMap<ProjectFile, Vec<ImportInfo>>>> {
        Ok(None)
    }
    fn hydrate_import_infos_by_key(
        &self,
        entries: &[(ProjectFile, BlobKey)],
        generations: &HashMap<String, GenerationId>,
        adapter: &dyn StoreLanguageAdapter,
    ) -> Result<HashMap<ProjectFile, Vec<ImportInfo>>>;
    fn hydrate_import_facts_by_key(
        &self,
        entries: &[(ProjectFile, BlobKey)],
        generations: &HashMap<String, GenerationId>,
        adapter: &dyn StoreLanguageAdapter,
    ) -> Result<HashMap<ProjectFile, ImportFacts>>;
    fn enclosing_declarations_for_file(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        adapter: &dyn StoreLanguageAdapter,
        file: &ProjectFile,
    ) -> Result<Option<Vec<(CodeUnit, Range)>>>;
    fn file_state_index_digests(
        &self,
        adapter: &dyn StoreLanguageAdapter,
        state: &FileState,
        blob: &BlobKey,
        generation: GenerationId,
        path_symbol: Option<&PathSymbolRow>,
        packages: &[String],
    ) -> Result<Option<Vec<IndexEntryDigest>>>;
    fn dependency_file_evidence(
        &self,
        snapshots: &WorkspaceSnapshots,
        language: Language,
        recorder: &dyn EvidenceReadRecorder,
    ) -> Result<DependencyFileEvidence>;
    fn dependency_file_locations(
        &self,
        snapshots: &WorkspaceSnapshots,
        language: Language,
        recorder: &dyn EvidenceReadRecorder,
    ) -> Result<Vec<(String, DependencyEvidenceLocation)>>;
}

const _: fn(
    &dyn crate::store_api::AnalyzerStoreApi,
    &WorkspaceSnapshots,
    Language,
    &dyn EvidenceReadRecorder,
) = |store, snapshots, language, recorder| {
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::close_absent_go_domains;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::hydrate_canonical_import_facts_by_key;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::type_aliases_for_file;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::summary_file_projection;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::persisted_source_admission_refusal_rows;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::selected_dependency_evidence_digest;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::ensure_language_epoch_value;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::rust_identifier_occurrence_blobs;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::rust_module_import_candidate_blobs;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::rust_unresolved_trait_impl_files;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::go_context_base_profile_digest;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::go_discovery_domain_inputs;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::go_prior_context_heads;
    let _ = store.begin_update_projection_read_handle();
    let _ = <dyn UpdateProjectionReadApi>::had_failure;
    let _ = <dyn UpdateProjectionReadApi>::require_epoch;
    let _ = <dyn UpdateProjectionReadApi>::selected_set_complete;
    let _ = <dyn UpdateProjectionReadApi>::parsed_blob_keys;
    let _ = <dyn UpdateProjectionReadApi>::selected_variants;
    let _ = <dyn UpdateProjectionReadApi>::source_refused;
    let _ = <dyn UpdateProjectionReadApi>::package_facts;
    let _ = <dyn UpdateProjectionReadApi>::hydrate;
    let _ = <dyn UpdateProjectionReadApi>::index_digests;
    let _ = store.dependency_file_evidence(snapshots, language, recorder);
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::hydrate_file_state_with_source;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::hydrate_file_states_by_key;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::hydrate_import_infos_by_key;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::hydrate_import_facts_by_key;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::enclosing_declarations_for_file;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::file_state_index_digests;
    let _ = store.dependency_file_locations(snapshots, language, recorder);
};
