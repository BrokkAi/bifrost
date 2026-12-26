//! Declaration, search, path-symbol, signature and workspace-content reads whose
//! signatures use only L1 vocabulary.
//!
//! Deferred (the signature names a store-owned type or a `StoreLanguageAdapter`
//! generic): the `declaration_candidate_rows_*`, `declaration_member_rows_*`,
//! `declaration_rows_by_package_*`, `mounted_declaration_rows_*`,
//! `search_candidate_rows_for_keys`, `direct_children_for_unit_limited`,
//! `path_symbol_rows_by_fqns_for_langs_batch_at_snapshots`,
//! `rendered_definition_order_candidate_rows_for_langs`,
//! `index_blob_candidates_for_key_at*`, `replace_path_symbol_unit_with_inventory`,
//! `relational_*`, and every `hydrate_*` / `summary_file_projection` /
//! `type_aliases_for_file` / `enclosing_declarations_for_file` /
//! `file_state_index_digests` that is generic over a language adapter.

use crate::{
    blob_declaration::*, error::Result, snapshot::*, structural_vocabulary::StructuralFactRowsRead,
    workspace_inputs::*,
};
use brokk_bifrost_core::{
    CancellationToken,
    analyzer::{
        model::{
            CodeUnit, ImportInfo, PackageAnchor, ProjectFile, Range, RubyMethodDispatchMode,
            SignatureMetadata,
        },
        query_batch::LimitedQueryRows,
    },
    gitblob::BlobKey,
    hash::{HashMap, HashSet},
};
use git2::Oid;
use std::path::PathBuf;

/// Storage-neutral declaration, search, path-symbol and signature reads.
#[doc(hidden)]
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub trait StoreDeclarationIndexApi: Send + Sync {
    fn declaration_file_keys_at_snapshots(
        &self,
        snapshots: &WorkspaceSnapshots,
        lang: &str,
        path: &str,
    ) -> Result<Vec<BlobKey>>;
    fn path_symbol_rows_by_fqn_for_langs_at_snapshots(
        &self,
        workspace_snapshots: &WorkspaceSnapshots,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        exact_fqn: &str,
        normalized_fqn: &str,
    ) -> Result<Vec<(String, PathSymbolRow)>>;
    fn path_symbol_rows_by_fqn_for_langs_limited_at_snapshots(
        &self,
        workspace_snapshots: &WorkspaceSnapshots,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        names: (&str, &str),
        limit: usize,
        continue_query: &mut dyn FnMut() -> bool,
    ) -> Result<LimitedQueryRows<(String, PathSymbolRow)>>;
    fn path_symbol_rows_for_blob_keys_at_snapshots(
        &self,
        snapshots: &WorkspaceSnapshots,
        entries: &[BlobKey],
        generations: &HashMap<String, GenerationId>,
    ) -> Result<Vec<(String, PathSymbolRow)>>;
    fn path_symbol_rows_for_files_at_snapshots(
        &self,
        snapshots: &WorkspaceSnapshots,
        entries: &[(String, BlobKey)],
        generations: &HashMap<String, GenerationId>,
    ) -> Result<Vec<(String, PathSymbolRow)>>;
    fn withheld_file_identifiers_for_paths(
        &self,
        snapshot: &WorkspaceSnapshotId,
        paths: &[String],
        visit: &mut dyn FnMut(&str, bool, Option<&str>),
    ) -> Result<()>;
    fn path_symbol_unit_needs_inventory(
        &self,
        workspace_id: &WorkspaceId,
        generations: &HashMap<String, GenerationId>,
        rel_path: &str,
        file_replacement: Option<(&str, Oid, Option<FileVersionDecision>)>,
        path_symbol_replacement: Option<(&str, &PathSymbolRow)>,
        package_files: &[WorkspacePackageFileRow],
        package_edges: &[WorkspacePackageEdgeRow],
        withheld_identity: bool,
        anchors: &[WorkspaceAnchorRow],
    ) -> Result<bool>;
    fn workspace_content_package_facts(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        blob_oids: &[Oid],
        file_package_anchor: Option<PackageAnchor>,
    ) -> Result<WorkspaceContentPackageFacts>;
    fn workspace_content_unit_tails(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        blob_oids: &[Oid],
    ) -> Result<WorkspaceContentUnitTails>;
    fn workspace_package_exists_for_langs(
        &self,
        storage_languages: &[String],
        generations: &HashMap<String, GenerationId>,
        workspace_snapshots: &WorkspaceSnapshots,
        package: &str,
    ) -> Result<bool>;
    fn reverse_identifier_candidate_paths(
        &self,
        workspace_snapshots: &WorkspaceSnapshots,
        lang: &str,
        generation: GenerationId,
        identifiers: &HashSet<String>,
        cancellation: &CancellationToken,
    ) -> Result<HashSet<PathBuf>>;
    fn reverse_reference_candidate_paths(
        &self,
        workspace_snapshots: &WorkspaceSnapshots,
        lang: &str,
        generation: GenerationId,
        explicit_import_segments: &HashSet<String>,
        wildcard_import_segments: &HashSet<String>,
        type_identifiers: &HashSet<String>,
        cancellation: &CancellationToken,
    ) -> Result<(HashSet<String>, Option<HashSet<String>>)>;
    fn jvm_reverse_reference_candidate_paths(
        &self,
        workspace_snapshots: &WorkspaceSnapshots,
        lang: &str,
        generation: GenerationId,
        explicit_import_segments: &HashSet<String>,
        wildcard_import_segments: &HashSet<String>,
        type_identifiers: &HashSet<String>,
        package_segments: &[Vec<String>],
        cancellation: &CancellationToken,
    ) -> Result<(HashSet<String>, Option<HashSet<String>>)>;
    fn search_candidate_name_rows_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        active_blobs: &[ActiveSearchBlob],
        required_literals: Option<&[Vec<String>]>,
        cancellation: Option<&CancellationToken>,
    ) -> Result<LimitedQueryRows<SearchCandidateNameRow>>;
    fn search_candidate_name_rows_with_cpp_owners(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        active_blobs: &[ActiveSearchBlob],
        required_literals: Option<&[Vec<String>]>,
        cancellation: Option<&CancellationToken>,
    ) -> Result<LimitedQueryRows<SearchCandidateNameRow>>;
    fn hierarchy_facts_by_keys(
        &self,
        keys: &[HierarchyStorageKey],
        generations: &HashMap<String, GenerationId>,
    ) -> Result<HashMap<HierarchyStorageKey, PersistedHierarchyFacts>>;
    fn hydrate_type_identifiers_by_key(
        &self,
        entries: &[(ProjectFile, BlobKey)],
        generations: &HashMap<String, GenerationId>,
    ) -> Result<HashMap<ProjectFile, HashSet<String>>>;
    fn load_structural_facts_rows_limited(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        max_work_items: usize,
        cancellation: Option<&CancellationToken>,
    ) -> Result<StructuralFactRowsRead>;
    fn content_package(&self, key: &BlobKey, generation: GenerationId) -> Result<Option<String>>;
    fn content_packages_by_key(
        &self,
        entries: &[(ProjectFile, BlobKey)],
        generations: &HashMap<String, GenerationId>,
    ) -> Result<HashMap<ProjectFile, String>>;
    fn content_package_limited(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        limit: usize,
    ) -> Result<LimitedQueryRows<String>>;
    fn first_declaration_content_qualifier_for_key_limited(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        limit: usize,
    ) -> Result<LimitedQueryRows<String>>;
    fn import_infos_for_key_limited(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        limit: usize,
    ) -> Result<LimitedQueryRows<ImportInfo>>;
    fn ranges_for_unit_limited(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        unit: &CodeUnit,
        limit: usize,
    ) -> Result<LimitedQueryRows<Range>>;
    fn raw_supertypes_for_unit_limited(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        unit: &CodeUnit,
        limit: usize,
    ) -> Result<LimitedQueryRows<String>>;
    fn supertype_lookup_paths_for_unit_limited(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        unit: &CodeUnit,
        limit: usize,
    ) -> Result<LimitedQueryRows<String>>;
    fn ruby_method_dispatch_modes_for_unit_limited(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        unit: &CodeUnit,
        limit: usize,
    ) -> Result<LimitedQueryRows<RubyMethodDispatchMode>>;
    fn signature_metadata_for_unit(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        unit: &CodeUnit,
    ) -> Result<Vec<SignatureMetadata>>;
    fn signature_metadata_for_unit_limited(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        unit: &CodeUnit,
        limit: usize,
    ) -> Result<LimitedQueryRows<SignatureMetadata>>;
    fn signatures_for_unit_limited(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        unit: &CodeUnit,
        limit: usize,
    ) -> Result<LimitedQueryRows<String>>;
}
