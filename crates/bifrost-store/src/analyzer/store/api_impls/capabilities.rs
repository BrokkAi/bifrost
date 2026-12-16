//! Forwarding implementations of the L1 capability traits that sit beside the
//! lifecycle, blob, import-graph, semantic-IR and policy traits in the parent
//! module. Each trait body is the trait declaration in `brokk-bifrost-store-api`
//! repeated verbatim; `forward_store_api!` turns every method into a call of the
//! inherent `AnalyzerStore` method of the same name, and the trailing `const`
//! makes a missing or mismatched method a compile error.

use super::*;
use brokk_bifrost_core::{
    CancellationToken,
    analyzer::{
        model::{
            CodeUnit, ImportInfo, PackageAnchor, ProjectFile, Range, RubyMethodDispatchMode,
            SignatureMetadata,
        },
        query_batch::LimitedQueryRows,
        rust_facts::RustUsageFacts,
    },
};
use brokk_bifrost_semantic::analyzer::semantic::{
    StableDigest, provider::StorageLanguageKey, read_ledger::LookupQuestion,
};
use brokk_bifrost_semantic_model::analyzer::semantic_model::{MemberFact, TypeFact};
use brokk_bifrost_store_api::read_ledger::ReadKey;
use brokk_bifrost_store_api::{
    blob_declaration::*,
    class_set_procedure_surfaces::{
        ClassSetProcedureSurfaceCandidateRow, ClassSetProcedureSurfaceKey,
    },
    class_set_summaries::{
        ClassSetSummaryDigest, ClassSetSummaryFamilyKey, ClassSetSummaryFamilyLookupRow,
    },
    csharp_compilation::UnseenBranchFile,
    go_package_context::{GoContextHeadStatus, GoContextIdentity, GoContextPublicationOutcome},
    jvm_external_inventory::JvmExternalInventoryWrite,
    jvm_external_publication::JvmExternalCertificate,
    jvm_inventory::JvmInventoryMemberRow,
    rust_drop_inventory::{RustDropInventoryReason, RustDropInventorySubject},
    rust_macro_invocations::RustMacroInvocationsAnswer,
    rust_unit_summaries::*,
    structural_vocabulary::StructuralFactRowsRead,
    workspace_inputs::*,
};
use brokk_bifrost_store_api::{
    class_set_field_slots::{ClassSetFieldSlotIndexKey, ClassSetFieldSlotIndexRow},
    class_set_procedure_surfaces::ClassSetProcedureSurfaceRow,
    class_set_root_results::{
        ClassSetRootResultLookup, FindingFreeClassSetRootKey, FindingFreeClassSetRootResult,
    },
    class_set_summaries::{ClassSetSummaryDependentRow, ClassSetSummaryRow},
};
use std::path::PathBuf;

macro_rules! forward_store_api {
    ($trait:ident {
        $(fn $name:ident $(<$lt:lifetime>)? (&self $(, $arg:ident : $ty:ty)* $(,)?) $(-> $ret:ty)?;)*
    }) => {
        #[allow(clippy::too_many_arguments, clippy::type_complexity)]
        impl $trait for AnalyzerStore {
            $(fn $name $(<$lt>)? (&self $(, $arg: $ty)*) $(-> $ret)? {
                AnalyzerStore::$name(self $(, $arg)*)
            })*
        }
        const _: fn(&AnalyzerStore) -> &dyn $trait = |s| s;
    };
}

forward_store_api! { StoreDeclarationIndexApi {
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
    fn path_symbol_unit_needs_inventory(
        &self,
        workspace_id: &WorkspaceId,
        generations: &HashMap<String, GenerationId>,
        rel_path: &str,
        file_replacement: Option<(&str, Oid, Option<FileVersionDecision>)>,
        path_symbol_replacement: Option<(&str, &PathSymbolRow)>,
        package_files: &[WorkspacePackageFileRow],
        package_edges: &[WorkspacePackageEdgeRow],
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
} }

forward_store_api! { StoreWorkspaceInputsApi {
    fn workspace_inputs_match_project(
        &self,
        project: &dyn brokk_bifrost_core::analyzer::project::Project,
        snapshot: &WorkspaceSnapshotId,
        language: brokk_bifrost_core::analyzer::Language,
    ) -> Result<bool>;
    fn pinned_workspace_input_rows(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<Vec<PinnedWorkspaceInputRow>>;
    fn rust_listing_certificates_differ(
        &self,
        left: &WorkspaceSnapshotId,
        right: &WorkspaceSnapshotId,
    ) -> Result<bool>;
    fn rust_source_listing_complete(&self, snapshot: &WorkspaceSnapshotId, derivation_identity: [u8; 32]) -> Result<bool>;
    fn rust_source_listing_bounded_record(
        &self,
        snapshot: &WorkspaceSnapshotId,
        derivation_identity: [u8; 32],
    ) -> Result<Option<BoundedTreeRecord>>;
    fn rust_source_listing_failures(
        &self,
        snapshot: &WorkspaceSnapshotId,
        derivation_identity: [u8; 32],
    ) -> Result<Option<Vec<(String, String)>>>;
} }

forward_store_api! { RustStoreApi {
    fn rust_drop_proof_publication_stamp(&self) -> Option<(u64, i64)>;
    fn rust_export_blobs(&self, lang: &str, exported_name: &str) -> Result<Vec<Oid>>;
    fn rust_import_target_blobs(&self, lang: &str, module_path: &str) -> Result<Vec<Oid>>;
    fn rust_parent_import_target_blobs(&self, lang: &str) -> Result<Vec<Oid>>;
    fn rust_include_blobs(&self, lang: &str, file_name: &str) -> Result<Vec<Oid>>;
    fn rust_include_host_blobs(&self, lang: &str) -> Result<Vec<Oid>>;
    fn rust_trait_impl_spellings(
        &self, snapshots: &WorkspaceSnapshots, key: &BlobKey, declaration_id: u32, rel_path: &str,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<Option<Vec<String>>>;
    fn rust_traits_of_impl(
        &self, snapshots: &WorkspaceSnapshots, impl_key: &BlobKey, impl_declaration_id: u32,
        impl_rel_path: &str, cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<Option<Vec<(Oid, u32, String)>>>;
    fn rust_types_implementing(
        &self,
        snapshots: &WorkspaceSnapshots,
        key: &BlobKey,
        declaration_id: u32,
        rel_path: &str,
    ) -> Result<Vec<(Oid, u32, String)>>;
    fn rust_usage_facts(&self, key: &BlobKey) -> Result<RustUsageFacts>;
    fn rust_trait_import_aliases(&self, key: &BlobKey, spelling: &str) -> Result<Vec<String>>;
    fn rust_cargo_file_owner_rows(
        &self,
        snapshots: &WorkspaceSnapshots,
    ) -> Result<RustCargoFileOwners>;
    fn rust_summary_binding_completeness_rows(
        &self,
        snapshots: &WorkspaceSnapshots,
        rel_paths: &[String],
    ) -> Result<Vec<RustSummaryBindingCompletenessRow>>;
    fn rust_summary_binding_prefix_rows(
        &self,
        snapshots: &WorkspaceSnapshots,
        rel_paths: &[String],
    ) -> Result<RustBindingRead<(usize, Vec<RustSummaryBindingSurfaceRow>)>>;
    fn rust_summary_certified_binding_surfaces(
        &self,
        snapshots: &WorkspaceSnapshots,
        rel_paths: &[String],
    ) -> Result<RustBindingRead<(Vec<String>, Vec<RustSummaryBindingSurfaceRow>)>>;
    fn rust_summary_complete_binding_surfaces(
        &self,
        snapshots: &WorkspaceSnapshots,
        rel_paths: &[String],
    ) -> Result<RustBindingRead<Option<Vec<RustSummaryBindingSurfaceRow>>>>;
    fn rust_summary_binding_surface_rows(
        &self,
        snapshots: &WorkspaceSnapshots,
        rel_paths: &[String],
    ) -> Result<Vec<RustSummaryBindingSurfaceRow>>;
    fn rust_summary_importing_file_paths(
        &self,
        snapshots: &WorkspaceSnapshots,
        blob_oid: &str,
        rel_path: &str,
        target_names: &[(String, String)],
    ) -> Result<Vec<String>>;
    fn rust_summary_module_candidate_rows(
        &self,
        snapshots: &WorkspaceSnapshots,
        candidates: &[(i64, String)],
    ) -> Result<Vec<RustSummaryModuleCandidateRow>>;
    fn rust_copy_absence_question(
        &self,
        snapshots: &WorkspaceSnapshots,
        rel_path: &str,
        blob_oid: &Oid,
        start_byte: usize,
        end_byte: usize,
    ) -> Result<Option<LookupQuestion>>;
    fn rust_drop_inventory_overlay_affects(
        &self,
        snapshots: &WorkspaceSnapshots,
        owning_unit: StableDigest,
        rel_path: &str,
        overlay_oid: &Oid,
    ) -> Result<bool>;
    fn rust_drop_inventory_subject(
        &self,
        snapshots: &WorkspaceSnapshots,
        rel_path: &str,
        blob_oid: &Oid,
        start_byte: usize,
        end_byte: usize,
    ) -> Result<std::result::Result<RustDropInventorySubject, RustDropInventoryReason>>;
    fn rust_macro_invocations_answer(
        &self,
        snapshots: &WorkspaceSnapshots,
        question: &LookupQuestion,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<RustMacroInvocationsAnswer>;
    fn has_live_partial_non_rs_crate_probes(&self, snapshot: &WorkspaceSnapshotId) -> Result<bool>;
    fn has_rust_crate_path_probe(
        &self,
        snapshot: &WorkspaceSnapshotId,
        probe_key: &str,
    ) -> Result<bool>;
} }

forward_store_api! { GoStoreApi {
    fn go_context_for_reconciliation(
        &self,
        snapshot: &WorkspaceSnapshotId,
        profile: &[u8; 32],
    ) -> Result<Option<GoContextIdentity>>;
    fn go_context_head_status(
        &self,
        identity: &GoContextIdentity,
        cancellation: &CancellationToken,
    ) -> Result<GoContextHeadStatus>;
    fn go_contexts_for_file(
        &self,
        snapshot: &WorkspaceSnapshotId,
        base: &[u8; 32],
        path: &str,
    ) -> Result<Vec<(GoContextIdentity, [u8; 32])>>;
    fn go_files_outside_selected_build(
        &self,
        snapshot: &WorkspaceSnapshotId,
        base: &[u8; 32],
    ) -> Result<Vec<String>>;
    fn go_owner_context_for_file(
        &self,
        snapshot: &WorkspaceSnapshotId,
        base: &[u8; 32],
        path: &str,
    ) -> Result<Vec<(GoContextIdentity, [u8; 32])>>;
    fn go_reconciliation_inputs(
        &self,
        snapshot: &WorkspaceSnapshotId,
        context: &GoContextIdentity,
    ) -> Result<(Vec<u8>, bool)>;
    fn go_selected_domain_keys(
        &self,
        snapshot: &WorkspaceSnapshotId,
        base: &[u8; 32],
    ) -> Result<Vec<(String, String)>>;
    fn go_source_inventory_membership_unchanged(
        &self,
        snapshot: &WorkspaceSnapshotId,
        context: &GoContextIdentity,
        root: &Path,
        paths: &[String],
        cancellation: &CancellationToken,
    ) -> Result<bool>;
    fn publish_go_source_context(
        &self,
        snapshot: WorkspaceSnapshotId,
        root: &Path,
        cancellation: &CancellationToken,
    ) -> Result<GoContextPublicationOutcome>;
    fn selected_go_context(
        &self,
        snapshot: &WorkspaceSnapshotId,
        profile: &[u8; 32],
    ) -> Result<Option<GoContextIdentity>>;
} }

forward_store_api! { CSharpStoreApi {
    fn csharp_file_version_decision(
        &self,
        snapshot: &WorkspaceSnapshotId,
        rel_path: &str,
    ) -> Result<Option<FileVersionDecision>>;
    fn csharp_missing_decision_count(
        &self,
        workspace: &WorkspaceId,
        generation: GenerationId,
    ) -> Result<u64>;
    fn csharp_referenced_symbols(&self, key: &BlobKey) -> Result<Vec<String>>;
    fn csharp_selected_file_decision(
        &self,
        snapshot: &WorkspaceSnapshotId,
        rel_path: &str,
    ) -> Result<Option<Option<FileVersionDecision>>>;
    fn csharp_selected_refusal_paths(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<HashMap<String, Oid>>;
    fn unseen_branch_files(&self, snapshot: &WorkspaceSnapshotId) -> Result<Vec<UnseenBranchFile>>;
} }

forward_store_api! { JvmStoreApi {
    fn jvm_external_certified_generation(
        &self,
        certificates: Vec<JvmExternalCertificate>,
        receipts: Vec<String>,
    ) -> Result<Option<i64>>;
    fn jvm_external_inventory_generation(&self) -> Result<i64>;
    fn jvm_external_provider_inventory_digest(&self, provider: &str) -> Result<[u8; 32]>;
    fn jvm_external_source_certificates(
        &self,
        providers: &[String],
    ) -> Result<Vec<JvmExternalCertificate>>;
    fn jvm_inventory_digests(&self, providers: &[String]) -> Result<Vec<(String, [u8; 32])>>;
    fn jvm_inventory_provider_exists(&self, provider: &str) -> Result<bool>;
    fn jvm_inventory_writable(&self) -> Result<bool>;
    fn publish_jvm_external_inventory_facts<'a>(
        &self,
        provider_id: String,
        types: &mut dyn Iterator<Item = &'a TypeFact>,
        members: &mut dyn Iterator<Item = &'a MemberFact>,
        complete: bool,
    ) -> Result<JvmExternalInventoryWrite>;
    fn reconcile_jvm_package_contexts(&self, snapshots: &WorkspaceSnapshots) -> Result<()>;
    fn visit_jvm_inventory_snapshot(
        &self,
        providers: &[String],
        visit: &mut dyn FnMut(JvmInventoryMemberRow<'_>) -> Result<()>,
    ) -> Result<Vec<(String, [u8; 32])>>;
} }

forward_store_api! { ClassSetStoreApi {

    fn class_set_summary_for_digest(
        &self,
        lookup_digest: ClassSetSummaryDigest,
    ) -> Result<Option<ClassSetSummaryRow>>;
    fn publish_class_set_summary(
        &self,
        summary: ClassSetSummaryRow,
        cancellation: &CancellationToken,
    ) -> Result<bool>;
    fn replace_class_set_summary(
        &self,
        expected_current_content_digest: ClassSetSummaryDigest,
        summary: ClassSetSummaryRow,
        cancellation: &CancellationToken,
    ) -> Result<bool>;
    fn class_set_summary_dependents_of_lineage_entry(
        &self,
        procedure_lineage: ClassSetSummaryDigest,
        entry_selector_digest: ClassSetSummaryDigest,
    ) -> Result<Vec<ClassSetSummaryDependentRow>>;
    fn class_set_summary_dependents_of_lookup(
        &self,
        lookup_digest: ClassSetSummaryDigest,
    ) -> Result<Vec<ClassSetSummaryDependentRow>>;
    fn class_set_summary_dependents_of_read(
        &self,
        read: &ReadKey,
    ) -> Result<Vec<ClassSetSummaryDigest>>;
    fn class_set_field_slot_index(
        &self,
        key: &ClassSetFieldSlotIndexKey,
        cancellation: &CancellationToken,
    ) -> Result<Option<ClassSetFieldSlotIndexRow>>;
    fn publish_class_set_field_slot_index(
        &self,
        row: ClassSetFieldSlotIndexRow,
        cancellation: &CancellationToken,
    ) -> Result<bool>;
    fn class_set_procedure_surface_for_digest(
        &self,
        digest: ClassSetSummaryDigest,
    ) -> Result<Option<ClassSetProcedureSurfaceRow>>;
    fn publish_class_set_procedure_surface(
        &self,
        surface: ClassSetProcedureSurfaceRow,
        cancellation: &CancellationToken,
    ) -> Result<bool>;
    fn finding_free_class_set_root_result(
        &self,
        key: &FindingFreeClassSetRootKey,
        max_rows: usize,
        max_retained_bytes: usize,
        cancellation: &CancellationToken,
    ) -> Result<ClassSetRootResultLookup>;
    fn publish_finding_free_class_set_root_result(
        &self,
        result: FindingFreeClassSetRootResult,
        cancellation: &CancellationToken,
    ) -> Result<bool>;

    fn class_set_procedure_surface_candidates(
        &self,
        key: &ClassSetProcedureSurfaceKey,
        max_rows: usize,
    ) -> Result<Option<Vec<ClassSetProcedureSurfaceCandidateRow>>>;
    fn class_set_summary_family_lookups(
        &self,
        key: &ClassSetSummaryFamilyKey,
        max_rows: usize,
    ) -> Result<Option<Vec<ClassSetSummaryFamilyLookupRow>>>;
    fn contains_class_set_summary_procedure(
        &self,
        identity: ClassSetSummaryDigest,
        storage_language_key: &StorageLanguageKey,
    ) -> Result<bool>;
} }
