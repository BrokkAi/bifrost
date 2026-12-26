//! Analyzer declaration candidate and selected model capabilities.
use brokk_bifrost_core::{
    CancellationToken,
    analyzer::{CodeUnit, Range, model::CodeUnitType, query_batch::LimitedQueryRows},
    gitblob::BlobKey,
    hash::HashMap,
};
use brokk_bifrost_store_api::{
    Oid, PersistedLookupKey,
    blob_declaration::FileVersionDecision,
    blob_declaration::{PathSymbolRow, SearchCandidateKey},
    declaration_candidates::*,
    error::Result,
    read_ledger::IndexFamily,
    revision_pins::RevisionPin,
    snapshot::*,
    workspace_inputs::*,
};

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub trait AnalyzerStoreDeclarationIndexApi: Send + Sync {
    fn declaration_candidate_rows_by_identifier_for_langs_limited(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        identifier: &str,
        limit: usize,
    ) -> Result<LimitedQueryRows<HydratedCandidateRow>>;
    fn declaration_candidate_rows_by_identifier_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        identifier: &str,
    ) -> Result<Vec<HydratedCandidateRow>>;
    fn declaration_candidate_rows_by_identifier_prefix_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        prefix: &str,
    ) -> Result<Vec<HydratedCandidateRow>>;
    fn declaration_candidate_rows_by_identifiers_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        identifiers: &[&str],
    ) -> Result<Vec<HydratedCandidateRow>>;
    fn declaration_candidate_rows_by_literal_substring_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        substring: &str,
    ) -> Result<Vec<HydratedCandidateRow>>;
    fn declaration_candidate_rows_by_lookup_key_for_langs_limited(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        column: PersistedLookupKey,
        value: &str,
        limit: usize,
    ) -> Result<LimitedQueryRows<HydratedCandidateRow>>;
    fn declaration_candidate_rows_by_lookup_key_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        column: PersistedLookupKey,
        value: &str,
    ) -> Result<Vec<HydratedCandidateRow>>;
    fn declaration_candidate_rows_by_pattern_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        _pattern: &str,
    ) -> Result<Vec<HydratedCandidateRow>>;
    fn declaration_candidate_rows_by_short_name_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        short_name: &str,
    ) -> Result<Vec<HydratedCandidateRow>>;
    fn declaration_candidate_rows_with_primary_ranges_by_kind_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        kind: CodeUnitType,
    ) -> Result<Vec<HydratedCandidatePrimaryRangeRow>>;
    fn declaration_member_rows_for_owner_for_langs_limited(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        owner: &str,
        normalized: bool,
        identifier: &str,
        limit: usize,
    ) -> Result<LimitedQueryRows<HydratedCandidateRow>>;
    fn declaration_member_rows_for_owner_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        owner: &str,
        normalized: bool,
        identifier: &str,
    ) -> Result<Vec<HydratedCandidateRow>>;
    fn declaration_rows_by_package_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        package: &str,
    ) -> Result<Vec<HydratedCandidateRow>>;
    fn declaration_rows_by_package_prefix_page(
        &self,
        lang: &str,
        generation: GenerationId,
        package: &str,
        after: Option<(&str, Oid, i64)>,
        limit: usize,
    ) -> Result<Vec<HydratedCandidateRow>>;
    fn direct_children_for_unit_limited(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        unit: &CodeUnit,
        limit: usize,
    ) -> Result<LimitedQueryRows<HydratedCandidateRow>>;
    fn index_blob_candidates_for_key_at_limited(
        &self,
        listed: &ListedSnapshots,
        lang: &str,
        family: IndexFamily,
        key: &[u8],
        remaining: &mut usize,
        continue_query: &mut dyn FnMut() -> bool,
    ) -> Result<Option<Vec<DefinitionIndexCandidate>>>;
    fn index_blob_candidates_for_key_at(
        &self,
        listed: &ListedSnapshots,
        lang: &str,
        family: IndexFamily,
        key: &[u8],
    ) -> Result<Option<Vec<DefinitionIndexCandidate>>>;
    fn mounted_declaration_rows_for_files(
        &self,
        workspace_snapshots: &WorkspaceSnapshots,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        entries: &[(String, BlobKey)],
    ) -> Result<(Vec<HydratedMountedCandidateRow>, Vec<String>)>;
    fn mounted_declaration_rows_for_langs(
        &self,
        workspace_snapshots: &WorkspaceSnapshots,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
    ) -> Result<(Vec<HydratedMountedCandidateRow>, Vec<String>)>;
    fn mounted_declaration_rows_with_primary_ranges_for_langs(
        &self,
        workspace_snapshots: &WorkspaceSnapshots,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        cancellation: &CancellationToken,
    ) -> Result<Option<(Vec<HydratedMountedCandidatePrimaryRangeRow>, Vec<String>)>>;
    fn declaration_candidate_rows_with_primary_ranges_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
    ) -> Result<Vec<(HydratedCandidateRow, Option<Range>)>>;
    fn path_symbol_rows_by_fqns_set_at_snapshots(
        &self,
        _workspace_snapshots: &WorkspaceSnapshots,
        _langs: &[String],
        _generations: &HashMap<String, GenerationId>,
        _fqns: &[(String, String)],
        _cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<Option<Vec<Vec<(String, PathSymbolRow)>>>> {
        Ok(None)
    }
    fn path_symbol_rows_by_fqns_for_langs_batch_at_snapshots(
        &self,
        workspace_snapshots: &WorkspaceSnapshots,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        fqns: &[(String, String)],
    ) -> Result<Vec<PathSymbolRowsResult>>;
    fn rendered_definition_order_candidate_rows_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        workspace_snapshots: &WorkspaceSnapshots,
        requests: &[RenderedDefinitionRequest],
        include_definition_lookup_units: bool,
        cancellation: Option<&CancellationToken>,
    ) -> Result<RenderedDefinitionCandidateOutcome>;
    fn replace_path_symbol_unit_with_inventory(
        &self,
        workspace_id: &WorkspaceId,
        base_snapshots: &WorkspaceSnapshots,
        base_incarnations: &WorkspaceProjectionIncarnations,
        storage_langs: &[String],
        generations: &HashMap<String, GenerationId>,
        rel_path: &str,
        file_replacement: Option<(&str, Oid, Option<FileVersionDecision>)>,
        path_symbol_replacement: Option<(&str, &PathSymbolRow)>,
        _packages: &[String],
        package_files: &[WorkspacePackageFileRow],
        package_edges: &[WorkspacePackageEdgeRow],
        anchors: &[WorkspaceAnchorRow],
        inventory: Option<&WorkspaceFileDefinitionInventory>,
        withheld_identity: bool,
        refusal: Option<(&str, &WorkspaceSourceRefusalRow)>,
        rust_listing: Option<&RustListingInput>,
    ) -> Result<WorkspaceSnapshots>;
    fn search_candidate_rows_for_keys(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        keys: &[SearchCandidateKey],
        cancellation: Option<&CancellationToken>,
    ) -> Result<LimitedQueryRows<HydratedSearchCandidateRow>>;

    fn pin_current_revision_selection(
        &self,
        snapshots: &[&WorkspaceSnapshotId],
    ) -> Result<RevisionPin>;
    fn pin_revisions(&self, snapshots: &WorkspaceSnapshots) -> Result<RevisionPin>;
    fn replace_semantic_pack_active_set(
        &self,
        members: &[SemanticPackActiveReference],
    ) -> Result<PublishedSemanticPackActiveSet>;
    fn replace_semantic_pack_active_set_before(
        &self,
        members: &[SemanticPackActiveReference],
        not_after: i64,
    ) -> Result<PublishedSemanticPackActiveSet>;
    fn semantic_pack_active_set(&self) -> Result<Option<PublishedSemanticPackActiveSet>>;
}

const _: fn(&dyn crate::store_api::AnalyzerStoreApi) = |store| {
    let _ = |langs: &[String],
             generations: &HashMap<String, GenerationId>,
             identifier: &str,
             limit: usize| {
        store.declaration_candidate_rows_by_identifier_for_langs_limited(
            langs,
            generations,
            identifier,
            limit,
        )
    };
    let _ = |langs: &[String], generations: &HashMap<String, GenerationId>, identifier: &str| {
        store.declaration_candidate_rows_by_identifier_for_langs(langs, generations, identifier)
    };
    let _ = |langs: &[String], generations: &HashMap<String, GenerationId>, prefix: &str| {
        store.declaration_candidate_rows_by_identifier_prefix_for_langs(langs, generations, prefix)
    };
    let _ = |langs: &[String],
             generations: &HashMap<String, GenerationId>,
             identifiers: &[&str]| {
        store.declaration_candidate_rows_by_identifiers_for_langs(langs, generations, identifiers)
    };
    let _ = |langs: &[String], generations: &HashMap<String, GenerationId>, substring: &str| {
        store.declaration_candidate_rows_by_literal_substring_for_langs(
            langs,
            generations,
            substring,
        )
    };
    let _ = |langs: &[String],
             generations: &HashMap<String, GenerationId>,
             column: PersistedLookupKey,
             value: &str,
             limit: usize| {
        store.declaration_candidate_rows_by_lookup_key_for_langs_limited(
            langs,
            generations,
            column,
            value,
            limit,
        )
    };
    let _ = |langs: &[String],
             generations: &HashMap<String, GenerationId>,
             column: PersistedLookupKey,
             value: &str| {
        store.declaration_candidate_rows_by_lookup_key_for_langs(langs, generations, column, value)
    };
    let _ = |langs: &[String], generations: &HashMap<String, GenerationId>, _pattern: &str| {
        store.declaration_candidate_rows_by_pattern_for_langs(langs, generations, _pattern)
    };
    let _ = |langs: &[String], generations: &HashMap<String, GenerationId>, short_name: &str| {
        store.declaration_candidate_rows_by_short_name_for_langs(langs, generations, short_name)
    };
    let _ = |langs: &[String], generations: &HashMap<String, GenerationId>, kind: CodeUnitType| {
        store.declaration_candidate_rows_with_primary_ranges_by_kind_for_langs(
            langs,
            generations,
            kind,
        )
    };
    let _ = |langs: &[String], generations: &HashMap<String, GenerationId>| {
        store.declaration_candidate_rows_with_primary_ranges_for_langs(langs, generations)
    };
    let _ = |langs: &[String],
             generations: &HashMap<String, GenerationId>,
             owner: &str,
             normalized: bool,
             identifier: &str,
             limit: usize| {
        store.declaration_member_rows_for_owner_for_langs_limited(
            langs,
            generations,
            owner,
            normalized,
            identifier,
            limit,
        )
    };
    let _ = |langs: &[String],
             generations: &HashMap<String, GenerationId>,
             owner: &str,
             normalized: bool,
             identifier: &str| {
        store.declaration_member_rows_for_owner_for_langs(
            langs,
            generations,
            owner,
            normalized,
            identifier,
        )
    };
    let _ = |langs: &[String], generations: &HashMap<String, GenerationId>, package: &str| {
        store.declaration_rows_by_package_for_langs(langs, generations, package)
    };
    let _ = |lang: &str,
             generation: GenerationId,
             package: &str,
             after: Option<(&str, Oid, i64)>,
             limit: usize| {
        store.declaration_rows_by_package_prefix_page(lang, generation, package, after, limit)
    };
    let _ = |key: &BlobKey, generation: GenerationId, unit: &CodeUnit, limit: usize| {
        store.direct_children_for_unit_limited(key, generation, unit, limit)
    };
    let _ = |listed: &ListedSnapshots,
             lang: &str,
             family: IndexFamily,
             key: &[u8],
             remaining: &mut usize,
             continue_query: &mut dyn FnMut() -> bool| {
        store.index_blob_candidates_for_key_at_limited(
            listed,
            lang,
            family,
            key,
            remaining,
            continue_query,
        )
    };
    let _ = |listed: &ListedSnapshots, lang: &str, family: IndexFamily, key: &[u8]| {
        store.index_blob_candidates_for_key_at(listed, lang, family, key)
    };
    let _ = |workspace_snapshots: &WorkspaceSnapshots,
             langs: &[String],
             generations: &HashMap<String, GenerationId>,
             entries: &[(String, BlobKey)]| {
        store.mounted_declaration_rows_for_files(workspace_snapshots, langs, generations, entries)
    };
    let _ = |workspace_snapshots: &WorkspaceSnapshots,
             langs: &[String],
             generations: &HashMap<String, GenerationId>| {
        store.mounted_declaration_rows_for_langs(workspace_snapshots, langs, generations)
    };
    let _ = |workspace_snapshots: &WorkspaceSnapshots,
             langs: &[String],
             generations: &HashMap<String, GenerationId>,
             cancellation: &CancellationToken| {
        store.mounted_declaration_rows_with_primary_ranges_for_langs(
            workspace_snapshots,
            langs,
            generations,
            cancellation,
        )
    };
    let _ = |workspace_snapshots: &WorkspaceSnapshots,
             langs: &[String],
             generations: &HashMap<String, GenerationId>,
             fqns: &[(String, String)]| {
        store.path_symbol_rows_by_fqns_for_langs_batch_at_snapshots(
            workspace_snapshots,
            langs,
            generations,
            fqns,
        )
    };
    let _ = |langs: &[String],
             generations: &HashMap<String, GenerationId>,
             workspace_snapshots: &WorkspaceSnapshots,
             requests: &[RenderedDefinitionRequest],
             include_definition_lookup_units: bool,
             cancellation: Option<&CancellationToken>| {
        store.rendered_definition_order_candidate_rows_for_langs(
            langs,
            generations,
            workspace_snapshots,
            requests,
            include_definition_lookup_units,
            cancellation,
        )
    };
    let _ = |workspace_id: &WorkspaceId,
             base_snapshots: &WorkspaceSnapshots,
             base_incarnations: &WorkspaceProjectionIncarnations,
             storage_langs: &[String],
             generations: &HashMap<String, GenerationId>,
             rel_path: &str,
             file_replacement: Option<(&str, Oid, Option<FileVersionDecision>)>,
             path_symbol_replacement: Option<(&str, &PathSymbolRow)>,
             _packages: &[String],
             package_files: &[WorkspacePackageFileRow],
             package_edges: &[WorkspacePackageEdgeRow],
             anchors: &[WorkspaceAnchorRow],
             inventory: Option<&WorkspaceFileDefinitionInventory>,
             refusal: Option<(&str, &WorkspaceSourceRefusalRow)>,
             rust_listing: Option<&RustListingInput>| {
        store.replace_path_symbol_unit_with_inventory(
            workspace_id,
            base_snapshots,
            base_incarnations,
            storage_langs,
            generations,
            rel_path,
            file_replacement,
            path_symbol_replacement,
            _packages,
            package_files,
            package_edges,
            anchors,
            inventory,
            false,
            refusal,
            rust_listing,
        )
    };
    let _ = |langs: &[String],
             generations: &HashMap<String, GenerationId>,
             keys: &[SearchCandidateKey],
             cancellation: Option<&CancellationToken>| {
        store.search_candidate_rows_for_keys(langs, generations, keys, cancellation)
    };
    let _ = |snapshots: &[&WorkspaceSnapshotId]| store.pin_current_revision_selection(snapshots);
    let _ = |snapshots: &WorkspaceSnapshots| store.pin_revisions(snapshots);
    let _ =
        |members: &[SemanticPackActiveReference]| store.replace_semantic_pack_active_set(members);
    let _ = || store.semantic_pack_active_set();
};

use crate::store_active_models::{PublishedSemanticPackActiveSet, SemanticPackActiveReference};
