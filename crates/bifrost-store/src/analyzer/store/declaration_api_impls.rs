//! Concrete forwarding for analyzer declaration capabilities.
use super::*;
impl brokk_bifrost_resolution::store_declaration_api::AnalyzerStoreDeclarationIndexApi
    for AnalyzerStore
{
    fn declaration_candidate_rows_by_identifier_for_langs_limited(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        identifier: &str,
        limit: usize,
    ) -> Result<LimitedQueryRows<HydratedCandidateRow>> {
        AnalyzerStore::declaration_candidate_rows_by_identifier_for_langs_limited(
            self,
            langs,
            generations,
            identifier,
            limit,
        )
    }
    fn declaration_candidate_rows_by_identifier_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        identifier: &str,
    ) -> Result<Vec<HydratedCandidateRow>> {
        AnalyzerStore::declaration_candidate_rows_by_identifier_for_langs(
            self,
            langs,
            generations,
            identifier,
        )
    }
    fn declaration_candidate_rows_by_identifier_prefix_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        prefix: &str,
    ) -> Result<Vec<HydratedCandidateRow>> {
        AnalyzerStore::declaration_candidate_rows_by_identifier_prefix_for_langs(
            self,
            langs,
            generations,
            prefix,
        )
    }
    fn declaration_candidate_rows_by_identifiers_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        identifiers: &[&str],
    ) -> Result<Vec<HydratedCandidateRow>> {
        AnalyzerStore::declaration_candidate_rows_by_identifiers_for_langs(
            self,
            langs,
            generations,
            identifiers,
        )
    }
    fn declaration_candidate_rows_by_literal_substring_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        substring: &str,
    ) -> Result<Vec<HydratedCandidateRow>> {
        AnalyzerStore::declaration_candidate_rows_by_literal_substring_for_langs(
            self,
            langs,
            generations,
            substring,
        )
    }
    fn declaration_candidate_rows_by_lookup_key_for_langs_limited(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        column: PersistedLookupKey,
        value: &str,
        limit: usize,
    ) -> Result<LimitedQueryRows<HydratedCandidateRow>> {
        AnalyzerStore::declaration_candidate_rows_by_lookup_key_for_langs_limited(
            self,
            langs,
            generations,
            column,
            value,
            limit,
        )
    }
    fn declaration_candidate_rows_by_lookup_key_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        column: PersistedLookupKey,
        value: &str,
    ) -> Result<Vec<HydratedCandidateRow>> {
        AnalyzerStore::declaration_candidate_rows_by_lookup_key_for_langs(
            self,
            langs,
            generations,
            column,
            value,
        )
    }
    fn declaration_candidate_rows_by_pattern_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        _pattern: &str,
    ) -> Result<Vec<HydratedCandidateRow>> {
        AnalyzerStore::declaration_candidate_rows_by_pattern_for_langs(
            self,
            langs,
            generations,
            _pattern,
        )
    }
    fn declaration_candidate_rows_by_short_name_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        short_name: &str,
    ) -> Result<Vec<HydratedCandidateRow>> {
        AnalyzerStore::declaration_candidate_rows_by_short_name_for_langs(
            self,
            langs,
            generations,
            short_name,
        )
    }
    fn declaration_candidate_rows_with_primary_ranges_by_kind_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        kind: CodeUnitType,
    ) -> Result<Vec<HydratedCandidatePrimaryRangeRow>> {
        AnalyzerStore::declaration_candidate_rows_with_primary_ranges_by_kind_for_langs(
            self,
            langs,
            generations,
            kind,
        )
    }
    fn declaration_member_rows_for_owner_for_langs_limited(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        owner: &str,
        normalized: bool,
        identifier: &str,
        limit: usize,
    ) -> Result<LimitedQueryRows<HydratedCandidateRow>> {
        AnalyzerStore::declaration_member_rows_for_owner_for_langs_limited(
            self,
            langs,
            generations,
            owner,
            normalized,
            identifier,
            limit,
        )
    }
    fn declaration_member_rows_for_owner_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        owner: &str,
        normalized: bool,
        identifier: &str,
    ) -> Result<Vec<HydratedCandidateRow>> {
        AnalyzerStore::declaration_member_rows_for_owner_for_langs(
            self,
            langs,
            generations,
            owner,
            normalized,
            identifier,
        )
    }
    fn declaration_rows_by_package_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        package: &str,
    ) -> Result<Vec<HydratedCandidateRow>> {
        AnalyzerStore::declaration_rows_by_package_for_langs(self, langs, generations, package)
    }
    fn declaration_rows_by_package_prefix_page(
        &self,
        lang: &str,
        generation: GenerationId,
        package: &str,
        after: Option<(&str, Oid, i64)>,
        limit: usize,
    ) -> Result<Vec<HydratedCandidateRow>> {
        AnalyzerStore::declaration_rows_by_package_prefix_page(
            self, lang, generation, package, after, limit,
        )
    }
    fn direct_children_for_unit_limited(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        unit: &CodeUnit,
        limit: usize,
    ) -> Result<LimitedQueryRows<HydratedCandidateRow>> {
        AnalyzerStore::direct_children_for_unit_limited(self, key, generation, unit, limit)
    }
    fn index_blob_candidates_for_key_at_limited(
        &self,
        listed: &ListedSnapshots,
        lang: &str,
        family: IndexFamily,
        key: &[u8],
        remaining: &mut usize,
        continue_query: &mut dyn FnMut() -> bool,
    ) -> Result<Option<Vec<DefinitionIndexCandidate>>> {
        AnalyzerStore::index_blob_candidates_for_key_at_limited(
            self,
            listed,
            lang,
            family,
            key,
            remaining,
            continue_query,
        )
    }
    fn index_blob_candidates_for_key_at(
        &self,
        listed: &ListedSnapshots,
        lang: &str,
        family: IndexFamily,
        key: &[u8],
    ) -> Result<Option<Vec<DefinitionIndexCandidate>>> {
        AnalyzerStore::index_blob_candidates_for_key_at(self, listed, lang, family, key)
    }
    fn mounted_declaration_rows_for_files(
        &self,
        workspace_snapshots: &WorkspaceSnapshots,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        entries: &[(String, BlobKey)],
    ) -> Result<(Vec<HydratedMountedCandidateRow>, Vec<String>)> {
        AnalyzerStore::mounted_declaration_rows_for_files(
            self,
            workspace_snapshots,
            langs,
            generations,
            entries,
        )
    }
    fn mounted_declaration_rows_for_langs(
        &self,
        workspace_snapshots: &WorkspaceSnapshots,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
    ) -> Result<(Vec<HydratedMountedCandidateRow>, Vec<String>)> {
        AnalyzerStore::mounted_declaration_rows_for_langs(
            self,
            workspace_snapshots,
            langs,
            generations,
        )
    }
    fn mounted_declaration_rows_with_primary_ranges_for_langs(
        &self,
        workspace_snapshots: &WorkspaceSnapshots,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        cancellation: &CancellationToken,
    ) -> Result<Option<(Vec<HydratedMountedCandidatePrimaryRangeRow>, Vec<String>)>> {
        AnalyzerStore::mounted_declaration_rows_with_primary_ranges_for_langs(
            self,
            workspace_snapshots,
            langs,
            generations,
            cancellation,
        )
    }
    fn declaration_candidate_rows_with_primary_ranges_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
    ) -> Result<Vec<(HydratedCandidateRow, Option<Range>)>> {
        AnalyzerStore::declaration_candidate_rows_with_primary_ranges_for_langs(
            self,
            langs,
            generations,
        )
    }
    fn path_symbol_rows_by_fqns_set_at_snapshots(
        &self,
        workspace_snapshots: &WorkspaceSnapshots,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        fqns: &[(String, String)],
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<Option<Vec<Vec<(String, PathSymbolRow)>>>> {
        AnalyzerStore::path_symbol_rows_by_fqns_set_at_snapshots(
            self,
            workspace_snapshots,
            langs,
            generations,
            fqns,
            cancellation,
        )
    }
    fn path_symbol_rows_by_fqns_for_langs_batch_at_snapshots(
        &self,
        workspace_snapshots: &WorkspaceSnapshots,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        fqns: &[(String, String)],
    ) -> Result<Vec<PathSymbolRowsResult>> {
        AnalyzerStore::path_symbol_rows_by_fqns_for_langs_batch_at_snapshots(
            self,
            workspace_snapshots,
            langs,
            generations,
            fqns,
        )
    }
    fn rendered_definition_order_candidate_rows_for_langs(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        workspace_snapshots: &WorkspaceSnapshots,
        requests: &[RenderedDefinitionRequest],
        include_definition_lookup_units: bool,
        cancellation: Option<&CancellationToken>,
    ) -> Result<RenderedDefinitionCandidateOutcome> {
        AnalyzerStore::rendered_definition_order_candidate_rows_for_langs(
            self,
            langs,
            generations,
            workspace_snapshots,
            requests,
            include_definition_lookup_units,
            cancellation,
        )
    }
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
    ) -> Result<WorkspaceSnapshots> {
        AnalyzerStore::replace_path_symbol_unit_with_inventory(
            self,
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
            withheld_identity,
            refusal,
            rust_listing,
        )
    }
    fn search_candidate_rows_for_keys(
        &self,
        langs: &[String],
        generations: &HashMap<String, GenerationId>,
        keys: &[SearchCandidateKey],
        cancellation: Option<&CancellationToken>,
    ) -> Result<LimitedQueryRows<HydratedSearchCandidateRow>> {
        AnalyzerStore::search_candidate_rows_for_keys(self, langs, generations, keys, cancellation)
    }

    fn pin_current_revision_selection(
        &self,
        snapshots: &[&WorkspaceSnapshotId],
    ) -> Result<RevisionPin> {
        AnalyzerStore::pin_current_revision_selection(self, snapshots.iter().copied())
    }
    fn pin_revisions(&self, snapshots: &WorkspaceSnapshots) -> Result<RevisionPin> {
        AnalyzerStore::pin_revisions(self, snapshots)
    }
    fn replace_semantic_pack_active_set(
        &self,
        members: &[SemanticPackActiveReference],
    ) -> Result<PublishedSemanticPackActiveSet> {
        AnalyzerStore::replace_semantic_pack_active_set(self, members)
    }
    fn replace_semantic_pack_active_set_before(
        &self,
        members: &[SemanticPackActiveReference],
        not_after: i64,
    ) -> Result<PublishedSemanticPackActiveSet> {
        AnalyzerStore::replace_semantic_pack_active_set_before(self, members, not_after)
    }
    fn semantic_pack_active_set(&self) -> Result<Option<PublishedSemanticPackActiveSet>> {
        AnalyzerStore::semantic_pack_active_set(self)
    }
}
