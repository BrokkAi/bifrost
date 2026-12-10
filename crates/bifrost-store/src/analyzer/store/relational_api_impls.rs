//! Concrete forwarding for SQL-free relational definition queries.
use super::*;
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::analyzer::{
    RelationalDefinitionRequest, RelationalDefinitionValue, RelationalName,
};
use brokk_bifrost_resolution::store_relational_api::AnalyzerStoreRelationalApi;
use brokk_bifrost_store_api::{
    declaration::{DeclarationPlacementOverlay, DefinitionOrderRow, RelationalStoreOutcome},
    language_adapter::StoreLanguageAdapter,
};
use std::path::Path;

#[allow(clippy::too_many_arguments)]
impl AnalyzerStoreRelationalApi for AnalyzerStore {
    fn relational_definition_values(
        &self,
        adapter: &dyn StoreLanguageAdapter,
        project_root: &Path,
        generations: &HashMap<String, GenerationId>,
        storage_languages: &[String],
        workspace_snapshots: &WorkspaceSnapshots,
        requests: &[RelationalDefinitionRequest],
        cancellation: &CancellationToken,
        candidate_fq: &CandidateFqMemo,
        merge_overlay: &mut dyn FnMut(&mut [RelationalDefinitionValue]),
    ) -> Result<RelationalStoreOutcome> {
        AnalyzerStore::relational_definition_values(
            self,
            adapter,
            project_root,
            generations,
            storage_languages,
            workspace_snapshots,
            requests,
            cancellation,
            candidate_fq,
            merge_overlay,
        )
    }

    fn relational_definition_values_with_placement_overlay(
        &self,
        adapter: &dyn StoreLanguageAdapter,
        project_root: &Path,
        generations: &HashMap<String, GenerationId>,
        storage_languages: &[String],
        workspace_snapshots: &WorkspaceSnapshots,
        requests: &[RelationalDefinitionRequest],
        cancellation: &CancellationToken,
        candidate_fq: &CandidateFqMemo,
        placement_overlay: Option<&dyn DeclarationPlacementOverlay>,
        merge_overlay: &mut dyn FnMut(&mut [RelationalDefinitionValue]),
    ) -> Result<RelationalStoreOutcome> {
        AnalyzerStore::relational_definition_values_with_placement_overlay(
            self,
            adapter,
            project_root,
            generations,
            storage_languages,
            workspace_snapshots,
            requests,
            cancellation,
            candidate_fq,
            placement_overlay,
            merge_overlay,
        )
    }

    fn relational_exact_definition_order_rows(
        &self,
        adapter: &dyn StoreLanguageAdapter,
        project_root: &Path,
        generations: &HashMap<String, GenerationId>,
        storage_languages: &[String],
        workspace_snapshots: &WorkspaceSnapshots,
        names: &[RelationalName],
        cancellation: &CancellationToken,
        candidate_fq: &CandidateFqMemo,
    ) -> Result<Option<Vec<Vec<DefinitionOrderRow>>>> {
        AnalyzerStore::relational_exact_definition_order_rows(
            self,
            adapter,
            project_root,
            generations,
            storage_languages,
            workspace_snapshots,
            names,
            cancellation,
            candidate_fq,
        )
    }
}
