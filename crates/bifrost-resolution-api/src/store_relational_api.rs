//! SQL-free relational definition queries.
use std::path::Path;

use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::analyzer::{
    RelationalDefinitionRequest, RelationalDefinitionValue, RelationalName,
};
use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_store_api::{
    candidate_fq_memo::CandidateFqMemo,
    declaration::{DeclarationPlacementOverlay, DefinitionOrderRow, RelationalStoreOutcome},
    error::Result,
    language_adapter::StoreLanguageAdapter,
    snapshot::{GenerationId, WorkspaceSnapshots},
};

/// Relational definition reads through one reader and one SQLite snapshot.
///
/// `None`/`Cancelled` means cancellation: no prefix of a batch is ever
/// presented as a complete answer.
#[allow(clippy::too_many_arguments)]
pub trait AnalyzerStoreRelationalApi: Send + Sync {
    /// Execute already-deduplicated relational requests. `merge_overlay` sees
    /// the complete values before the batch commits.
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
    ) -> Result<RelationalStoreOutcome>;

    /// [`Self::relational_definition_values`] under an optional request-local
    /// declaration placement overlay.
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
    ) -> Result<RelationalStoreOutcome>;

    /// The ordering payload (first source position) of the exact-name
    /// definitions of each name, one row list per name. `None` is cancellation.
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
    ) -> Result<Option<Vec<Vec<DefinitionOrderRow>>>>;
}
