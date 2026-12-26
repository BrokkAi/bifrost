use super::{AnalyzerStore, csharp_compilation::SelectedCSharpCompilations};
use brokk_bifrost_resolution::store_csharp_api::*;
use brokk_bifrost_store_api::{
    error::Result,
    snapshot::{GenerationId, WorkspaceId, WorkspaceSnapshotId},
};
impl SelectedCSharpCompilationsApi for SelectedCSharpCompilations<'_> {
    fn input_digest(&self) -> [u8; 32] {
        SelectedCSharpCompilations::input_digest(self)
    }
    fn configurations(&self) -> Result<Vec<SelectedCSharpCompilationConfiguration>> {
        SelectedCSharpCompilations::configurations(self)
    }
    fn membership_capped(&self) -> bool {
        SelectedCSharpCompilations::membership_capped(self)
    }
    fn metadata(&self, compilation_id: i64) -> Result<Option<CSharpCompilationMetadata>> {
        SelectedCSharpCompilations::metadata(self, compilation_id)
    }
    fn membership_complete(&self) -> Result<bool> {
        SelectedCSharpCompilations::membership_complete(self)
    }
    fn compilations_of(&self, rel_path: &str) -> Result<Option<CSharpMembership>> {
        SelectedCSharpCompilations::compilations_of(self, rel_path)
    }
    fn open_inventories(&self, compilation: i64) -> Result<Vec<CSharpOpenInventory>> {
        SelectedCSharpCompilations::open_inventories(self, compilation)
    }
    fn inventory_gaps(&self, compilation: i64) -> Result<Vec<CSharpCompilationGap>> {
        SelectedCSharpCompilations::inventory_gaps(self, compilation)
    }
    fn referenced_closure(&self, root: i64) -> Result<(Vec<i64>, bool)> {
        SelectedCSharpCompilations::referenced_closure(self, root)
    }
    fn visible_closure(&self, root: i64) -> Result<Vec<i64>> {
        SelectedCSharpCompilations::visible_closure(self, root)
    }
    fn project_count(&self) -> Result<usize> {
        SelectedCSharpCompilations::project_count(self)
    }
    fn includes_selected(&self) -> Result<bool> {
        SelectedCSharpCompilations::includes_selected(self)
    }
    fn gaps(&self) -> Result<Vec<CSharpCompilationGap>> {
        SelectedCSharpCompilations::gaps(self)
    }
}
impl AnalyzerStoreCsharpApi for AnalyzerStore {
    fn new_csharp_rule_index_handle(&self) -> std::sync::Arc<dyn CSharpRuleIndexHandleApi> {
        std::sync::Arc::new(super::csharp_compilation::CSharpRuleIndexHandle::default())
    }
    fn csharp_owner_environment(
        &self,
        captured: CSharpCompilationSetRef,
        compilation_id: i64,
    ) -> Result<Option<CSharpOwnerEnvironment>> {
        AnalyzerStore::csharp_owner_environment(self, captured, compilation_id)
    }
    fn csharp_selected_compilation_set(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<Option<CSharpCompilationSetRef>> {
        AnalyzerStore::csharp_selected_compilation_set(self, snapshot)
    }
    fn csharp_selected_unseen_branch_census(
        &self,
        snapshot: &WorkspaceSnapshotId,
        captured_generation: GenerationId,
        overlay_paths: &[String],
    ) -> Result<SelectedUnseenBranchCensus> {
        AnalyzerStore::csharp_selected_unseen_branch_census(
            self,
            snapshot,
            captured_generation,
            overlay_paths,
        )
    }
    fn derive_csharp_compilation_set(
        &self,
        workspace_id: &WorkspaceId,
        generation: GenerationId,
        captured: &[CSharpCapturedConfigurationInput<'_>],
        unavailable: &[crate::analyzer::store::UnavailableConfigurationInput],
    ) -> Result<Option<CSharpCompilationSetRef>> {
        AnalyzerStore::derive_csharp_compilation_set_from_inputs(
            self,
            workspace_id,
            generation,
            captured,
            unavailable,
        )
    }
    fn selected_csharp_compilations_api(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<Option<Box<dyn SelectedCSharpCompilationsApi + '_>>> {
        AnalyzerStore::selected_csharp_compilations(self, snapshot).map(|selected| {
            selected.map(|value| Box::new(value) as Box<dyn SelectedCSharpCompilationsApi>)
        })
    }
}
