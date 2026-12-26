//! SQL-free selected C# compilation capabilities.
use brokk_bifrost_store_api::{
    csharp_compilation::UnseenBranchFile,
    error::Result,
    snapshot::{GenerationId, WorkspaceId, WorkspaceSnapshotId},
};
#[derive(Debug, PartialEq, Eq)]
pub struct CSharpOwnerEnvironment {
    pub owner_key: String,
    pub symbols: Vec<String>,
    pub named_open: Vec<String>,
    pub closed: bool,
    pub open_reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CSharpCompilationSetRef {
    pub id: i64,
    pub output_digest: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct SelectedCSharpCompilationConfiguration {
    pub project_path: Option<String>,
    pub configuration: String,
    pub target_framework: Option<String>,
    pub symbols: Vec<String>,
    pub named_open: Vec<String>,
    pub closed: bool,
    pub open_reason: Option<String>,
}

#[derive(Debug)]
pub struct SelectedUnseenBranchCensus {
    pub uncertified_count: u64,
    pub sample: Vec<String>,
    pub rows: Vec<UnseenBranchFile>,
}

#[derive(Debug, Default, PartialEq, Clone)]
pub struct CSharpCompilationMetadata {
    /// None when configuration cannot establish an assembly name (including a loose compilation).
    pub assembly_name: Option<String>,
    pub global_usings: Vec<CSharpGlobalUsing>,
    pub global_usings_complete: bool,
    pub internals_visible_to: Vec<String>,
    pub internals_visible_to_complete: bool,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct CSharpGlobalUsing(pub String, pub Vec<String>, pub Option<String>, pub String);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CSharpCompilationGap {
    pub code: String,
    pub path: String,
    pub evidence: String,
}

#[derive(Debug)]
pub struct CSharpOpenInventory {
    pub compilation_id: i64,
    pub project_path: Option<String>,
    pub gaps: Vec<CSharpCompilationGap>,
}

#[derive(Debug, Default)]
pub struct CSharpMembership {
    pub proven: Vec<i64>,
    pub open: Vec<CSharpOpenPlacement>,
}

#[derive(Debug)]
pub struct CSharpOpenPlacement {
    pub compilation_id: i64,
    pub project_path: Option<String>,
    pub regions: CSharpOpenRegions,
}

#[derive(Debug)]
pub struct CSharpOpenRegion {
    pub kind: String,
    pub rel_path: String,
    pub gaps: Vec<CSharpCompilationGap>,
}

/// Shared region storage stays with the implementation, without exposing SQL.
pub trait CSharpOpenRegionsApi: std::fmt::Debug + Send + Sync {
    fn iter(&self) -> Box<dyn Iterator<Item = &CSharpOpenRegion> + '_>;
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool;
}
/// Request-local shared region view.
#[derive(Debug)]
pub struct CSharpOpenRegions(pub Box<dyn CSharpOpenRegionsApi>);
impl CSharpOpenRegions {
    pub fn iter(&self) -> Box<dyn Iterator<Item = &CSharpOpenRegion> + '_> {
        self.0.iter()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
impl std::ops::Index<usize> for CSharpOpenRegions {
    type Output = CSharpOpenRegion;
    fn index(&self, index: usize) -> &Self::Output {
        self.iter().nth(index).expect("open region index in bounds")
    }
}
/// Selected rules retain their read guard in the store implementation.
pub trait SelectedCSharpCompilationsApi {
    fn input_digest(&self) -> [u8; 32];
    fn configurations(&self) -> Result<Vec<SelectedCSharpCompilationConfiguration>>;
    fn membership_capped(&self) -> bool;
    fn metadata(&self, compilation_id: i64) -> Result<Option<CSharpCompilationMetadata>>;
    fn membership_complete(&self) -> Result<bool>;
    fn compilations_of(&self, rel_path: &str) -> Result<Option<CSharpMembership>>;
    fn open_inventories(&self, compilation: i64) -> Result<Vec<CSharpOpenInventory>>;
    fn inventory_gaps(&self, compilation: i64) -> Result<Vec<CSharpCompilationGap>>;
    fn referenced_closure(&self, root: i64) -> Result<(Vec<i64>, bool)>;
    fn visible_closure(&self, root: i64) -> Result<Vec<i64>>;
    fn project_count(&self) -> Result<usize>;
    fn includes_selected(&self) -> Result<bool>;
    fn gaps(&self) -> Result<Vec<CSharpCompilationGap>>;
}

/// Exact captured configuration values consumed by C# compilation derivation.
#[derive(Clone, Copy)]
pub struct CSharpCapturedConfigurationInput<'a> {
    pub relative_path: &'a str,
    pub content_oid: brokk_bifrost_store_api::Oid,
    pub source_bytes: &'a [u8],
    pub file_present: bool,
}

/// Opaque store-owned C# rule-index cache handle carried inside `ParseRulesState`.
#[doc(hidden)]
pub trait CSharpRuleIndexHandleApi: std::fmt::Debug + Send + Sync {
    fn closed_owners_for_path(
        &self,
        store: &dyn crate::store_api::AnalyzerStoreApi,
        set: i64,
        digest: [u8; 32],
        rel_path: &str,
    ) -> Result<Option<Vec<i64>>>;
}

/// C# compilation preparation and selected read capabilities.
pub trait AnalyzerStoreCsharpApi: Send + Sync {
    fn new_csharp_rule_index_handle(&self) -> std::sync::Arc<dyn CSharpRuleIndexHandleApi>;
    fn csharp_owner_environment(
        &self,
        captured: CSharpCompilationSetRef,
        compilation_id: i64,
    ) -> Result<Option<CSharpOwnerEnvironment>>;
    fn csharp_selected_compilation_set(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<Option<CSharpCompilationSetRef>>;
    fn csharp_selected_unseen_branch_census(
        &self,
        snapshot: &WorkspaceSnapshotId,
        captured_generation: GenerationId,
        overlay_paths: &[String],
    ) -> Result<SelectedUnseenBranchCensus>;
    fn derive_csharp_compilation_set(
        &self,
        workspace_id: &WorkspaceId,
        generation: GenerationId,
        captured: &[CSharpCapturedConfigurationInput<'_>],
        unavailable: &[crate::workspace_inputs::UnavailableConfigurationInput],
    ) -> Result<Option<CSharpCompilationSetRef>>;
    fn selected_csharp_compilations_api(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<Option<Box<dyn SelectedCSharpCompilationsApi + '_>>>;
}
const _: fn(
    &dyn crate::store_api::AnalyzerStoreApi,
    &WorkspaceSnapshotId,
    &WorkspaceId,
    GenerationId,
    CSharpCompilationSetRef,
) = |store, snapshot, workspace, generation, captured| {
    let _ = store.new_csharp_rule_index_handle();
    let _ = store.csharp_owner_environment(captured, 0);
    let _ = store.csharp_selected_compilation_set(snapshot);
    let _ = store.csharp_selected_unseen_branch_census(snapshot, generation, &[]);
    let _ = store.derive_csharp_compilation_set(workspace, generation, &[], &[]);
    let _ = store.selected_csharp_compilations_api(snapshot);
};
