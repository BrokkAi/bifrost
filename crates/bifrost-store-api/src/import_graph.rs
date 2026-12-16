use brokk_bifrost_core::analyzer::reuse_verdict::{CarriesReuseVerdict, ReuseVerdict};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum WorkspaceImportDirection {
    Forward,
    Reverse,
}

#[derive(Debug)]
#[doc(hidden)]
pub struct WorkspaceImportGraphRead {
    pub rows_read: usize,
    pub edges: Vec<(String, String)>,
    pub gaps: Vec<(
        String,
        Vec<brokk_bifrost_core::analyzer::capabilities::ImportSourceGap>,
    )>,
    pub gap_charges: Vec<brokk_bifrost_core::retention_budget::AllocationCharge>,
    pub exhausted: bool,
    pub retention_refused: bool,
    /// The verdict of the edge-limit refusal that set `exhausted`, carried to
    /// the caller that captures the adjacency.
    pub reuse: ReuseVerdict,
}

impl CarriesReuseVerdict for WorkspaceImportGraphRead {
    fn reuse_verdict(&self) -> ReuseVerdict {
        self.reuse
    }
}

#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct WorkspaceImportGraphSource {
    pub source_path: String,
    /// None retains the existing value; Some replaces it, including empty.
    pub gaps: Option<Vec<brokk_bifrost_core::analyzer::capabilities::ImportSourceGap>>,
    pub source_identity: [u8; 32],
    pub module_path_keys: Vec<String>,
    pub complete_resolution_dependencies: bool,
    pub input_digests: Option<brokk_bifrost_core::analyzer::capabilities::ImportGraphInputDigests>,
    /// Present only for changed files whose provider supplied current
    /// structured binding rows for the name-level cutoff.
    pub binding_surface: Option<Vec<WorkspaceImportGraphBinding>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct WorkspaceImportGraphBinding {
    pub module_path: String,
    pub name: String,
    pub namespace: String,
    pub visibility_kind: String,
    pub visibility_scope: String,
    pub origin_path: String,
    pub origin_module_path: String,
    pub origin_name: String,
    pub route_path: String,
}

impl WorkspaceImportGraphBinding {
    #[doc(hidden)]
    pub fn from_provider_surface(
        binding: brokk_bifrost_core::analyzer::capabilities::ImportGraphBindingSurface,
    ) -> Vec<Self> {
        let route_paths = binding
            .route_files
            .iter()
            .map(brokk_bifrost_core::path_utils::rel_path_string)
            .collect::<Vec<_>>();
        assert!(
            !route_paths.is_empty(),
            "effective Rust bindings retain at least their origin route"
        );
        route_paths
            .into_iter()
            .map(|route_path| Self {
                module_path: binding.module_path.clone(),
                name: binding.name.clone(),
                namespace: binding.namespace.clone(),
                visibility_kind: binding.visibility_kind.clone(),
                visibility_scope: binding.visibility_scope.clone(),
                origin_path: brokk_bifrost_core::path_utils::rel_path_string(&binding.origin_file),
                origin_module_path: binding.origin_module_path.clone(),
                origin_name: binding.origin_name.clone(),
                route_path,
            })
            .collect()
    }
}

#[derive(Debug)]
#[doc(hidden)]
pub struct WorkspaceImportGraphEdge {
    pub importer_path: String,
    pub import_ordinal: u32,
    pub target_path: String,
    pub provenance_json: String,
    pub route_dependencies: Vec<String>,
}

#[derive(Debug)]
#[doc(hidden)]
pub struct WorkspaceImportGraphDependencies {
    pub importer_path: String,
    pub lookups: Vec<(u32, String, String)>,
    pub missing_module_path_keys: Vec<(u32, String)>,
}

#[derive(Debug)]
#[doc(hidden)]
pub struct WorkspaceImportGraphRefreshPlan {
    pub current: bool,
    pub full_rebuild: bool,
    pub previous_identity: Option<[u8; 32]>,
    pub previous_resolver_identity: Option<[u8; 32]>,
    pub changed_module_path_keys: Vec<String>,
    /// Importers whose source content changed, or every current source for a
    /// full rebuild. Every import in these files must be replaced.
    pub dirty_importer_paths: Vec<String>,
    /// Exact Rust imports invalidated by a consulted file or missing module
    /// key. Their sibling imports remain reusable.
    pub dirty_import_ordinals: Vec<(String, u32)>,
    /// Exact imports whose consulted-file or missing-module lookup rows
    /// changed. Route-only invalidation keeps these lookup rows in place.
    pub dirty_lookup_ordinals: Vec<(String, u32)>,
    pub changed_source_paths: Vec<String>,
    pub removed_source_paths: Vec<String>,
}
