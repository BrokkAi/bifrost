/// A selected Rust binding read either has a published roster or must be prepared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustBindingRead<T> {
    NotPrepared,
    Ready(T),
}

#[derive(Debug)]
#[doc(hidden)]
pub struct RustSummaryPackageRow {
    #[doc(hidden)]
    pub rel_path: String,
    #[doc(hidden)]
    pub package_components: Vec<String>,
    #[doc(hidden)]
    pub crate_name: String,
    #[doc(hidden)]
    pub target_kind: String,
    /// The content the member has in the reader's selection: the revision's
    /// blob for the disk readers, the selected mount's blob (overlay content
    /// included) for the selected readers. `None` when the selection mounts
    /// no content at the path, as for a masked or removed file.
    #[doc(hidden)]
    pub blob_oid: Option<String>,
    #[doc(hidden)]
    pub is_root_member: bool,
    /// Every persisted placement of the member is unplaced by the selection
    /// (a removed, retargeted or gated declaring edge), so the persisted
    /// unit no longer proves the member belongs to it.
    #[doc(hidden)]
    pub unplaced_by_selection: bool,
}

/// One selected Rust source file in one unit, and the manifest of that unit's
/// Cargo target; `None` for a detached unit.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct RustCargoFileOwnerRow {
    #[doc(hidden)]
    pub rel_path: String,
    #[doc(hidden)]
    pub manifest_rel_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum RustCargoFileOwners {
    Unpublished,
    Complete(Vec<RustCargoFileOwnerRow>),
    Partial(Vec<RustCargoFileOwnerRow>),
}

#[derive(Debug)]
#[doc(hidden)]
pub struct RustSummaryBindingSurfaceRow {
    #[doc(hidden)]
    pub member_ordinal: i64,
    #[doc(hidden)]
    pub route_ordinal: i64,
    #[doc(hidden)]
    pub rel_path: String,
    #[doc(hidden)]
    pub module_path: String,
    #[doc(hidden)]
    pub name: String,
    #[doc(hidden)]
    pub namespace: String,
    #[doc(hidden)]
    pub visibility_kind: String,
    #[doc(hidden)]
    pub visibility_crate_root: Option<String>,
    #[doc(hidden)]
    pub visibility_module_path: Option<String>,
    #[doc(hidden)]
    pub origin_file: String,
    #[doc(hidden)]
    pub origin_root_components: String,
    #[doc(hidden)]
    pub origin_module_path: String,
    #[doc(hidden)]
    pub origin_name: String,
    #[doc(hidden)]
    pub root_components: String,
    #[doc(hidden)]
    pub route_name: String,
    #[doc(hidden)]
    pub route_file: String,
    #[doc(hidden)]
    pub source_import_id: Option<i64>,
    #[doc(hidden)]
    pub source_import_ordinal: Option<i64>,
    #[doc(hidden)]
    pub route_source_import_id: Option<i64>,
    #[doc(hidden)]
    pub route_source_import_ordinal: Option<i64>,
    #[doc(hidden)]
    pub root_crate_name: Option<String>,
    #[doc(hidden)]
    pub root_target_kind: Option<String>,
    #[doc(hidden)]
    pub edge_crate_name: Option<String>,
    #[doc(hidden)]
    pub edge_target_kind: Option<String>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub struct RustSummaryBindingCompletenessRow {
    #[doc(hidden)]
    pub summary_id: i64,
    #[doc(hidden)]
    pub rel_path: String,
    #[doc(hidden)]
    pub package_components: String,
    #[doc(hidden)]
    pub root_components: String,
    #[doc(hidden)]
    pub complete: bool,
}

#[derive(Debug)]
#[doc(hidden)]
pub struct RustSummaryModuleCandidateRow {
    #[doc(hidden)]
    pub candidate_ordinal: usize,
    #[doc(hidden)]
    pub present: bool,
    #[doc(hidden)]
    pub rel_path: Option<String>,
}

#[derive(Debug)]
#[doc(hidden)]
pub struct RustSummaryCargoRouteRow {
    #[doc(hidden)]
    pub unit_key: [u8; 32],
    #[doc(hidden)]
    pub manifest_rel_path: Option<String>,
    #[doc(hidden)]
    pub target_kind: String,
    #[doc(hidden)]
    pub crate_name: String,
    #[doc(hidden)]
    pub edition: String,
    #[doc(hidden)]
    pub development_capable: bool,
    #[doc(hidden)]
    pub root_rel_path: Option<String>,
    #[doc(hidden)]
    pub root_package_components: Option<Vec<String>>,
    #[doc(hidden)]
    pub dependency_extern_name: Option<String>,
    #[doc(hidden)]
    pub dependency_kind: Option<String>,
    #[doc(hidden)]
    pub dependency_boundary: Option<String>,
    #[doc(hidden)]
    pub dependency_unit_key: Option<[u8; 32]>,
    #[doc(hidden)]
    pub dependency_target_kind: Option<String>,
    #[doc(hidden)]
    pub dependency_root_rel_path: Option<String>,
    #[doc(hidden)]
    pub dependency_root_package_components: Option<Vec<String>>,
    #[doc(hidden)]
    pub dependency_manifest_rel_path: Option<String>,
}
