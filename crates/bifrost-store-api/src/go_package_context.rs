use crate::snapshot::WorkspaceProjectionIncarnation;
#[cfg(debug_assertions)]
use std::collections::BTreeSet;
#[cfg(debug_assertions)]
use std::path::PathBuf;

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
#[doc(hidden)]
pub struct GoContextIdentity {
    pub selection_id: i64,
    pub revision: i64,
    pub context_id: i64,
    pub publication_digest: [u8; 32],
}

#[derive(Debug, Eq, PartialEq)]
#[doc(hidden)]
pub enum GoContextHeadStatus {
    Current,
    Withdrawn,
    Cancelled,
}

/// The first disagreement between the disk input domain and the selected
/// revision, reported with a refused publication.
#[derive(Debug, Clone, Eq, PartialEq)]
#[doc(hidden)]
pub enum GoInputChange {
    /// The revision selects or refuses an input the disk listing omits.
    Unlisted { kind: String, path: String },
    /// The revision selects or refuses an input that no longer exists.
    Missing { kind: String, path: String },
    /// A recorded input that now resolves outside the workspace, so the
    /// contained reader refused it (`brokk_bifrost_core::contained_read`).
    Refused { kind: String, path: String },
    /// The input's bytes no longer hash to the revision's blob.
    ContentChanged { kind: String, path: String },
    /// A listed input that the revision neither selects nor records as refused.
    Unrecorded { kind: String, path: String },
}

#[derive(Debug)]
#[doc(hidden)]
pub enum GoContextPublicationOutcome {
    Published(GoContextIdentity),
    InputsChanged,
    Cancelled,
}

#[derive(Debug, Clone)]
#[doc(hidden)]
pub enum GoInputObservationOutcome {
    Ready(GoInputObservation),
    InputsChanged(GoInputChange),
    Cancelled,
}

/// Fixed-size observation, held only through one discovery invocation.
#[derive(Debug, Clone, Eq, PartialEq)]
#[doc(hidden)]
pub struct GoInputObservation {
    #[doc(hidden)]
    pub digest: [u8; 32],
    pub all_workspace_go_sources_observed: bool,
    #[cfg(debug_assertions)]
    pub observed_project_root: PathBuf,
    #[cfg(debug_assertions)]
    pub observed_go_source_paths: BTreeSet<PathBuf>,
    #[doc(hidden)]
    pub incarnation: WorkspaceProjectionIncarnation,
}

/// Which admission a Go unit-summary reconcile uses for units whose selected
/// context a fresh comparison certified unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum GoUnitSummaryAdmission {
    /// Derive every unit whose recorded inputs are not current.
    Full,
    /// A fresh comparison certified the selected context unchanged; admission
    /// still validates persisted member inputs, context reads and dependencies in bulk.
    Retained,
}

/// The Go unit-summary language of one reconcile, without the SQL-bound
/// `UnitSummaryLanguage` trait the store implements it with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct GoUnitSummaryRequest {
    pub context_id: i64,
    pub profile: [u8; 32],
    pub admission: GoUnitSummaryAdmission,
}

/// Strip the Go tool test compilation suffix from an import path.
pub fn go_base_import_path(path: &str) -> &str {
    path.split_once(" [").map_or(path, |(base, _)| base)
}

/// The root directory of the module (or, for a standard-library package, of
/// `GOROOT/src`) that a provider package lives in: the recorded package
/// directory with the package's import path below the module path removed. A
/// replacement module's packages keep the original module path in their import
/// paths and live in the replacement directory, so this holds for them as
/// well. `None` when the directory does not end in its package's path below the
/// module, which discovery never records for a provider it read.
#[doc(hidden)]
pub fn go_provider_root(
    directory: &str,
    import_path: &str,
    module_path: Option<&str>,
) -> Option<Box<str>> {
    // A package recompiled for a test is named `path [owner.test]`.
    let import_path = go_base_import_path(import_path);
    let below_module = match module_path {
        Some(module) => import_path.strip_prefix(module)?,
        None => import_path,
    };
    let mut root = std::path::Path::new(directory);
    for component in below_module.rsplit('/').filter(|part| !part.is_empty()) {
        if root.file_name()? != component {
            return None;
        }
        root = root.parent()?;
    }
    root.to_str().map(Box::from)
}
