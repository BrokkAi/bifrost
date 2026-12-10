use brokk_bifrost_core::analyzer::{CodeUnit, PackageAnchor, Range, fq_name::FqName};
use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_core::retention_budget::RetainedBytes;
use std::sync::Arc;

use crate::read_ledger::ReadKey;

/// The selected publications that own or claim a Rust source.
#[doc(hidden)]
pub struct SelectedRustTopologyCoverage {
    pub owners: Vec<([u8; 32], bool)>,
    pub unavailable_claims: Vec<([u8; 32], [u8; 32], String)>,
}

impl RetainedBytes for SelectedRustTopologyCoverage {
    fn retained_bytes(&self) -> usize {
        self.owners.retained_bytes() + self.unavailable_claims.retained_bytes()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustUnitManifestBinding {
    /// A Cargo roster binding. `eligible` is recorded by the roster: `true`
    /// for a discovered target, `false` for a deliberately unavailable one.
    /// A binding whose eligibility predates the column fails closed instead.
    Bound {
        manifest_file_version_id: i64,
        eligible: bool,
    },
    /// A detached source root. Detached bindings are always eligible.
    Detached,
    FailClosed(RustUnitManifestBindingFailure),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustUnitManifestBindingFailure {
    Unpublished,
    Missing,
    Mismatched,
}

/// Recorded exact-path absence probe callback for non-`.rs` `#[path]` / `include!` targets.
pub type NonRsModuleProbe<'a> = &'a (
        dyn Fn(&std::path::Path) -> brokk_bifrost_core::analyzer::project::ProjectPathAbsence + Sync
    );

/// A crate key distinguishes targets whose placements render alike.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RustDeclarationPlacement {
    pub crate_key: [u8; 32],
    #[doc(hidden)]
    pub topology: i64,
    #[doc(hidden)]
    pub container: Arc<str>,
    #[doc(hidden)]
    pub mount_kind: u8,
    pub module: FqName,
    pub crate_root: FqName,
}

impl RustDeclarationPlacement {
    #[doc(hidden)]
    pub fn package_prefix(&self, anchor: PackageAnchor) -> FqName {
        match anchor {
            PackageAnchor::CrateRoot => self.crate_root.clone(),
            PackageAnchor::OwnModule { pop } => self
                .module
                .prefix(self.module.len().saturating_sub(usize::from(pop))),
        }
    }

    pub fn container(&self) -> &str {
        &self.container
    }
}

/// Selected declaration placements for one Rust source file.
#[doc(hidden)]
pub type RustFilePlacements = Arc<Vec<RustDeclarationPlacement>>;

/// One resolver-placed impl child: the physical declaration, the source file it
/// is in, and the crate/module that certified its impl.
#[doc(hidden)]
pub struct RustImplChild {
    /// The hydration result, kept per row so a caller that skips the row (an
    /// overlay-invalidated one) never sees its hydration error.
    pub unit: crate::error::Result<CodeUnit>,
    pub rel_path: String,
    pub primary_range: Option<Range>,
    pub impl_crate_key: [u8; 32],
    pub impl_owner_module_path: Option<String>,
}

/// The children and whether more may exist that the selected summaries cannot attribute.
#[doc(hidden)]
pub struct RustImplChildren {
    pub rows: Vec<RustImplChild>,
    pub placements_by_path: HashMap<String, Option<RustFilePlacements>>,
    pub placement_reads: Vec<ReadKey>,
    pub incomplete: bool,
}
