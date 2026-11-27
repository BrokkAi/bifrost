//! Language-neutral contract for selected declaration placements.
//!
//! Languages whose declarations can be mounted at a selected module path
//! outside their physical file path (such as Rust `include!()` and `#[path]`
//! modules) supply a [`DeclarationPlacementProvider`] through
//! [`super::StoreLanguageSupport::declaration_placement_provider`]. Framework
//! code in `bifrost-analysis` consumes this contract without naming any
//! language or its store tables.

use std::any::Any;
use std::path::Path;
use std::sync::Arc;

use brokk_bifrost_core::analyzer::fq_name::FqName;
use brokk_bifrost_core::analyzer::{CodeUnit, PackageAnchor, RelationalName};
use git2::Oid;

use super::file_state::FileState;
use super::{
    AnalyzerStore, HydratedMountedCandidateRow, Result, StoreLanguageAdapter, WorkspaceSnapshots,
};
use crate::analyzer::semantic::ids::StableDigest;
use crate::analyzer::semantic::read_ledger::ReadKey;

/// One overlaid, dirty, or removed source file supplied to a
/// [`DeclarationPlacementProvider`] when computing request-local overlay
/// placement invalidations.
#[derive(Debug, Clone)]
pub struct OverlayPlacementSource {
    /// Normalized workspace-relative path (forward slashes).
    pub rel_path: String,
    /// Live blob OID when the file exists in the active view; `None` when a
    /// persisted file has been removed/deleted in the overlay view.
    pub live_oid: Option<Oid>,
    /// Parsed or hydrated file state for the overlay content, when available.
    pub file_state: Option<Arc<FileState>>,
}

/// Request-local overlay delta computed by a [`DeclarationPlacementProvider`].
///
/// Framework code in `bifrost-analysis` treats this as an opaque language-owned
/// handle and passes it back to the same provider on file/name placement reads.
pub trait DeclarationPlacementOverlay: Send + Sync {
    fn as_any(&self) -> &dyn Any;

    /// True when the overlay changed no declaration-placement routes (for
    /// example, body-only edits).
    fn is_empty(&self) -> bool;

    /// Whether `rel_path`'s saved placement is invalidated by an overlay route
    /// change.
    fn invalidates_file(&self, rel_path: &Path) -> bool;

    /// Whether any crate/topology route changed in a way that could invalidate
    /// cross-file members (e.g., `impl` blocks mounted via an edited route).
    fn invalidates_topology(&self, crate_key: Option<[u8; 32]>) -> bool;

    /// Whether an overlay added any route or broadly invalidated any topology
    /// across the workspace (for example, a newly mounted cross-crate file
    /// that could contribute trait impls to an owner in another crate).
    fn has_route_additions_or_broad_changes(&self) -> bool {
        false
    }
}

/// Three-state lookup outcome for a request-local declaration placement overlay.
///
/// Distinguishes a certified clean overlay state (no route changes) from an
/// uncertifiable failure (snapshot, store, or unpinnable overlay fault) so
/// callers never flatten failures into clean completeness.
#[derive(Clone)]
pub enum DeclarationPlacementOverlayLookup {
    /// No overlay changed any declaration-placement route.
    Clean,
    /// One or more overlays changed declaration-placement routes.
    Delta(Arc<dyn DeclarationPlacementOverlay>),
    /// Overlay state or workspace snapshots could not be certified; callers
    /// must fail closed rather than treating saved placements as complete.
    Unavailable,
}

/// Selected declaration placements for one source file.
pub trait FileDeclarationPlacements: Send + Sync {
    fn is_empty(&self) -> bool;

    /// Canonical read-ledger observation for this file's placement set.
    fn read_key(&self, rel_path: &Path) -> ReadKey;

    /// Project a physical declaration unit into its selected placement view(s).
    fn place_declaration(
        &self,
        adapter: &dyn StoreLanguageAdapter,
        unit: CodeUnit,
    ) -> Vec<CodeUnit>;

    /// Module prefixes produced for a persisted package anchor in this file.
    fn package_prefixes(&self, anchor: PackageAnchor) -> Vec<FqName>;

    /// Placed module names for search-blob literal prefiltering.
    fn module_names(&self) -> Vec<FqName>;

    /// Whether a cached physical summary projection remains exact for this file
    /// without re-projecting declarations through selected placements.
    fn preserves_physical_file_anchors(
        &self,
        own_module: Option<&FqName>,
        crate_root: Option<&FqName>,
    ) -> bool;
}

/// Complete placement set or a typed placement gap for one file.
pub enum FileDeclarationPlacementRead {
    Complete(Arc<dyn FileDeclarationPlacements>),
    Gap { reason: &'static str },
}

/// Files, completeness, and read observation for a structured name seek.
pub struct NamedDeclarationMounts {
    pub paths: Vec<String>,
    pub complete: bool,
    pub ancestor_anchor_unavailable: bool,
    pub observation: ReadKey,
    pub incomplete_message: String,
    pub ancestor_anchor_reason: &'static str,
}

/// Per-language selected declaration placement provider exposed via
/// [`super::StoreLanguageSupport`].
pub trait DeclarationPlacementProvider: Send + Sync {
    /// Storage-language key used to look up the selected workspace snapshot.
    fn snapshot_key(&self) -> &'static str;

    /// Reason code recorded when the selected revision has no published
    /// placement topology yet.
    fn unpublished_reason(&self) -> &'static str;

    /// Build a request-local overlay placement delta for changed, added, or
    /// removed overlay files. `Ok(None)` when the language has no overlay route
    /// changes or placements are unpublished.
    fn build_overlay(
        &self,
        _store: &AnalyzerStore,
        _snapshots: &WorkspaceSnapshots,
        _sources: &[OverlayPlacementSource],
    ) -> Result<Option<Arc<dyn DeclarationPlacementOverlay>>> {
        Ok(None)
    }

    /// Read the selected placements for one relative file path.
    /// `Ok(None)` means placements are unpublished for the selected revision.
    fn placements_for_file(
        &self,
        store: &AnalyzerStore,
        snapshots: &WorkspaceSnapshots,
        rel_path: &Path,
    ) -> Result<Option<FileDeclarationPlacementRead>> {
        self.placements_for_file_with_overlay(store, snapshots, rel_path, None)
    }

    /// Read the selected placements for one relative file path under an
    /// optional request-local overlay delta.
    fn placements_for_file_with_overlay(
        &self,
        store: &AnalyzerStore,
        snapshots: &WorkspaceSnapshots,
        rel_path: &Path,
        overlay: Option<&dyn DeclarationPlacementOverlay>,
    ) -> Result<Option<FileDeclarationPlacementRead>>;

    /// Read the mounted source paths that may define or contain `name`.
    /// `Ok(None)` means placements are unpublished for the selected revision.
    fn mounts_for_name(
        &self,
        store: &AnalyzerStore,
        snapshots: &WorkspaceSnapshots,
        name: &FqName,
    ) -> Result<Option<NamedDeclarationMounts>> {
        self.mounts_for_name_with_overlay(store, snapshots, name, None)
    }

    /// Read the mounted source paths that may define or contain `name` under an
    /// optional request-local overlay delta.
    fn mounts_for_name_with_overlay(
        &self,
        store: &AnalyzerStore,
        snapshots: &WorkspaceSnapshots,
        name: &FqName,
        overlay: Option<&dyn DeclarationPlacementOverlay>,
    ) -> Result<Option<NamedDeclarationMounts>>;

    /// Replay the ancestor-anchor placement availability digest for read
    /// verification.
    fn replay_member_ancestor_placement(
        &self,
        store: &AnalyzerStore,
        snapshots: &WorkspaceSnapshots,
        owner: &RelationalName,
        identifier: Option<&str>,
    ) -> Result<StableDigest> {
        self.replay_member_ancestor_placement_with_overlay(
            store, snapshots, owner, identifier, None,
        )
    }

    /// Replay the ancestor-anchor placement availability digest under an
    /// optional request-local overlay delta.
    fn replay_member_ancestor_placement_with_overlay(
        &self,
        store: &AnalyzerStore,
        snapshots: &WorkspaceSnapshots,
        owner: &RelationalName,
        identifier: Option<&str>,
        overlay: Option<&dyn DeclarationPlacementOverlay>,
    ) -> Result<StableDigest>;

    /// Hydrate candidate declaration rows for `identifier` across mounted
    /// source paths.
    fn mounted_identifier_rows(
        &self,
        store: &AnalyzerStore,
        snapshots: &WorkspaceSnapshots,
        paths: &[String],
        identifier: &str,
    ) -> Result<Vec<HydratedMountedCandidateRow>>;

    /// Whether two projected declarations belong to the same selected placement.
    fn same_placement(&self, left: &CodeUnit, right: &CodeUnit) -> bool;
}
