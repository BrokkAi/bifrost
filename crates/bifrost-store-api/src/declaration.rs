use crate::{file_state::FileState, language_adapter::StoreLanguageAdapter, read_ledger::ReadKey};
use brokk_bifrost_core::analyzer::{PackageAnchor, fq_name::FqName};
use git2::Oid;
use std::any::Any;
use std::path::Path;
use std::sync::Arc;

use brokk_bifrost_core::analyzer::{CodeUnit, RelationalDefinitionValue};
#[doc(hidden)]
pub struct DefinitionOrderRow {
    #[doc(hidden)]
    pub unit: CodeUnit,
    #[doc(hidden)]
    pub first_start_byte: Option<usize>,
}

/// Outcome of one relational definition batch. `Cancelled` never carries a
/// prefix of the batch.
#[doc(hidden)]
pub enum RelationalStoreOutcome {
    Complete {
        values: Vec<RelationalDefinitionValue>,
        placement_reads: std::collections::BTreeSet<ReadKey>,
    },
    Cancelled,
}

/// The request-relation shape one set executor hands
/// [`query_batched_path_units`]. Named so the query-plan pin can build the SQL
/// the executor builds rather than a copy of it.
#[doc(hidden)]
pub struct BatchedPathRequest {
    #[doc(hidden)]
    pub columns: &'static str,
    #[doc(hidden)]
    pub values: &'static str,
    #[doc(hidden)]
    pub predicate: &'static str,
}

/// Request-local overlay delta computed by a a language placement provider.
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

/// One overlaid, dirty, or removed source file supplied to a
/// a language placement provider when computing request-local overlay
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

/// Selected declaration placements for one source file.
pub trait FileDeclarationPlacements: Send + Sync {
    fn is_empty(&self) -> bool;

    /// Whether any selected placement splices this file into another source.
    fn has_include_placement(&self) -> bool;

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

/// Positive placements and the completeness of one file's placement set.
pub enum FileDeclarationPlacementRead {
    Complete(Arc<dyn FileDeclarationPlacements>),
    /// These placements are proven, but other placements may be missing.
    Gap {
        reason: brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop,
    },
}

/// Files, completeness, and read observation for a structured name seek.
#[derive(Clone)]
pub struct NamedDeclarationMounts {
    pub paths: Vec<String>,
    pub complete: bool,
    pub ancestor_anchor_unavailable: bool,
    pub observation: ReadKey,
    pub incomplete_message: String,
    pub ancestor_anchor_reason:
        brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop,
}
