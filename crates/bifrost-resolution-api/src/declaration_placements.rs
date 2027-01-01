//! Language-neutral contract for selected declaration placements.
//!
//! Languages whose declarations can be mounted at a selected module path
//! outside their physical file path (such as Rust `include!()` and `#[path]`
//! modules) supply a [`DeclarationPlacementProvider`] through
//! [`crate::language_support::StoreLanguageSupport::declaration_placement_provider`]. Framework
//! code in `bifrost-analysis` consumes this contract without naming any
//! language or its store tables.

use std::path::Path;
use std::sync::Arc;

use brokk_bifrost_core::analyzer::fq_name::FqName;
use brokk_bifrost_core::analyzer::{CodeUnit, RelationalName};

use crate::store_api::AnalyzerStoreApi;
use brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest;
use brokk_bifrost_store_api::{
    declaration_candidates::HydratedMountedCandidateRow, error::Result,
    snapshot::WorkspaceSnapshots,
};

pub use brokk_bifrost_store_api::declaration::{
    DeclarationPlacementOverlay, DeclarationPlacementOverlayLookup, FileDeclarationPlacementRead,
    FileDeclarationPlacements, NamedDeclarationMounts, OverlayPlacementSource,
};

/// Request-local identity of one placement answer: the selected snapshots,
/// the language's placement derivation identity, and the request overlay
/// digest. It is computed without SQL on every lookup, so a selection or
/// overlay change inside a request is a new identity and a miss.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PlacementMemoIdentity {
    pub selection: StableDigest,
    pub derivation: StableDigest,
    pub overlay: StableDigest,
}

impl Default for PlacementMemoIdentity {
    fn default() -> Self {
        Self {
            selection: StableDigest::from_array([0; 32]),
            derivation: StableDigest::from_array([0; 32]),
            overlay: StableDigest::from_array([0; 32]),
        }
    }
}

impl PlacementMemoIdentity {
    pub fn new(
        snapshots: &WorkspaceSnapshots,
        derivation: StableDigest,
        overlay: StableDigest,
    ) -> Self {
        use std::fmt::Write as _;
        let mut entries: Vec<_> = snapshots.iter().collect();
        entries.sort_by(|left, right| left.0.cmp(right.0));
        let mut text = String::new();
        for (language, snapshot) in entries {
            write!(
                text,
                "{language}\0{}\0{}\0{}\0",
                snapshot.workspace_id.0, snapshot.generation.0, snapshot.revision,
            )
            .expect("a placement identity encodes into a String");
        }
        Self {
            selection: StableDigest::sha256(text.as_bytes()),
            derivation,
            overlay,
        }
    }
}

/// Whether the builds that compile a file are test builds, as a provider's
/// source-only reader decides it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceFileTestScope {
    /// A non-test build compiles the file.
    Production,
    /// Only test builds compile the file.
    TestOnly,
    /// Every placement of the file is inactive in the selected builds.
    Inactive,
    /// A placement of the file is undecided, so its builds are not known.
    Undecided,
    /// No build places the file.
    Unmounted,
    /// The reader does not cover every build, and what it covers proves no
    /// production build of the file.
    Unknown,
}

/// A provider's source-only placement reader of one selected revision: file
/// placements and test scopes from source facts and build configuration alone,
/// without published placement topology.
pub trait SourceDeclarationPlacements: Send + Sync {
    /// The placements of one relative file path.
    fn placements_for_file(&self, rel_path: &Path) -> FileDeclarationPlacementRead;

    /// Whether the builds that compile one relative file path are test builds.
    fn file_test_scope(&self, rel_path: &Path) -> SourceFileTestScope;
}

/// Per-language selected declaration placement provider exposed via
/// [`DeclarationPlacementProvider`].
pub trait DeclarationPlacementProvider: Send + Sync {
    /// Storage-language key used to look up the selected workspace snapshot.
    fn snapshot_key(&self) -> &'static str;

    /// Reason code recorded when the selected revision has no published
    /// placement topology yet.
    fn unpublished_reason(
        &self,
    ) -> brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop;

    /// Build a request-local overlay placement delta for changed, added, or
    /// removed overlay files. `Ok(None)` when the language has no overlay route
    /// changes or placements are unpublished.
    fn build_overlay(
        &self,
        _store: &dyn AnalyzerStoreApi,
        _snapshots: &WorkspaceSnapshots,
        _sources: &[OverlayPlacementSource],
    ) -> Result<Option<Arc<dyn DeclarationPlacementOverlay>>> {
        Ok(None)
    }

    /// Read the selected placements for one relative file path.
    /// `Ok(None)` means placements are unpublished for the selected revision.
    fn placements_for_file(
        &self,
        store: &dyn AnalyzerStoreApi,
        snapshots: &WorkspaceSnapshots,
        rel_path: &Path,
    ) -> Result<Option<FileDeclarationPlacementRead>> {
        self.placements_for_file_with_overlay(store, snapshots, rel_path, None)
    }

    /// Read the selected placements for one relative file path under an
    /// optional request-local overlay delta.
    fn placements_for_file_with_overlay(
        &self,
        store: &dyn AnalyzerStoreApi,
        snapshots: &WorkspaceSnapshots,
        rel_path: &Path,
        overlay: Option<&dyn DeclarationPlacementOverlay>,
    ) -> Result<Option<FileDeclarationPlacementRead>>;

    /// The source-only placement reader of the selected revision. A request
    /// keeps the reader it gets until it ends, so the provider builds it once
    /// for the request whether or not it retains it. `Ok(None)` means the
    /// provider has no source-only reader.
    fn source_placements(
        &self,
        _store: &dyn AnalyzerStoreApi,
        _snapshots: &WorkspaceSnapshots,
        _cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<Option<Arc<dyn SourceDeclarationPlacements>>> {
        Ok(None)
    }

    /// Read the mounted source paths that may define or contain `name`.
    /// `Ok(None)` means placements are unpublished for the selected revision.
    fn mounts_for_name(
        &self,
        store: &dyn AnalyzerStoreApi,
        snapshots: &WorkspaceSnapshots,
        name: &FqName,
    ) -> Result<Option<NamedDeclarationMounts>> {
        self.mounts_for_name_with_overlay(store, snapshots, name, None)
    }

    /// Read the mounted source paths that may define or contain `name` under an
    /// optional request-local overlay delta.
    fn mounts_for_name_with_overlay(
        &self,
        store: &dyn AnalyzerStoreApi,
        snapshots: &WorkspaceSnapshots,
        name: &FqName,
        overlay: Option<&dyn DeclarationPlacementOverlay>,
    ) -> Result<Option<NamedDeclarationMounts>>;

    /// The language's selected placement derivation identity, when placement
    /// reads are versioned by a derivation token. Used to key request placement
    /// memos; `None` means the language has no placement memo.
    fn placement_derivation_identity(&self) -> Option<StableDigest> {
        None
    }

    /// Replay the ancestor-anchor placement availability digest for read
    /// verification.
    fn replay_member_ancestor_placement(
        &self,
        store: &dyn AnalyzerStoreApi,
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
        store: &dyn AnalyzerStoreApi,
        snapshots: &WorkspaceSnapshots,
        owner: &RelationalName,
        identifier: Option<&str>,
        overlay: Option<&dyn DeclarationPlacementOverlay>,
    ) -> Result<StableDigest>;

    /// Hydrate candidate declaration rows for `identifier` across mounted
    /// source paths.
    fn mounted_identifier_rows(
        &self,
        store: &dyn AnalyzerStoreApi,
        snapshots: &WorkspaceSnapshots,
        paths: &[String],
        identifier: &str,
    ) -> Result<Vec<HydratedMountedCandidateRow>>;

    /// Whether two projected declarations belong to the same selected placement.
    fn same_placement(&self, left: &CodeUnit, right: &CodeUnit) -> bool;
}
