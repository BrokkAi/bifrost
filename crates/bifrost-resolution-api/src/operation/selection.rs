//! Immutable selected language and content mount requests.
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::analyzer::model::PackageAnchor;
use brokk_bifrost_store_api::Oid;
use brokk_bifrost_store_api::blob_declaration::PathSymbolRow;
pub use brokk_bifrost_store_api::selection::{
    SelectedResolutionOverlayAuthority, SelectedResolutionOverlayMask,
};
use brokk_bifrost_store_api::snapshot::GenerationId;
use brokk_bifrost_store_api::traits::StoreIdentities;
use brokk_bifrost_store_api::workspace_inputs::{
    WorkspaceAnchorRow, WorkspaceFileRow, WorkspacePackageEdgeRow, WorkspacePackageFileRow,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedResolutionLanguage {
    #[doc(hidden)]
    pub storage_language: String,
    semantic_language: Language,
    expected_producer_epoch: &'static str,
}

impl SelectedResolutionLanguage {
    #[doc(hidden)]
    pub fn new(storage_language: impl Into<String>, semantic_language: Language) -> Self {
        Self::with_epoch(
            storage_language,
            semantic_language,
            crate::backend::store_backend()
                .identities()
                .resolution_bundle_epoch(semantic_language),
        )
    }

    #[doc(hidden)]
    pub fn with_epoch(
        storage_language: impl Into<String>,
        semantic_language: Language,
        expected_producer_epoch: &'static str,
    ) -> Self {
        let storage_language = storage_language.into();
        assert!(
            !storage_language.is_empty(),
            "selected resolution storage language must not be empty"
        );
        assert_ne!(
            semantic_language,
            Language::None,
            "selected resolution semantic language must be analyzable"
        );
        Self {
            storage_language,
            semantic_language,
            expected_producer_epoch,
        }
    }

    #[doc(hidden)]
    pub fn storage_language(&self) -> &str {
        &self.storage_language
    }

    #[doc(hidden)]
    pub const fn expected_producer_epoch(&self) -> &'static str {
        self.expected_producer_epoch
    }

    #[doc(hidden)]
    pub const fn semantic_language(&self) -> Language {
        self.semantic_language
    }
}

/// A persisted resolution interior mounted for an exact content OID while a
/// selected overlay replaces the workspace revision's path. The projection
/// digest is derived from structured workspace rows at construction time;
/// callers cannot supply an opaque digest or fragment identity.
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedResolutionContentMountRequest {
    #[doc(hidden)]
    publication: super::publication::ResolutionContentWitness,
    storage_language: String,
    generation: GenerationId,
    file: WorkspaceFileRow,
    projection_digest: [u8; 32],
    #[doc(hidden)]
    pub overlay_authority: Option<SelectedResolutionOverlayAuthority>,
}

impl SelectedResolutionContentMountRequest {
    #[doc(hidden)]
    pub fn publication(&self) -> &super::publication::ResolutionContentWitness {
        &self.publication
    }

    pub fn publication_digest(&self) -> [u8; 32] {
        let witness = &self.publication;
        let owner = witness.owner();
        let mut hash = CanonicalHasher::new(b"bifrost-content-mount-publication:v1");
        hash.field("workspace", owner.workspace_id.as_str().as_bytes());
        hash.field("language", owner.lang.as_bytes());
        hash.field("generation", &owner.generation.get().to_be_bytes());
        hash.field("revision", &owner.revision.to_be_bytes());
        hash.field("blob_id", &witness.blob_id().to_be_bytes());
        hash.field("blob_oid", witness.blob_oid().as_bytes());
        if witness.key.variant != brokk_bifrost_core::gitblob::ParseVariant::Empty {
            hash.field("parse_variant", witness.key.variant.as_bytes());
        }
        hash.field("manifest", &witness.manifest_digest());
        hash.field("producer", witness.producer_epoch().as_bytes());
        hash.field("logical_rows", &witness.logical_rows().to_be_bytes());
        hash.field("payload_bytes", &witness.payload_bytes().to_be_bytes());
        let super::publication::ResolutionContentInput::Parsed {
            semantic_language, ..
        } = witness.input()
        else {
            unreachable!("ordinary content constructor accepts only parsed witnesses")
        };
        for (index, count) in witness.manifest_counts().values().iter().enumerate() {
            super::publication::hash_manifest_count(
                &mut hash,
                "count",
                *semantic_language,
                index,
                *count,
            );
        }
        hash.field(
            "semantic_language",
            semantic_language.config_label().as_bytes(),
        );
        hash.finish()
    }

    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn new(
        publication: super::publication::ResolutionContentWitness,
        file: WorkspaceFileRow,
        path_symbols: Vec<PathSymbolRow>,
        package_files: Vec<WorkspacePackageFileRow>,
        package_edges: Vec<WorkspacePackageEdgeRow>,
        anchors: Vec<WorkspaceAnchorRow>,
    ) -> Self {
        Self::new_with_identities(
            crate::backend::store_backend().identities(),
            publication,
            file,
            path_symbols,
            package_files,
            package_edges,
            anchors,
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn new_with_identities(
        identities: &dyn StoreIdentities,
        publication: super::publication::ResolutionContentWitness,
        file: WorkspaceFileRow,
        path_symbols: Vec<PathSymbolRow>,
        package_files: Vec<WorkspacePackageFileRow>,
        package_edges: Vec<WorkspacePackageEdgeRow>,
        anchors: Vec<WorkspaceAnchorRow>,
    ) -> Self {
        use super::publication::ResolutionContentInput;
        let ResolutionContentInput::Parsed {
            key,
            semantic_language,
        } = publication.input()
        else {
            panic!("ordinary content mounts require published parsed content");
        };
        assert_eq!(
            key.oid, file.blob_oid,
            "parsed publication input has the mounted source OID"
        );
        assert_eq!(
            publication.blob_oid(),
            file.blob_oid,
            "published blob owns the mounted source OID"
        );
        assert!(
            publication.producer_epoch() == identities.resolution_bundle_epoch(*semantic_language)
                || (*semantic_language == Language::CSharp
                    && publication.producer_epoch() == identities.csharp_trial_bundle_epoch()),
            "parsed publication has a current code-owned semantic producer"
        );
        let storage_language = publication.owner().lang.clone();
        let generation = publication.owner().generation;
        assert!(
            !storage_language.is_empty(),
            "a content mount needs a storage language"
        );
        assert!(
            !file.rel_path.is_empty(),
            "a content mount needs a persisted relative path"
        );
        let mut path_symbol_keys = BTreeSet::new();
        for row in &path_symbols {
            assert_eq!(
                row.rel_path, file.rel_path,
                "content mount path-symbol row belongs to a foreign path"
            );
            assert_eq!(
                row.blob_oid, file.blob_oid,
                "content mount path-symbol OID does not match the file OID"
            );
            assert!(
                path_symbol_keys.insert((row.exact_fqn.as_str(), row.kind)),
                "content mount path-symbol natural key repeats"
            );
        }
        let mut package_file_keys = BTreeSet::new();
        for row in &package_files {
            assert_eq!(
                row.rel_path, file.rel_path,
                "content mount package-file row belongs to a foreign path"
            );
            assert!(
                package_file_keys.insert(row.package_name.as_str()),
                "content mount package-file natural key repeats"
            );
        }
        let mut edge_keys = BTreeSet::new();
        for row in &package_edges {
            assert_eq!(
                row.rel_path, file.rel_path,
                "content mount package-edge row belongs to a foreign path"
            );
            assert_ne!(
                row.parent_package_name, row.child_package_name,
                "content mount package edge cannot be self-referential"
            );
            assert!(
                edge_keys.insert((
                    row.parent_package_name.as_str(),
                    row.child_package_name.as_str(),
                )),
                "content mount package-edge natural key repeats"
            );
        }
        let mut anchor_keys = BTreeSet::new();
        for row in &anchors {
            assert_eq!(
                row.rel_path, file.rel_path,
                "content mount anchor row belongs to a foreign path"
            );
            assert!(
                anchor_keys.insert(row.anchor),
                "content mount anchor natural key repeats"
            );
        }
        let projection_digest = selected_workspace_file_projection_digest(
            &file,
            &path_symbols,
            &package_files,
            &package_edges,
            &anchors,
        );
        Self {
            publication,
            storage_language,
            generation,
            file,
            projection_digest,
            overlay_authority: None,
        }
    }

    #[doc(hidden)]
    pub fn with_live_overlay_content_digest(self, content_digest: [u8; 32]) -> Self {
        self.with_overlay_authority(SelectedResolutionOverlayAuthority::LiveOverlay {
            content_digest,
        })
    }

    #[doc(hidden)]
    pub fn with_counterfactual_base_content_digest(self, base_content_digest: [u8; 32]) -> Self {
        self.with_overlay_authority(SelectedResolutionOverlayAuthority::Counterfactual {
            base_content_digest,
        })
    }

    fn with_overlay_authority(mut self, authority: SelectedResolutionOverlayAuthority) -> Self {
        assert!(
            self.overlay_authority.replace(authority).is_none(),
            "a content mount cannot have two overlay authorities"
        );
        self
    }

    #[doc(hidden)]
    pub fn storage_language(&self) -> &str {
        &self.storage_language
    }

    #[doc(hidden)]
    pub fn file(&self) -> &WorkspaceFileRow {
        &self.file
    }

    #[doc(hidden)]
    pub const fn generation(&self) -> GenerationId {
        self.generation
    }

    #[doc(hidden)]
    pub fn persisted_relative_path(&self) -> &str {
        &self.file.rel_path
    }

    #[doc(hidden)]
    pub const fn blob_oid(&self) -> Oid {
        self.file.blob_oid
    }

    #[doc(hidden)]
    pub const fn projection_digest(&self) -> [u8; 32] {
        self.projection_digest
    }

    #[doc(hidden)]
    pub fn overlay_authority(&self) -> Option<&SelectedResolutionOverlayAuthority> {
        self.overlay_authority.as_ref()
    }
}

#[derive(Default)]
pub struct WorkspaceFileProjection<'a> {
    pub withheld_identity: bool,
    pub path_symbols: Vec<&'a PathSymbolRow>,
    pub package_files: Vec<&'a WorkspacePackageFileRow>,
    pub package_edges: Vec<&'a WorkspacePackageEdgeRow>,
    pub anchors: Vec<&'a WorkspaceAnchorRow>,
}

pub fn sort_workspace_file_projection(projection: &mut WorkspaceFileProjection<'_>) {
    projection.path_symbols.sort_by(|left, right| {
        left.exact_fqn
            .cmp(&right.exact_fqn)
            .then_with(|| left.kind.cmp(&right.kind))
    });
    projection.package_files.sort_unstable();
    projection.package_edges.sort_unstable();
    projection.anchors.sort_unstable();
}

pub fn workspace_file_projection<'a>(
    rel_path: &str,
    path_symbols: &'a [PathSymbolRow],
    package_files: &'a [WorkspacePackageFileRow],
    package_edges: &'a [WorkspacePackageEdgeRow],
    anchors: &'a [WorkspaceAnchorRow],
) -> WorkspaceFileProjection<'a> {
    let mut projection = WorkspaceFileProjection {
        withheld_identity: false,
        path_symbols: path_symbols
            .iter()
            .filter(|row| row.rel_path == rel_path)
            .collect(),
        package_files: package_files
            .iter()
            .filter(|row| row.rel_path == rel_path)
            .collect(),
        package_edges: package_edges
            .iter()
            .filter(|row| row.rel_path == rel_path)
            .collect(),
        anchors: anchors
            .iter()
            .filter(|row| row.rel_path == rel_path)
            .collect(),
    };
    sort_workspace_file_projection(&mut projection);
    projection
}

pub fn workspace_file_projection_digest_bytes(
    file: &WorkspaceFileRow,
    projection: &WorkspaceFileProjection<'_>,
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"bifrost.workspace-file-projection.v1\0");
    if projection.withheld_identity {
        digest.update(b"withheld-declaration-identity\0");
    }
    for value in [file.rel_path.as_bytes(), file.blob_oid.as_bytes()] {
        digest.update(value.len().to_le_bytes());
        digest.update(value);
    }
    for row in &projection.path_symbols {
        for value in [
            row.rel_path.as_bytes(),
            row.blob_oid.as_bytes(),
            row.package_name.as_bytes(),
            row.short_name.as_bytes(),
            row.exact_fqn.as_bytes(),
            row.normalized_fqn.as_bytes(),
        ] {
            digest.update(value.len().to_le_bytes());
            digest.update(value);
        }
        digest.update([code_unit_kind_to_i64(row.kind) as u8]);
        // Stored with the row, so a change to it alone must change the
        // digest; otherwise reconciliation keeps the stale flag.
        digest.update([u8::from(row.requires_imports)]);
    }
    for row in &projection.package_files {
        for value in [row.package_name.as_bytes(), row.rel_path.as_bytes()] {
            digest.update(value.len().to_le_bytes());
            digest.update(value);
        }
    }
    for row in &projection.package_edges {
        for value in [
            row.rel_path.as_bytes(),
            row.parent_package_name.as_bytes(),
            row.child_package_name.as_bytes(),
        ] {
            digest.update(value.len().to_le_bytes());
            digest.update(value);
        }
    }
    for row in &projection.anchors {
        for value in [row.rel_path.as_bytes(), row.package_name.as_bytes()] {
            digest.update(value.len().to_le_bytes());
            digest.update(value);
        }
        match row.anchor {
            PackageAnchor::OwnModule { pop } => digest.update([1, pop]),
            PackageAnchor::CrateRoot => digest.update([2, 0]),
        }
    }
    digest.finalize().into()
}

pub fn selected_workspace_file_projection_digest(
    file: &WorkspaceFileRow,
    path_symbols: &[PathSymbolRow],
    package_files: &[WorkspacePackageFileRow],
    package_edges: &[WorkspacePackageEdgeRow],
    anchors: &[WorkspaceAnchorRow],
) -> [u8; 32] {
    let projection = workspace_file_projection(
        &file.rel_path,
        path_symbols,
        package_files,
        package_edges,
        anchors,
    );
    workspace_file_projection_digest_bytes(file, &projection)
}

pub use brokk_bifrost_store_api::unit_summary::code_unit_kind_to_i64;

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#15556: an explicit selected epoch must link without the concrete store backend")]
    fn explicit_epoch_needs_no_store_backend() {
        let language = SelectedResolutionLanguage::with_epoch("rust", Language::Rust, "test-epoch");
        assert_eq!(language.storage_language(), "rust");
        assert_eq!(language.semantic_language(), Language::Rust);
        assert_eq!(language.expected_producer_epoch(), "test-epoch");
    }
}
