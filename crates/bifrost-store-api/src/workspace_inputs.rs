use crate::blob_declaration::FileVersionDecision;
use crate::bounded_listing::BoundedTreeRecord;
use brokk_bifrost_core::analyzer::fq_name::FqName;
use brokk_bifrost_core::analyzer::model::PackageAnchor;
use brokk_bifrost_core::hash::HashSet;
use git2::Oid;
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct WorkspaceFileRow {
    #[doc(hidden)]
    pub rel_path: String,
    #[doc(hidden)]
    pub blob_oid: Oid,
    pub decision: Option<FileVersionDecision>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub struct WorkspacePackageFileRow {
    #[doc(hidden)]
    pub package_name: String,
    #[doc(hidden)]
    pub rel_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub struct WorkspacePackageEdgeRow {
    #[doc(hidden)]
    pub rel_path: String,
    #[doc(hidden)]
    pub parent_package_name: String,
    #[doc(hidden)]
    pub child_package_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub struct WorkspaceAnchorRow {
    #[doc(hidden)]
    pub rel_path: String,
    #[doc(hidden)]
    pub anchor: PackageAnchor,
    #[doc(hidden)]
    pub package_name: String,
}

impl WorkspaceAnchorRow {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn new(rel_path: String, anchor: PackageAnchor, package_name: String) -> Self {
        Self {
            rel_path,
            anchor,
            package_name,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct WorkspaceContentPackageFact {
    #[doc(hidden)]
    pub blob_oid: Oid,
    #[doc(hidden)]
    pub anchor: Option<PackageAnchor>,
    #[doc(hidden)]
    pub content_qualifier: String,
    #[doc(hidden)]
    pub package_tail: FqName,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct WorkspaceContentPackageFacts {
    #[doc(hidden)]
    pub facts: Vec<WorkspaceContentPackageFact>,
    /// Whether every requested blob contributed an exact package identity.
    /// Missing facts make package absence non-authoritative, but must not keep
    /// the workspace file snapshot (and its valid declarations) unpublished.
    #[doc(hidden)]
    pub complete: bool,
}

/// One stored unit whose final name the `code_units` name columns do not
/// carry: its stored tail, with the anchor and content qualifier that place it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct WorkspaceContentUnitTail {
    pub blob_oid: Oid,
    pub blob_id: i64,
    pub unit_key: i64,
    pub anchor: Option<PackageAnchor>,
    pub content_qualifier: String,
    pub tail: FqName,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct WorkspaceContentUnitTails {
    pub units: Vec<WorkspaceContentUnitTail>,
    /// The requested blobs whose stored facts are complete and ready. A blob
    /// outside this set has no enumerable units, which is not the same as none.
    pub ready_blobs: HashSet<Oid>,
}
use brokk_bifrost_semantic_api::analyzer::semantic::source_admission::SourceAdmissionRefusal;
/// A live source that source admission refused. It has no source row; this
/// row completes the revision's input domain with the refusal evidence, so a
/// reader can tell an explained exclusion from a missing or changed input.
#[derive(Clone, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub struct WorkspaceSourceRefusalRow {
    #[doc(hidden)]
    pub rel_path: String,
    #[doc(hidden)]
    pub blob_oid: Oid,
    #[doc(hidden)]
    pub reason: SourceAdmissionRefusal,
}

/// Return the head revision of one storage language after checking that it is
/// still the revision the analyzer based its change on.
/// The certificate stored at a revision: its derivation identity, its failure
/// rows and, for a bounded revision image, the typed bounded-tree record. A
/// bounded certificate keeps one summary failure row so a reader that does not
/// know the record still fails closed.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustListingInput {
    pub identity: [u8; 32],
    pub failures: Vec<(String, String)>,
    pub bounded: Option<BoundedTreeRecord>,
}

impl RustListingInput {
    pub fn new(identity: [u8; 32], failures: Vec<(String, String)>) -> Self {
        Self {
            identity,
            failures,
            bounded: None,
        }
    }
}

pub fn metadata_ancestor_directories<'a>(
    files: impl Iterator<Item = &'a brokk_bifrost_core::analyzer::ProjectFile>,
) -> std::collections::BTreeSet<std::path::PathBuf> {
    std::iter::once(std::path::PathBuf::new())
        .chain(files.flat_map(|file| {
            file.rel_path()
                .parent()
                .into_iter()
                .flat_map(std::path::Path::ancestors)
                .map(std::path::Path::to_path_buf)
        }))
        .collect()
}

/// The Go metadata paths a Go workspace reads by path: `go.mod`, `go.sum`,
/// `go.work`, `go.work.sum` and `vendor/modules.txt` at the workspace root
/// and beside every `go.mod` or `go.work` among `paths`. Capture's Go probe
/// and the bounded revision image's pins both derive their set here, so the
/// two cannot drift.
pub fn go_metadata_paths<'a>(
    paths: impl Iterator<Item = &'a std::path::Path>,
) -> std::collections::BTreeSet<std::path::PathBuf> {
    let roots: std::collections::BTreeSet<&std::path::Path> =
        std::iter::once(std::path::Path::new(""))
            .chain(
                paths
                    .filter(|path| {
                        matches!(
                            path.file_name().and_then(|name| name.to_str()),
                            Some("go.mod" | "go.work")
                        )
                    })
                    .map(|path| path.parent().expect("relative input parent")),
            )
            .collect();
    roots
        .into_iter()
        .flat_map(|root| {
            [
                "go.mod",
                "go.sum",
                "go.work",
                "go.work.sum",
                "vendor/modules.txt",
            ]
            .map(|name| root.join(name))
        })
        .collect()
}

pub fn configuration_digest<'a>(
    inputs: impl IntoIterator<Item = (&'a str, Oid, Option<bool>)>,
) -> brokk_bifrost_semantic_api::analyzer::semantic::ids::StableDigest {
    let mut digest = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
        b"bifrost-workspace-configuration:v1",
    );
    let mut previous: Option<&str> = None;
    for (relative_path, content_oid, present) in inputs {
        debug_assert!(
            previous.is_none_or(|previous| previous < relative_path),
            "configuration inputs ordered by unique path: {previous:?} then {relative_path:?}"
        );
        previous = Some(relative_path);
        digest.field(
            relative_path,
            match present {
                Some(true) => content_oid.as_bytes(),
                Some(false) => b"absent",
                None => b"unvalidated",
            },
        );
    }
    brokk_bifrost_semantic_api::analyzer::semantic::ids::StableDigest::from_array(digest.finish())
}

pub fn bind_acquired_configuration_digest(
    configuration: brokk_bifrost_semantic_api::analyzer::semantic::ids::StableDigest,
    acquired: Option<[u8; 32]>,
) -> brokk_bifrost_semantic_api::analyzer::semantic::ids::StableDigest {
    let Some(acquired) = acquired else {
        return configuration;
    };
    let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
        b"bifrost.captured-configuration-with-acquired-cargo.v1",
    );
    hash.field("configuration", configuration.as_bytes());
    hash.field("acquired-cargo-config", &acquired);
    brokk_bifrost_semantic_api::analyzer::semantic::ids::StableDigest::from_array(hash.finish())
}

/// Fold the configuration paths a capture could neither read nor prove absent
/// (path, cause text), ordered by path, into a configuration digest. An empty
/// set leaves the digest unchanged, so every capture without unavailable
/// inputs keeps its identity.
pub fn bind_unavailable_configuration_digest<'a>(
    configuration: brokk_bifrost_semantic_api::analyzer::semantic::ids::StableDigest,
    unavailable: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> brokk_bifrost_semantic_api::analyzer::semantic::ids::StableDigest {
    let mut unavailable = unavailable.into_iter().peekable();
    if unavailable.peek().is_none() {
        return configuration;
    }
    let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
        b"bifrost.captured-configuration-with-unavailable-inputs.v1",
    );
    hash.field("configuration", configuration.as_bytes());
    let mut previous: Option<&str> = None;
    for (relative_path, cause) in unavailable {
        debug_assert!(
            previous.is_none_or(|previous| previous < relative_path),
            "unavailable configuration inputs ordered by unique path: {previous:?} then {relative_path:?}"
        );
        previous = Some(relative_path);
        hash.field(relative_path, cause.as_bytes());
    }
    brokk_bifrost_semantic_api::analyzer::semantic::ids::StableDigest::from_array(hash.finish())
}
/// Bind sorted (path, reason) pairs without changing clean captures.
pub fn bind_listing_omissions(
    configuration: brokk_bifrost_semantic_api::analyzer::semantic::ids::StableDigest,
    rows: &[(String, String)],
) -> brokk_bifrost_semantic_api::analyzer::semantic::ids::StableDigest {
    if rows.is_empty() {
        return configuration;
    }
    debug_assert!(rows.windows(2).all(|pair| pair[0] < pair[1]));
    let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
        b"bifrost.configuration-listing-omissions.v1",
    );
    hash.field("configuration", configuration.as_bytes());
    for (path, reason) in rows {
        hash.field(path, reason.as_bytes());
    }
    brokk_bifrost_semantic_api::analyzer::semantic::ids::StableDigest::from_array(hash.finish())
}

/// Projection-side evidence supplied by the analysis publication producer.
/// The producer cannot say "known": the store derives that from the blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefinitionInventoryState {
    Unknown,
    /// Package facts cover the file and every anchor resolved. The file
    /// version becomes known once its blob is complete and ready.
    ProjectionComplete,
    PackageFactsIncomplete,
    UnresolvedAnchor,
}

/// Final anchored spelling, normalized after assembling prefix and tail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionNameRow {
    pub blob_id: i64,
    pub unit_key: i64,
    pub exact_fqn: String,
    pub normalized_fqn: String,
}

/// One file projection's definition-inventory evidence, produced beside its
/// package and anchor rows and written by
/// `replace_workspace_file_definition_inventory` with the projection. A file
/// with no entry is published unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct WorkspaceFileDefinitionInventory {
    pub rel_path: String,
    pub state: DefinitionInventoryState,
    pub names: Vec<DefinitionNameRow>,
}
