//! Value identities for immutable source trees.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use super::canonical_hash::{hash_domain_bytes, lower_hex_string};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TreeOid([u8; 20]);

impl TreeOid {
    pub fn as_bytes(&self) -> &[u8; 20] {
        &self.0
    }
}

impl From<git2::Oid> for TreeOid {
    fn from(value: git2::Oid) -> Self {
        Self(
            value
                .as_bytes()
                .try_into()
                .expect("Git SHA-1 oid has 20 bytes"),
        )
    }
}

impl From<TreeOid> for git2::Oid {
    fn from(value: TreeOid) -> Self {
        git2::Oid::from_bytes(&value.0).expect("Git SHA-1 oid has 20 bytes")
    }
}

impl FromStr for TreeOid {
    type Err = git2::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() != 40 {
            return Err(git2::Error::from_str(
                "tree oid must contain 40 hexadecimal digits",
            ));
        }
        git2::Oid::from_str(value).map(Self::from)
    }
}

impl std::fmt::Display for TreeOid {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        git2::Oid::from(*self).fmt(formatter)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LogicalRepoId(String);

impl LogicalRepoId {
    pub fn from_canonical_remote_url(url: &str) -> Self {
        Self(format!(
            "remote:{}",
            lower_hex_string(&hash_domain_bytes(b"tree-repo-remote-v1", url.as_bytes()))
        ))
    }

    pub fn from_git_common_dir(common_dir: &Path) -> Self {
        Self(format!(
            "common:{}",
            lower_hex_string(&hash_domain_bytes(
                b"tree-repo-common-v1",
                common_dir.as_os_str().as_encoded_bytes()
            ))
        ))
    }

    pub fn from_explicit_id(id: impl Into<String>) -> Self {
        Self(format!("explicit:{}", id.into()))
    }
}

/// One deterministic synthetic absolute root per repository. On Windows the
/// verbatim drive path avoids dependence on the process's current drive.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TreeLogicalRoot(PathBuf);

impl TreeLogicalRoot {
    pub fn for_repo(repo_id: &LogicalRepoId) -> Self {
        let digest = lower_hex_string(&hash_domain_bytes(
            b"tree-logical-root-v1",
            repo_id.0.as_bytes(),
        ));
        #[cfg(windows)]
        let base = PathBuf::from(r"\\?\C:\__bifrost_tree__");
        #[cfg(not(windows))]
        let base = PathBuf::from("/__bifrost_tree__");
        Self(base.join(digest))
    }

    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TreeScope {
    Whole,
    Subset(Arc<BTreeSet<PathBuf>>),
}

/// Whether a tree-backed project may fall back to `host_root` / `host_config_dir`
/// for untracked workspace configuration documents (`.bifrost/*`) and
/// workspace-local semantic models (`.bifrost/semantic-models`) when the
/// pinned tree does not hold them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HostWorkspaceFallback {
    /// Fall back to `host_config_dir` / `host_root` (default for live-session
    /// tree captures that reflect the host's untracked `.bifrost/` files).
    #[default]
    Allow,
    /// Never fall back to the host checkout for `.bifrost/*` config documents
    /// or `.bifrost/semantic-models`. `host_root` stays available only for
    /// host-side toolchain/dependency discovery (e.g. Go `go list` staging,
    /// compiler/SDK discovery). Used by committed revision images so live
    /// checkout edits never alter committed results and synthetic roots are
    /// never probed on the host filesystem.
    TreeOnly,
}

/// Where a tree-backed project finds the host-side documents the tree does not
/// hold. A tree project's `root()` is a synthetic spelling that may name no
/// directory, so the host's untracked configuration is reached only through
/// this context (`Project::host_external_context`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostExternalContext {
    /// The host's real checkout directory for this tree, when there is one.
    /// Host-facing absolute paths (rename edits, reports) are spelled under it
    /// instead of the project's synthetic `root()`. Untracked
    /// `.bifrost/*` documents are read beneath it unless `host_config_dir`
    /// replaces `<host_root>/.bifrost`, and only when
    /// [`HostWorkspaceFallback::Allow`] is set.
    pub host_root: Option<PathBuf>,
    /// The host directory that replaces `<host_root>/.bifrost`: the document
    /// `.bifrost/packs.json` is read from `<host_config_dir>/packs.json`.
    /// Applies only to documents under `.bifrost` and only when
    /// [`HostWorkspaceFallback::Allow`] is set.
    pub host_config_dir: Option<PathBuf>,
    /// Whether the host's untracked workspace documents and workspace-local
    /// semantic models may stand in for the tree's. See [`HostWorkspaceFallback`].
    pub workspace_fallback: HostWorkspaceFallback,
}

impl HostExternalContext {
    /// Whether `.bifrost/*` documents and `.bifrost/semantic-models` may be
    /// read from the host checkout when the pinned tree does not hold them.
    pub fn allows_host_workspace_fallback(&self) -> bool {
        self.workspace_fallback == HostWorkspaceFallback::Allow
    }

    /// The context of a committed revision image: the host root stays available
    /// for host-side toolchain and dependency discovery, while every workspace
    /// configuration document and workspace-local semantic model is answered by
    /// the pinned tree alone.
    pub fn for_committed_revision(host_root: Option<PathBuf>) -> Self {
        Self {
            host_root,
            host_config_dir: None,
            workspace_fallback: HostWorkspaceFallback::TreeOnly,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_identity_round_trip_and_distinct_absolute_roots() {
        let oid = git2::Oid::hash_object(git2::ObjectType::Tree, b"").unwrap();
        let tree = TreeOid::from(oid);
        assert_eq!(tree.to_string().parse::<TreeOid>().unwrap(), tree);
        assert!("abcd".parse::<TreeOid>().is_err());
        assert_eq!(git2::Oid::from(tree), oid);
        let one = LogicalRepoId::from_explicit_id("one");
        let two = LogicalRepoId::from_explicit_id("two");
        let root = TreeLogicalRoot::for_repo(&one);
        assert!(root.as_path().is_absolute());
        assert_eq!(root, TreeLogicalRoot::for_repo(&one));
        assert_ne!(root, TreeLogicalRoot::for_repo(&two));
        assert_ne!(
            LogicalRepoId::from_canonical_remote_url("same"),
            LogicalRepoId::from_explicit_id("same")
        );
    }
}
