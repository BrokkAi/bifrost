//! Answers "what did a bounded revision image leave out" from the endpoint's
//! Git tree, lazily, without walking the whole tree.
//!
//! A path is omitted if and only if the endpoint holds an entry there and the
//! image did not materialize it. The endpoint is the Git tree, adjusted for a
//! working-tree endpoint by an overlay: paths the worktree holds that the tree
//! lacks or changed (`overlay_present`) and tree paths it deleted
//! (`overlay_absent`). Links are resolved lazily in the Git tree only when
//! the overlay is empty; otherwise all links stay opaque because their targets
//! may have changed in the worktree. A file or dangling link resolved from
//! the exact tree is an unmaterialized leaf: it is omitted, but no entry exists
//! below it. Directory links, unresolved links and gitlinks stay opaque, so
//! probes below them are omitted. A path the endpoint does not hold
//! is not omitted: Rust probes both `foo.rs` and `foo/mod.rs`, and only one of
//! them exists.
//!
//! Names use the shared component equivalence of `bifrost-core`, because the
//! analyzed volume may fold case, normalize Unicode, ignore trailing dots and
//! spaces, and expose 8.3 short names. Like `lookup_exact_tree`, `reach` follows
//! one exact tree path and refuses as opaque when any sibling may alias a probe
//! component; it never follows a multi-entry frontier. An unclassifiable probe
//! component also fails closed, even below an absent path. Aliasing is not
//! transitive, so memoized prefixes are keyed by the raw probe spelling, never
//! a folded key.
//!
//! `OverlayTrie` indexes every `overlay_present` path by exact component. Each
//! node summarizes its children's `DirectoryComponentEquivalence`, so a probe
//! refuses an aliased exact or missing child in constant time per level. Only
//! unmaterialized overlay paths set the omission flags. A non-UTF-8 sibling
//! therefore makes affected probes fail closed as omitted. Git object errors
//! and whole-tree walks that encounter non-UTF-8 names still return
//! `Err(ListingUnknown)`.
//!
//! `dirs_with_omissions` shares a request-local `HashSet<Oid>` of trees proven
//! to contain no blob or gitlink anywhere below them, so leafless shared-OID
//! DAG subtrees are scanned once while every completed non-leafless occurrence
//! is accounted for by explicit materialized or deleted paths.

use super::{CleanSubtreeEntry, RevisionObjectDatabase};
use brokk_bifrost_core::analyzer::project::{
    BoundedConfigurationEntry, BoundedListingResolver, ListingUnknown,
};
use git2::{ObjectType, Oid, Repository, Tree, TreeEntry};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Component, Path};
use std::sync::{Arc, OnceLock};

/// What a resolver holds; see `BoundedTreeOmission`.
pub struct BoundedSets {
    pub tree: Oid,
    pub materialized: Arc<[String]>,
    pub overlay_present: Arc<[String]>,
    pub overlay_absent: Arc<[String]>,
    pub digest: [u8; 32],
}

pub struct GitTreeResolver {
    objects: Arc<RevisionObjectDatabase>,
    sets: BoundedSets,
    /// Derived on first use.
    materialized_exact: OnceLock<HashSet<String>>,
    absent_exact: OnceLock<HashSet<String>>,
    overlay_trie: OnceLock<OverlayTrie>,
}

/// What a tree holds at one path.
#[derive(Clone)]
enum Node<'r> {
    Tree(Tree<'r>),
    Blob,
    /// A gitlink, directory link or unresolved link; probes below it are omitted.
    Opaque,
}

/// A tree entry reached by a probe, with its actual path in the tree.
#[derive(Clone)]
struct Entry<'r> {
    node: Node<'r>,
    path: String,
}

/// The exact entry one probe prefix reaches, or why no exact answer is safe.
#[derive(Clone)]
enum Reached<'r> {
    Exact(Entry<'r>),
    Absent,
    Opaque,
}

/// Slash paths indexed by exact component, with equivalence summaries for
/// detecting aliases without scanning sibling paths during a probe. The bounded
/// resolver indexes its overlay-present paths; revision images index their
/// visible files.
#[derive(Default)]
pub(super) struct OverlayTrie {
    nodes: Vec<OverlayNode>,
}

#[derive(Default)]
struct OverlayNode {
    children: HashMap<String, usize>,
    equivalence: brokk_bifrost_core::analyzer::project::DirectoryComponentEquivalence,
    parent: usize,
    /// A recorded path ends here that is flagged (not materialized, omitted).
    omitted_here: bool,
    /// A flagged recorded path ends strictly below here.
    omitted_below: bool,
}

impl OverlayTrie {
    fn build(paths: &[String], is_omitted: impl Fn(&str) -> bool) -> Self {
        let mut trie = Self {
            nodes: vec![OverlayNode::default()],
        };
        for path in paths {
            trie.insert(path, is_omitted(path));
        }
        trie.finish();
        trie
    }

    /// Record one slash path. Call [`Self::finish`] after the last insert.
    pub(super) fn insert(&mut self, path: &str, omitted: bool) {
        if self.nodes.is_empty() {
            self.nodes.push(OverlayNode::default());
        }
        let mut at = 0usize;
        for part in path.split('/') {
            let existing = self.nodes[at].children.get(part).copied();
            at = match existing {
                Some(child) => child,
                None => {
                    let child = self.nodes.len();
                    self.nodes.push(OverlayNode {
                        parent: at,
                        ..OverlayNode::default()
                    });
                    self.nodes[at].children.insert(part.to_owned(), child);
                    self.nodes[at]
                        .equivalence
                        .insert_name(Some(std::ffi::OsStr::new(part)));
                    child
                }
            };
        }
        self.nodes[at].omitted_here |= omitted;
    }

    /// Record one relative path by its raw `Normal` components. Non-UTF-8
    /// components are recorded as uncertain in their parent directory without
    /// lossy conversion, matching direct component scans and batch checks.
    /// Call [`Self::finish`] after the last insert.
    pub(super) fn insert_path(&mut self, rel_path: &Path, omitted: bool) {
        if self.nodes.is_empty() {
            self.nodes.push(OverlayNode::default());
        }
        let mut at = 0usize;
        let mut saw_normal = false;
        for component in rel_path.components() {
            let Component::Normal(name) = component else {
                return;
            };
            saw_normal = true;
            let Some(part) = name.to_str() else {
                self.nodes[at].equivalence.insert_name(Some(name));
                self.nodes[at].omitted_below |= omitted;
                return;
            };
            let existing = self.nodes[at].children.get(part).copied();
            at = match existing {
                Some(child) => child,
                None => {
                    let child = self.nodes.len();
                    self.nodes.push(OverlayNode {
                        parent: at,
                        ..OverlayNode::default()
                    });
                    self.nodes[at].children.insert(part.to_owned(), child);
                    self.nodes[at].equivalence.insert_name(Some(name));
                    child
                }
            };
        }
        if saw_normal {
            self.nodes[at].omitted_here |= omitted;
        }
    }

    /// Propagate `omitted_below` to every ancestor.
    pub(super) fn finish(&mut self) {
        // Children are created after their parents, so one reverse pass
        // propagates `omitted_below` to the root.
        for child in (1..self.nodes.len()).rev() {
            if self.nodes[child].omitted_here || self.nodes[child].omitted_below {
                let parent = self.nodes[child].parent;
                self.nodes[parent].omitted_below = true;
            }
        }
    }

    /// Whether `parts` equals a recorded path or may alias a recorded entry.
    /// A probe below a recorded path is not a collision: nothing aliases it.
    /// A component that may be an alias of a recorded sibling refuses, exactly
    /// as `may_omit` does; a probe that leaves the recorded paths at an
    /// unaliased component is decided.
    pub(super) fn contains_or_aliases(&self, parts: &[&str]) -> bool {
        if self.nodes.is_empty() {
            // Nothing recorded: only the first component can still be refused,
            // as the direct comparison refuses an uncertain first component.
            return parts.first().is_some_and(|part| {
                matches!(
                    brokk_bifrost_core::analyzer::project::path_component_equivalence(
                        std::ffi::OsStr::new(part)
                    ),
                    brokk_bifrost_core::analyzer::project::PathComponentEquivalence::Uncertain
                )
            });
        }
        let mut at = 0usize;
        for part in parts {
            let node = &self.nodes[at];
            let exact = node.children.get(*part).copied();
            let aliased = if exact.is_some() {
                node.equivalence
                    .has_other_aliasing_sibling(std::ffi::OsStr::new(part))
            } else {
                node.equivalence
                    .has_aliasing_entry(std::ffi::OsStr::new(part))
            };
            if aliased {
                return true;
            }
            match exact {
                Some(child) => at = child,
                None => return false,
            }
        }
        self.nodes[at].omitted_here
    }

    /// Charge the retained allocation of this index.
    pub(super) fn charge(&self, heap: &mut brokk_bifrost_store_api::cache_budget::RetainedHeap) {
        use brokk_bifrost_core::retention_budget::RetainedBytes;
        heap.vec(&self.nodes);
        for node in &self.nodes {
            heap.map(&node.children);
            for key in node.children.keys() {
                heap.add_allocation(key.capacity());
            }
            heap.add_allocation(node.equivalence.retained_bytes());
        }
    }

    fn may_omit(&self, parts: &[&str], strict_below: bool) -> bool {
        let mut at = 0usize;
        for part in parts {
            let node = &self.nodes[at];
            let exact = node.children.get(*part).copied();
            let aliased = if exact.is_some() {
                node.equivalence
                    .has_other_aliasing_sibling(std::ffi::OsStr::new(part))
            } else {
                node.equivalence
                    .has_aliasing_entry(std::ffi::OsStr::new(part))
            };
            if aliased {
                return true;
            }
            if let Some(child) = exact {
                at = child;
            } else {
                return false;
            }
        }
        if strict_below {
            self.nodes[at].omitted_below
        } else {
            self.nodes[at].omitted_here
        }
    }
}

fn unknown(reason: impl Into<String>) -> ListingUnknown {
    ListingUnknown {
        reason: reason.into(),
    }
}

fn git_unknown(error: git2::Error) -> ListingUnknown {
    unknown(format!("Git object database error: {error}"))
}

/// What one walk of a tree proves about every mount of that tree OID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SubtreeProof {
    /// Contains no blob, symlink, gitlink or other non-tree entry anywhere,
    /// and no overlay-shadowed entry. Valid inside and outside named
    /// directories.
    Leafless,
    /// Contains at least one leaf, or came from the cross-call clean census,
    /// which proves only that no matching name occurs outside a named
    /// directory. Holds no matching name, named directory, uncertain or
    /// backslash entry, symlink, gitlink or overlay-shadowed entry. Valid only
    /// where the tree is not under a named directory.
    NoNamedEntries,
}

/// Folds the proof of a finished or skipped child tree into its parent's.
/// `None` means the answer depends on the mount path and is never memoized by
/// OID. An empty subtree adds nothing under any name or mount, so it keeps the
/// parent's proof even across a named edge.
fn fold_child_tree(
    parent: &mut Option<SubtreeProof>,
    edge_interesting: bool,
    child: Option<SubtreeProof>,
) {
    *parent = match (*parent, child) {
        (Some(proof), Some(SubtreeProof::Leafless)) => Some(proof),
        (Some(_), Some(SubtreeProof::NoNamedEntries)) if !edge_interesting => {
            Some(SubtreeProof::NoNamedEntries)
        }
        _ => None,
    };
}

impl GitTreeResolver {
    pub(super) fn certifies_listing(
        &self,
        record: &brokk_bifrost_core::analyzer::project::BoundedTreeOmission,
    ) -> bool {
        self.sets.tree == record.tree()
            && self.sets.digest == record.digest()
            && self.sets.materialized == *record.materialized()
            && self.sets.overlay_present == *record.overlay_present()
            && self.sets.overlay_absent == *record.overlay_absent()
    }
    /// A resolver for the endpoint `sets` describe. Fails when the object
    /// database cannot read the tree: a record that cannot be queried must not
    /// replace the root Unknown omission.
    pub fn open(
        objects: Arc<RevisionObjectDatabase>,
        sets: BoundedSets,
    ) -> Result<Self, ListingUnknown> {
        objects
            .with_repository(|repo| repo.find_tree(sets.tree).map(|_| ()).map_err(git_unknown))
            .map_err(unknown)??;
        Ok(Self {
            objects,
            sets,
            materialized_exact: OnceLock::new(),
            absent_exact: OnceLock::new(),
            overlay_trie: OnceLock::new(),
        })
    }

    fn is_materialized(&self, path: &str) -> bool {
        self.materialized_exact
            .get_or_init(|| self.sets.materialized.iter().cloned().collect())
            .contains(path)
    }

    fn is_deleted(&self, path: &str) -> bool {
        self.absent_exact
            .get_or_init(|| self.sets.overlay_absent.iter().cloned().collect())
            .contains(path)
    }

    /// The overlay-present paths indexed by component equivalence, built on
    /// first use.
    fn overlay_trie(&self) -> &OverlayTrie {
        self.overlay_trie.get_or_init(|| {
            OverlayTrie::build(&self.sets.overlay_present, |path| {
                !self.is_materialized(path)
            })
        })
    }

    /// The tree that certifies a symlink's target kind, if any. With an
    /// overlay the base tree cannot: an unchanged link can now reach a
    /// directory where its target was a file.
    fn symlink_root<'a, 'r>(&self, root: &'a Tree<'r>) -> Option<&'a Tree<'r>> {
        (self.sets.overlay_present.is_empty() && self.sets.overlay_absent.is_empty())
            .then_some(root)
    }

    /// Every symlink of the endpoint's tree, with whether probes treat it as a
    /// file (`true`) or as opaque. It classifies through `node_of`, as probes
    /// do, so the two cannot disagree.
    ///
    /// A subtree object that cannot be read is skipped when `other` holds the
    /// same oid at the same path and cannot read it either. Both endpoints
    /// read one repository, so every probe into that subtree is Unknown on
    /// both sides, and a link elsewhere whose target passes through it is
    /// Unresolved on both sides: no omission there can differ. An unreadable
    /// subtree that differs between the endpoints, or is unreadable on one
    /// side only, fails closed.
    fn symlink_is_file(
        &self,
        other: &GitTreeResolver,
        repo: &Repository,
    ) -> Result<HashMap<String, bool>, ListingUnknown> {
        let root = repo.find_tree(self.sets.tree).map_err(git_unknown)?;
        let symlink_root = self.symlink_root(&root);
        let mut links = HashMap::new();
        let mut stack = vec![(root.id(), String::new())];
        while let Some((id, prefix)) = stack.pop() {
            let tree = match repo.find_tree(id) {
                Ok(tree) => tree,
                Err(error) => {
                    if other.same_unreadable_tree(repo, &prefix, id)? {
                        continue;
                    }
                    return Err(git_unknown(error));
                }
            };
            for entry in tree.iter() {
                // Probes are UTF-8 strings, so none names an entry whose name
                // is not UTF-8 or anything below it, and a link target (which
                // `resolve_git_tree_symlink` accepts only as UTF-8) cannot
                // traverse such a component. The entry has no omission status
                // that can differ between the endpoints, so it is skipped.
                let Some(name) = entry.name() else {
                    continue;
                };
                let path = format!("{prefix}{name}");
                if entry.kind() == Some(ObjectType::Tree) {
                    stack.push((entry.id(), format!("{path}/")));
                } else if entry.filemode() == 0o120000 {
                    let node = node_of(repo, symlink_root, &path, &entry, None)?;
                    links.insert(path, matches!(node, Node::Blob));
                }
            }
        }
        Ok(links)
    }

    /// Whether this endpoint holds the unreadable tree `id` at `prefix` (the
    /// directory path with a trailing slash, or empty for the root).
    fn same_unreadable_tree(
        &self,
        repo: &Repository,
        prefix: &str,
        id: Oid,
    ) -> Result<bool, ListingUnknown> {
        if repo.find_tree(id).is_ok() {
            return Ok(false);
        }
        let root = repo.find_tree(self.sets.tree).map_err(git_unknown)?;
        Ok(brokk_bifrost_core::gitblob::tree_entry_by_components(
            repo,
            &root,
            prefix.trim_end_matches('/').split('/'),
        )
        .is_some_and(|entry| entry.id() == id))
    }

    fn with_repo<T>(
        &self,
        f: impl FnOnce(&Repository) -> Result<T, ListingUnknown>,
    ) -> Result<T, ListingUnknown> {
        self.objects.with_repository(f).map_err(unknown)?
    }
}

/// The exact evidence of one literal probe against the endpoint's tree:
/// original entry modes, exact (unfolded) components, and tree-only
/// directories and opaque subtrees retained. The folded omission index and
/// the probe-time lowering of a symlink to a blob never prove admission or
/// absence here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExactTreeEntry {
    /// A regular blob at the probe. Whether the image omitted it is the
    /// caller's question; an unmaterialized regular path is indeterminate,
    /// never absent.
    File,
    /// A tree at the probe, including a directory no materialized file names.
    Directory,
    /// A symlink at the probe or above it. Refused, never lowered to a blob.
    Symlink,
    /// A nonregular leaf, terminal for a file literal.
    NonRegular,
    /// A gitlink or an entry of unknown or unexpected kind at or above the
    /// probe.
    Opaque,
    /// No entry at the probe, an entry shadowed by a frozen overlay deletion,
    /// or a probe that descends below a file.
    Absent,
}

fn tree_entry_may_alias(
    tree: &Tree<'_>,
    part: &str,
    exact: bool,
    cancellation: Option<&brokk_bifrost_core::CancellationToken>,
) -> bool {
    use brokk_bifrost_core::analyzer::project::{
        PathComponentEquivalence, components_may_alias, path_component_equivalence,
    };
    let wanted = path_component_equivalence(std::ffi::OsStr::new(part));
    if matches!(wanted, PathComponentEquivalence::Uncertain) {
        return true;
    }
    let mut scanned = 0usize;
    tree.iter().any(|entry| {
        scanned = scanned.wrapping_add(1);
        // An observed cancellation answers `true`; the caller reports it.
        if brokk_bifrost_core::cancellation::is_cancelled_at_checkpoint(cancellation, scanned) {
            return true;
        }
        let Some(name) = entry.name() else {
            return true;
        };
        (!exact || name != part)
            && components_may_alias(
                &wanted,
                &path_component_equivalence(std::ffi::OsStr::new(name)),
            )
    })
}

pub(super) type TreeEquivalenceCache = brokk_bifrost_core::retention_budget::BudgetRegion<
    Oid,
    Option<brokk_bifrost_core::analyzer::project::DirectoryComponentEquivalence>,
>;
#[derive(Clone, Copy)]
pub(super) struct BoundedTreeCache<'a> {
    pub region: &'a TreeEquivalenceCache,
    pub budget: &'a brokk_bifrost_core::retention_budget::RetentionBudget,
    pub retired: &'a std::sync::atomic::AtomicBool,
    pub backoff: &'a std::sync::atomic::AtomicUsize,
    pub filling: &'a std::sync::atomic::AtomicBool,
}
const BOUNDED_TREE_CACHE_BACKOFF_PROBES: usize = 64;
#[cfg(test)]
thread_local! { pub(super) static BOUNDED_TREE_EQUIVALENCE_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

fn cached_tree_alias(
    repo: &Repository,
    oid: Oid,
    part: &str,
    exact: bool,
    cache: Option<BoundedTreeCache<'_>>,
    open_tree: Option<&Tree<'_>>,
    cancellation: Option<&brokk_bifrost_core::CancellationToken>,
) -> Result<bool, ListingUnknown> {
    use brokk_bifrost_core::analyzer::project::{
        DirectoryComponentEquivalence, PathComponentEquivalence, path_component_equivalence,
    };
    use std::sync::atomic::Ordering;
    if matches!(
        path_component_equivalence(part.as_ref()),
        PathComponentEquivalence::Uncertain
    ) {
        return Ok(true);
    }
    if let Some(cache) = cache
        && !cache.retired.load(Ordering::SeqCst)
    {
        if let Some(entry) = cache.region.get(&oid) {
            if let Some(index) = entry.as_ref() {
                return Ok(if exact {
                    index.has_other_aliasing_sibling(part.as_ref())
                } else {
                    index.has_aliasing_entry(part.as_ref())
                });
            }
            let owned;
            let tree = if let Some(tree) = open_tree {
                tree
            } else {
                owned = repo.find_tree(oid).map_err(git_unknown)?;
                &owned
            };
            return Ok(tree_entry_may_alias(tree, part, exact, cancellation));
        }
        let minimum = std::mem::size_of::<DirectoryComponentEquivalence>()
            .saturating_add(brokk_bifrost_core::retention_budget::ENTRY_OVERHEAD_BYTES);
        let backing_off = cache
            .backoff
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_ok();
        if !backing_off
            && cache.budget.capacity_bytes() >= minimum as u64
            && cache
                .filling
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            let _fill_guard = super::FoldedFillGuard(cache.filling);
            if let Some(entry) = cache.region.get(&oid) {
                if let Some(index) = entry.as_ref() {
                    return Ok(if exact {
                        index.has_other_aliasing_sibling(part.as_ref())
                    } else {
                        index.has_aliasing_entry(part.as_ref())
                    });
                }
                let owned;
                let tree = if let Some(tree) = open_tree {
                    tree
                } else {
                    owned = repo.find_tree(oid).map_err(git_unknown)?;
                    &owned
                };
                return Ok(tree_entry_may_alias(tree, part, exact, cancellation));
            }
            let owned;
            let tree = if let Some(tree) = open_tree {
                tree
            } else {
                owned = repo.find_tree(oid).map_err(git_unknown)?;
                &owned
            };
            #[cfg(test)]
            BOUNDED_TREE_EQUIVALENCE_BUILDS.with(|n| n.set(n.get() + 1));
            let mut index = DirectoryComponentEquivalence::default();
            for (scanned, entry) in tree.iter().enumerate() {
                // A stopped fill answers `true` and publishes no partial index.
                if brokk_bifrost_core::cancellation::is_cancelled_at_checkpoint(
                    cancellation,
                    scanned,
                ) {
                    return Ok(true);
                }
                index.insert_name(entry.name().map(std::ffi::OsStr::new));
            }
            let answer = if exact {
                index.has_other_aliasing_sibling(part.as_ref())
            } else {
                index.has_aliasing_entry(part.as_ref())
            };
            if !cache.retired.load(Ordering::SeqCst) {
                use brokk_bifrost_core::retention_budget::{BudgetedValue, RefusalCause};
                match cache.region.insert(oid, Some(index)) {
                    BudgetedValue::Retained(_) => cache.backoff.store(0, Ordering::Relaxed),
                    BudgetedValue::RequestOwned { cause, .. } => {
                        let marker_retained = matches!(
                            cause,
                            RefusalCause::Oversized | RefusalCause::WeightOverflow
                        ) && !cache.retired.load(Ordering::SeqCst)
                            && matches!(cache.region.insert(oid, None), BudgetedValue::Retained(_));
                        cache.backoff.store(
                            if marker_retained {
                                0
                            } else {
                                BOUNDED_TREE_CACHE_BACKOFF_PROBES
                            },
                            Ordering::Relaxed,
                        );
                    }
                }
                if cache.retired.load(Ordering::SeqCst) {
                    cache.region.invalidate_all();
                }
            }
            return Ok(answer);
        }
    }
    let owned;
    let tree = if let Some(tree) = open_tree {
        tree
    } else {
        owned = repo.find_tree(oid).map_err(git_unknown)?;
        &owned
    };
    Ok(tree_entry_may_alias(tree, part, exact, cancellation))
}

fn surviving_tree_alias(
    repo: &Repository,
    step: (Oid, &str, &str, bool),
    deleted: Option<&dyn Fn(&str) -> bool>,
    cache: Option<BoundedTreeCache<'_>>,
    open_tree: Option<&Tree<'_>>,
    cancellation: Option<&brokk_bifrost_core::CancellationToken>,
) -> Result<bool, ListingUnknown> {
    use brokk_bifrost_core::analyzer::project::{
        PathComponentEquivalence, components_may_alias, path_component_equivalence,
    };
    let (oid, dir, part, exact) = step;
    let wanted = path_component_equivalence(std::ffi::OsStr::new(part));
    if matches!(wanted, PathComponentEquivalence::Uncertain) {
        return Ok(true);
    }
    if !cached_tree_alias(repo, oid, part, exact, cache, open_tree, cancellation)? {
        return Ok(false);
    }
    let Some(deleted) = deleted else {
        return Ok(true);
    };
    let owned;
    let tree = if let Some(tree) = open_tree {
        tree
    } else {
        owned = repo.find_tree(oid).map_err(git_unknown)?;
        &owned
    };
    let mut scanned = 0usize;
    Ok(tree.iter().any(|entry| {
        scanned = scanned.wrapping_add(1);
        if brokk_bifrost_core::cancellation::is_cancelled_at_checkpoint(cancellation, scanned) {
            return true;
        }
        let Some(name) = entry.name() else {
            return true;
        };
        let child = if dir.is_empty() {
            name.to_owned()
        } else {
            format!("{dir}/{name}")
        };
        !deleted(&child)
            && (!exact || name != part)
            && components_may_alias(
                &wanted,
                &path_component_equivalence(std::ffi::OsStr::new(name)),
            )
    }))
}

fn visited_trees_have_alias(
    repo: &Repository,
    visited: &[(Oid, String, &str, bool)],
    deleted: Option<&dyn Fn(&str) -> bool>,
    cache: Option<BoundedTreeCache<'_>>,
) -> Result<bool, ListingUnknown> {
    for (tree, dir, part, exact) in visited {
        if surviving_tree_alias(repo, (*tree, dir, part, *exact), deleted, cache, None, None)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Check base-tree siblings up to an overlay boundary.
pub(super) fn tree_path_has_aliasing_entry(
    objects: &Arc<RevisionObjectDatabase>,
    tree: Oid,
    stop_at: impl Fn(&str) -> bool,
    deleted: Option<&dyn Fn(&str) -> bool>,
    path: &str,
    cache: Option<BoundedTreeCache<'_>>,
) -> Result<bool, ListingUnknown> {
    let parts = components(path, false)?;
    objects
        .with_repository(|repo| {
            let mut tree = repo.find_tree(tree).map_err(git_unknown)?;
            let mut prefix = String::new();
            for part in parts {
                let id = {
                    let entry = tree.get_name(part);
                    if surviving_tree_alias(
                        repo,
                        (tree.id(), &prefix, part, entry.is_some()),
                        deleted,
                        cache,
                        Some(&tree),
                        None,
                    )? {
                        return Ok(true);
                    }
                    if !prefix.is_empty() {
                        prefix.push('/');
                    }
                    prefix.push_str(part);
                    if stop_at(&prefix) {
                        return Ok(false);
                    }
                    let Some(entry) = entry else {
                        return Ok(false);
                    };
                    if entry.kind() != Some(ObjectType::Tree) {
                        return Ok(false);
                    }
                    entry.id()
                };
                tree = repo.find_tree(id).map_err(git_unknown)?;
            }
            Ok(false)
        })
        .map_err(unknown)?
}

/// Literal point lookup against the tree and original tree modes.
pub(super) fn lookup_exact_tree(
    objects: &Arc<RevisionObjectDatabase>,
    tree: Oid,
    deleted: Option<&dyn Fn(&str) -> bool>,
    path: &str,
    cache: Option<BoundedTreeCache<'_>>,
) -> Result<ExactTreeEntry, ListingUnknown> {
    let parts = components(path, false)?;
    objects
        .with_repository(|repo| {
            let mut tree = repo.find_tree(tree).map_err(git_unknown)?;
            let mut parts = parts.iter().peekable();
            let mut prefix = String::new();
            let mut visited = Vec::new();
            while let Some(&part) = parts.next() {
                let entry = tree.get_name(part);
                visited.push((tree.id(), prefix.clone(), part, entry.is_some()));
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(part);
                if deleted.is_some_and(|f| f(&prefix)) || entry.is_none() {
                    return Ok(
                        if visited_trees_have_alias(repo, &visited, deleted, cache)? {
                            ExactTreeEntry::Opaque
                        } else {
                            ExactTreeEntry::Absent
                        },
                    );
                }
                let entry = entry.expect("entry was checked");
                let leaf = parts.peek().is_none();
                let (kind, mode, id) = (entry.kind(), entry.filemode(), entry.id());
                drop(entry);
                match kind {
                    Some(ObjectType::Tree) => {
                        tree = repo.find_tree(id).map_err(git_unknown)?;
                        if leaf {
                            return Ok(ExactTreeEntry::Directory);
                        }
                    }
                    Some(ObjectType::Blob) => {
                        return Ok(match mode {
                            0o120000 => ExactTreeEntry::Symlink,
                            0o100644 | 0o100664 | 0o100755 if leaf => ExactTreeEntry::File,
                            0o100644 | 0o100664 | 0o100755 => {
                                if visited_trees_have_alias(repo, &visited, deleted, cache)? {
                                    ExactTreeEntry::Opaque
                                } else {
                                    ExactTreeEntry::Absent
                                }
                            }
                            _ if leaf => ExactTreeEntry::NonRegular,
                            _ => ExactTreeEntry::Opaque,
                        });
                    }
                    Some(ObjectType::Commit) => return Ok(ExactTreeEntry::Opaque),
                    other => return Err(unknown(format!("unexpected tree entry kind {other:?}"))),
                }
            }
            Ok(ExactTreeEntry::Directory)
        })
        .map_err(unknown)?
}

#[cfg(test)]
thread_local! {
    static SUBTREE_OMISSION_TREE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl GitTreeResolver {
    /// Whether an entry of the endpoint at `path` is left out: a tree entry
    /// the worktree did not delete, and not materialized.
    fn entry_is_omitted(&self, path: &str) -> bool {
        !self.is_deleted(path) && !self.is_materialized(path)
    }

    /// Whether an unmaterialized overlay path lies strictly below the exact
    /// directory `parts`, or aliasing makes that answer uncertain.
    fn present_below_is_omitted(&self, parts: &[&str]) -> bool {
        !self.sets.overlay_present.is_empty() && self.overlay_trie().may_omit(parts, true)
    }

    /// Whether the exact overlay path `parts` is unmaterialized, or aliasing
    /// makes that answer uncertain.
    fn present_at_is_omitted(&self, parts: &[&str]) -> bool {
        !self.sets.overlay_present.is_empty() && self.overlay_trie().may_omit(parts, false)
    }

    /// Whether any entry below the tree `id` at `prefix` is omitted. Stops at
    /// the first one; never leaves the subtree.
    ///
    /// `leafless` caches tree OIDs proven to contain no blob or gitlink
    /// anywhere below them across one `dirs_with_omissions` call. Only empty
    /// subtrees are path-independent and safe to skip by OID; any tree that
    /// contains even one materialized or deleted leaf depends on its full path
    /// prefix and is never inserted into `leafless`.
    fn subtree_has_omission(
        &self,
        repo: &Repository,
        id: Oid,
        prefix: String,
        leafless: &mut HashSet<Oid>,
    ) -> Result<bool, ListingUnknown> {
        enum Step {
            Enter(Oid, String),
            Exit(Oid, usize),
        }
        let mut leaves = 0usize;
        let mut stack = vec![Step::Enter(id, prefix)];
        while let Some(step) = stack.pop() {
            match step {
                Step::Enter(id, prefix) => {
                    if leafless.contains(&id) {
                        continue;
                    }
                    #[cfg(test)]
                    SUBTREE_OMISSION_TREE_READS.with(|count| count.set(count.get() + 1));
                    let tree = repo.find_tree(id).map_err(git_unknown)?;
                    stack.push(Step::Exit(id, leaves));
                    for entry in tree.iter() {
                        let name = entry
                            .name()
                            .ok_or_else(|| unknown("a Git tree entry name is not UTF-8"))?;
                        let path = format!("{prefix}{name}");
                        match entry.kind() {
                            Some(ObjectType::Tree) => {
                                stack.push(Step::Enter(entry.id(), format!("{path}/")));
                            }
                            Some(ObjectType::Commit | ObjectType::Blob) => {
                                if self.entry_is_omitted(&path) {
                                    return Ok(true);
                                }
                                leaves += 1;
                            }
                            other => {
                                return Err(unknown(format!(
                                    "unexpected tree entry kind {other:?}"
                                )));
                            }
                        }
                    }
                }
                Step::Exit(id, before_leaves) => {
                    if leaves == before_leaves {
                        leafless.insert(id);
                    }
                }
            }
        }
        Ok(false)
    }
}

/// Whether `tree` holds an entry other than `name` that may alias `name`:
/// probes match by component equivalence, so the two cannot be told apart. A
/// `name` that cannot be classified or a sibling whose name is not UTF-8
/// counts as an alias, so the answer fails closed. An observed cancellation
/// also answers `true`; the caller then reports the cancellation, never the
/// answer.
fn sibling_may_alias(
    tree: &Tree<'_>,
    name: &str,
    cancellation: Option<&brokk_bifrost_core::CancellationToken>,
) -> bool {
    use brokk_bifrost_core::analyzer::project::{
        PathComponentEquivalence, components_may_alias, path_component_equivalence,
    };
    if cancellation.is_some_and(brokk_bifrost_core::CancellationToken::is_cancelled) {
        return true;
    }
    let wanted = path_component_equivalence(std::ffi::OsStr::new(name));
    if matches!(wanted, PathComponentEquivalence::Uncertain) {
        return true;
    }
    let mut scanned = 0usize;
    tree.iter().any(|sibling| {
        scanned = scanned.wrapping_add(1);
        if brokk_bifrost_core::cancellation::is_cancelled_at_checkpoint(cancellation, scanned) {
            return true;
        }
        if sibling.name_bytes() == name.as_bytes() {
            return false;
        }
        let Some(other) = sibling.name() else {
            return true;
        };
        components_may_alias(
            &wanted,
            &path_component_equivalence(std::ffi::OsStr::new(other)),
        )
    })
}

fn node_of<'r>(
    repo: &'r Repository,
    root: Option<&Tree<'_>>,
    path: &str,
    entry: &TreeEntry<'_>,
    cancellation: Option<&brokk_bifrost_core::CancellationToken>,
) -> Result<Node<'r>, ListingUnknown> {
    match entry.kind() {
        Some(ObjectType::Tree) => repo
            .find_tree(entry.id())
            .map(Node::Tree)
            .map_err(git_unknown),
        Some(ObjectType::Blob) if entry.filemode() == 0o120000 => {
            use brokk_bifrost_core::gitblob::{
                GitTreeSymlinkTarget, resolve_git_tree_symlink_unless,
            };
            // Probes match by component equivalence, so a link whose component
            // may alias a different sibling cannot be told apart from it
            // here: it fails closed as opaque. An observed cancellation makes
            // every alias scan answer `true`, which stops the resolution at
            // its next step; the answer is then discarded, never classified.
            let target = root.map(|root| {
                resolve_git_tree_symlink_unless(repo, root, path, |tree, name| {
                    sibling_may_alias(tree, name, cancellation)
                })
            });
            if cancellation.is_some_and(brokk_bifrost_core::CancellationToken::is_cancelled) {
                return Err(unknown("the bounded tree walk was cancelled"));
            }
            Ok(match target {
                Some(GitTreeSymlinkTarget::File | GitTreeSymlinkTarget::Dangling) => Node::Blob,
                Some(GitTreeSymlinkTarget::Directory | GitTreeSymlinkTarget::Unresolved) | None => {
                    Node::Opaque
                }
            })
        }
        Some(ObjectType::Blob) => Ok(Node::Blob),
        Some(ObjectType::Commit) => Ok(Node::Opaque),
        other => Err(unknown(format!("unexpected tree entry kind {other:?}"))),
    }
}

/// A probe path as its components. A path that is empty, absolute or names a
/// parent directory cannot be a workspace-relative path. A directory probe
/// names the workspace root as "" or ".".
fn components(path: &str, allow_root: bool) -> Result<Vec<&str>, ListingUnknown> {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() || (allow_root && trimmed == ".") {
        return if allow_root {
            Ok(Vec::new())
        } else {
            Err(unknown(format!("probe {path:?} names no file")))
        };
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts
        .iter()
        .any(|part| part.is_empty() || *part == "." || *part == "..")
    {
        return Err(unknown(format!("probe {path:?} is not a normalized path")));
    }
    Ok(parts)
}

/// Follow the one exact tree path named by `parts`, refusing any aliasing
/// sibling instead of branching. Prefixes already followed in this batch are
/// reused through `memo`, keyed by the raw probe spelling because aliasing is
/// not transitive. An unclassifiable component fails closed even after the
/// exact path becomes absent.
fn reach<'r>(
    resolver: &GitTreeResolver,
    repo: &'r Repository,
    root: &Tree<'r>,
    parts: &[&str],
    memo: &mut HashMap<String, Reached<'r>>,
    cancellation: Option<&brokk_bifrost_core::CancellationToken>,
) -> Result<Reached<'r>, ListingUnknown> {
    use brokk_bifrost_core::analyzer::project::{
        PathComponentEquivalence, path_component_equivalence,
    };
    let symlink_root = resolver.symlink_root(root);
    let is_deleted = |path: &str| resolver.is_deleted(path);
    let deleted =
        (!resolver.sets.overlay_absent.is_empty()).then_some(&is_deleted as &dyn Fn(&str) -> bool);
    let mut reached = Reached::Exact(Entry {
        node: Node::Tree(root.clone()),
        path: String::new(),
    });
    let mut prefix_key = String::new();
    for part in parts {
        // A stopped walk publishes no memo entry; the caller reports it.
        if cancellation.is_some_and(|token| token.is_cancelled()) {
            return Err(unknown("the bounded tree walk was cancelled"));
        }
        if !prefix_key.is_empty() {
            prefix_key.push('/');
        }
        prefix_key.push_str(part);
        if matches!(
            path_component_equivalence(std::ffi::OsStr::new(part)),
            PathComponentEquivalence::Uncertain
        ) {
            memo.insert(prefix_key, Reached::Opaque);
            return Ok(Reached::Opaque);
        }
        if let Some(known) = memo.get(&prefix_key) {
            reached = known.clone();
            continue;
        }
        let next = match &reached {
            Reached::Opaque => return Ok(Reached::Opaque),
            Reached::Absent => Reached::Absent,
            Reached::Exact(Entry {
                node: Node::Opaque, ..
            }) => Reached::Opaque,
            Reached::Exact(Entry {
                node: Node::Blob, ..
            }) => Reached::Absent,
            Reached::Exact(Entry {
                node: Node::Tree(tree),
                path: dir_prefix,
            }) => {
                let exact = tree.get_name(part);
                if surviving_tree_alias(
                    repo,
                    (
                        tree.id(),
                        dir_prefix.trim_end_matches('/'),
                        part,
                        exact.is_some(),
                    ),
                    deleted,
                    None,
                    Some(tree),
                    cancellation,
                )? {
                    if cancellation.is_some_and(|token| token.is_cancelled()) {
                        return Err(unknown("the bounded tree walk was cancelled"));
                    }
                    Reached::Opaque
                } else if let Some(child) = exact {
                    let mut child_path = format!("{dir_prefix}{part}");
                    if resolver.is_deleted(&child_path) {
                        Reached::Absent
                    } else {
                        let node = node_of(repo, symlink_root, &child_path, &child, cancellation)?;
                        if matches!(node, Node::Tree(_)) {
                            child_path.push('/');
                        }
                        Reached::Exact(Entry {
                            node,
                            path: child_path,
                        })
                    }
                } else {
                    Reached::Absent
                }
            }
        };
        memo.insert(prefix_key.clone(), next.clone());
        reached = next;
    }
    Ok(reached)
}

/// One entry of a tree level: kind, mode and object id.
type LevelEntry = (Option<ObjectType>, i32, Oid);

/// The entries of one tree level by name.
fn level(tree: &Tree<'_>) -> Result<HashMap<String, LevelEntry>, ListingUnknown> {
    tree.iter()
        .map(|entry| {
            let name = entry
                .name()
                .ok_or_else(|| unknown("a Git tree entry name is not UTF-8"))?;
            Ok((
                name.to_string(),
                (entry.kind(), entry.filemode(), entry.id()),
            ))
        })
        .collect()
}

/// Every blob and gitlink path below the tree `id` at `prefix`.
fn files_below(
    repo: &Repository,
    id: Oid,
    prefix: &str,
    into: &mut BTreeSet<String>,
) -> Result<(), ListingUnknown> {
    let mut stack = vec![(id, prefix.to_string())];
    while let Some((id, prefix)) = stack.pop() {
        let tree = repo.find_tree(id).map_err(git_unknown)?;
        for (name, (kind, _, entry_id)) in level(&tree)? {
            let path = format!("{prefix}{name}");
            match kind {
                Some(ObjectType::Tree) => stack.push((entry_id, format!("{path}/"))),
                _ => {
                    into.insert(path);
                }
            }
        }
    }
    Ok(())
}

/// The paths whose entry differs between the trees `old` and `new`. A subtree
/// that has the same object id on both sides is skipped without being read,
/// so the cost follows the change, not the tree. (libgit2's own tree diff
/// reads such subtrees.) A directory that exists on one side only, or that is a
/// file on the other, contributes every path below it.
fn changed_tree_paths(
    repo: &Repository,
    old: Oid,
    new: Oid,
) -> Result<BTreeSet<String>, ListingUnknown> {
    let mut changed = BTreeSet::new();
    let mut stack = vec![(old, new, String::new())];
    while let Some((old, new, prefix)) = stack.pop() {
        let old_level = level(&repo.find_tree(old).map_err(git_unknown)?)?;
        let new_level = level(&repo.find_tree(new).map_err(git_unknown)?)?;
        let names: BTreeSet<&String> = old_level.keys().chain(new_level.keys()).collect();
        for name in names {
            let path = format!("{prefix}{name}");
            let sides = (old_level.get(name), new_level.get(name));
            if let (Some(old_entry), Some(new_entry)) = sides {
                if old_entry.1 == new_entry.1 && old_entry.2 == new_entry.2 {
                    continue;
                }
                if old_entry.0 == Some(ObjectType::Tree) && new_entry.0 == Some(ObjectType::Tree) {
                    stack.push((old_entry.2, new_entry.2, format!("{path}/")));
                    continue;
                }
            }
            for entry in [sides.0, sides.1].into_iter().flatten() {
                if entry.0 == Some(ObjectType::Tree) {
                    files_below(repo, entry.2, &format!("{path}/"), &mut changed)?;
                } else {
                    changed.insert(path.clone());
                }
            }
        }
    }
    Ok(changed)
}

impl BoundedListingResolver for GitTreeResolver {
    fn any_omitted_configuration_file(
        &self,
        keep: &dyn Fn(&str, BoundedConfigurationEntry) -> bool,
        may_hide_below: &dyn Fn(&str) -> bool,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<bool, brokk_bifrost_core::analyzer::project::ConfigurationListingError> {
        use brokk_bifrost_core::analyzer::configuration::{
            ConfigurationPathClassification, classify_configuration_path,
        };
        use brokk_bifrost_core::analyzer::project::ConfigurationListingError as Error;
        use brokk_bifrost_core::gitblob::{
            GitTreeSymlinkTarget, try_resolve_git_tree_symlink_unless,
        };
        let is_config = |path: &str| {
            matches!(
                classify_configuration_path(std::path::Path::new(path)),
                ConfigurationPathClassification::Supported(_)
            )
        };
        if cancellation.is_cancelled() {
            return Err(Error::Cancelled);
        }
        // Each frame holds one tree and its next index: space follows tree depth.
        self.objects
            .with_repository(|repo| {
                let root = repo.find_tree(self.sets.tree).map_err(git_unknown)?;
                let mut stack = vec![(root.clone(), 0usize, String::new())];
                let mut visited = 0usize;
                while let Some((tree, index, prefix)) = stack.last_mut() {
                    visited = visited.wrapping_add(1);
                    if brokk_bifrost_core::cancellation::is_cancelled_at_checkpoint(
                        Some(cancellation),
                        visited,
                    ) {
                        return Err(Error::Cancelled);
                    }
                    let Some(entry) = tree.get(*index) else {
                        stack.pop();
                        continue;
                    };
                    *index += 1;
                    let name = entry
                        .name()
                        .ok_or_else(|| unknown("a Git tree entry name is not UTF-8"))?;
                    let path = format!("{prefix}{name}");
                    let kind = entry.kind();
                    let mode = entry.filemode();
                    let oid = entry.id();
                    drop(entry);
                    if self.sets.overlay_absent.binary_search(&path).is_ok()
                        || self.sets.overlay_present.binary_search(&path).is_ok()
                    {
                        continue;
                    }
                    match kind {
                        Some(ObjectType::Tree) => {
                            let child = repo.find_tree(oid).map_err(git_unknown)?;
                            stack.push((child, 0, format!("{path}/")));
                        }
                        Some(ObjectType::Blob) if mode != 0o120000 => {
                            if self.sets.materialized.binary_search(&path).is_err()
                                && is_config(&path)
                                && keep(&path, BoundedConfigurationEntry::UnmaterializedFile)
                            {
                                return Ok(true);
                            }
                        }
                        Some(ObjectType::Blob) => {
                            let target = self
                                .symlink_root(&root)
                                .map(|root| {
                                    try_resolve_git_tree_symlink_unless(
                                        repo,
                                        root,
                                        &path,
                                        |tree, name| {
                                            sibling_may_alias(tree, name, Some(cancellation))
                                        },
                                    )
                                    .map_err(|error| unknown(error.to_string()))
                                })
                                .transpose()?;
                            if cancellation.is_cancelled() {
                                return Err(Error::Cancelled);
                            }
                            match target {
                                Some(GitTreeSymlinkTarget::Dangling) => {
                                    if self.sets.materialized.binary_search(&path).is_err()
                                        && is_config(&path)
                                        && keep(&path, BoundedConfigurationEntry::DanglingSymlink)
                                    {
                                        return Ok(true);
                                    }
                                }
                                Some(GitTreeSymlinkTarget::File) => {
                                    if self.sets.materialized.binary_search(&path).is_err()
                                        && is_config(&path)
                                        && keep(&path, BoundedConfigurationEntry::Symlink)
                                    {
                                        return Ok(true);
                                    }
                                }
                                Some(
                                    GitTreeSymlinkTarget::Directory
                                    | GitTreeSymlinkTarget::Unresolved,
                                )
                                | None => {
                                    if may_hide_below(&path) {
                                        return Err(unknown(
                                            "opaque directory may hide a configuration document",
                                        )
                                        .into());
                                    }
                                }
                            }
                        }
                        Some(ObjectType::Commit) => {
                            if may_hide_below(&path) {
                                return Err(unknown(
                                    "opaque directory may hide a configuration document",
                                )
                                .into());
                            }
                        }
                        other => {
                            return Err(
                                unknown(format!("unexpected tree entry kind {other:?}")).into()
                            );
                        }
                    }
                }
                for path in self.sets.overlay_present.iter() {
                    if cancellation.is_cancelled() {
                        return Err(Error::Cancelled);
                    }
                    if self.sets.materialized.binary_search(path).is_err()
                        && is_config(path)
                        && keep(path, BoundedConfigurationEntry::OverlayFile)
                    {
                        return Ok(true);
                    }
                }
                if cancellation.is_cancelled() {
                    return Err(Error::Cancelled);
                }
                Ok(false)
            })
            .map_err(|error| Error::Unknown(unknown(error)))?
    }
    fn any_omitted_named_entry(
        &self,
        file_names: &[&str],
        dir_names: &[&str],
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<bool, brokk_bifrost_core::analyzer::project::ConfigurationListingError> {
        use brokk_bifrost_core::analyzer::project::ConfigurationListingError as Error;
        use brokk_bifrost_core::analyzer::project::{
            PathComponentEquivalence, components_may_alias, path_component_equivalence,
        };
        if cancellation.is_cancelled() {
            return Err(Error::Cancelled);
        }
        use brokk_bifrost_core::gitblob::{
            GitTreeSymlinkTarget, try_resolve_git_tree_symlink_unless,
        };
        let equivalences = |names: &[&str]| {
            names
                .iter()
                .map(|name| path_component_equivalence(std::ffi::OsStr::new(name)))
                .collect::<Vec<_>>()
        };
        let file_equivs = equivalences(file_names);
        let dir_equivs = equivalences(dir_names);
        let digest_key = |value: &PathComponentEquivalence| match value {
            PathComponentEquivalence::Known {
                key,
                short_name_candidate,
            } => format!("{}:{key}", u8::from(*short_name_candidate)),
            PathComponentEquivalence::Uncertain => "uncertain".to_owned(),
        };
        let mut files = file_equivs.iter().map(digest_key).collect::<Vec<_>>();
        let mut dirs = dir_equivs.iter().map(digest_key).collect::<Vec<_>>();
        files.sort_unstable();
        files.dedup();
        dirs.sort_unstable();
        dirs.dedup();
        let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
            b"bounded-named-entry:v1",
        );
        for name in &files {
            hash.field("file", name.as_bytes());
        }
        for name in &dirs {
            hash.field("dir", name.as_bytes());
        }
        let digest = hash.finish();
        let matches = |actual: &PathComponentEquivalence,
                       candidates: &[PathComponentEquivalence]| {
            candidates
                .iter()
                .any(|candidate| components_may_alias(actual, candidate))
        };
        let overlay_path_matches = |path: &String| -> bool {
            if self.sets.materialized.binary_search(path).is_ok() {
                return false;
            }
            // A Unix name with a backslash can spell several components.
            if path.contains('\\') {
                return true;
            }
            let parts: Vec<_> = path.split('/').collect();
            parts.last().is_some_and(|name| {
                matches(
                    &path_component_equivalence(std::ffi::OsStr::new(name)),
                    &file_equivs,
                )
            }) || parts.iter().any(|name| {
                matches(
                    &path_component_equivalence(std::ffi::OsStr::new(name)),
                    &dir_equivs,
                )
            })
        };
        let overlay_has_match = || -> Result<bool, Error> {
            for (index, path) in self.sets.overlay_present.iter().enumerate() {
                if brokk_bifrost_core::cancellation::is_cancelled_at_checkpoint(
                    Some(cancellation),
                    index,
                ) {
                    return Err(Error::Cancelled);
                }
                if overlay_path_matches(path) {
                    return Ok(true);
                }
            }
            if cancellation.is_cancelled() {
                return Err(Error::Cancelled);
            }
            Ok(false)
        };
        // Subtree proofs found by this walk, then the budgeted cross-call census
        // when one is adopted. The census proves only `NoNamedEntries`. Positive
        // subtrees are never retained: they are cheap to find again, and
        // nothing then grows without a budget.
        let census_region = self.objects.bounded_name_census_region();
        let mut local_proofs: HashMap<Oid, SubtreeProof> = HashMap::new();
        let subtree_proof = |oid: Oid, local_proofs: &HashMap<Oid, SubtreeProof>| {
            local_proofs.get(&oid).copied().or_else(|| {
                census_region
                    .as_ref()
                    .and_then(|region| region.entries.get(&(oid, digest)))
                    .map(|_| SubtreeProof::NoNamedEntries)
            })
        };
        if subtree_proof(self.sets.tree, &local_proofs).is_some() {
            return overlay_has_match();
        }
        let found = self
            .objects
            .with_repository(|repo| -> Result<bool, Error> {
                let root = repo.find_tree(self.sets.tree).map_err(git_unknown)?;
                struct Frame<'a> {
                    tree: Tree<'a>,
                    next: usize,
                    prefix: String,
                    inside: bool,
                    /// Whether the edge into this tree is a named, uncertain or
                    /// backslash name.
                    edge_interesting: bool,
                    proof: Option<SubtreeProof>,
                }
                let mut stack = vec![Frame {
                    tree: root.clone(),
                    next: 0,
                    prefix: String::new(),
                    inside: false,
                    edge_interesting: false,
                    proof: Some(SubtreeProof::Leafless),
                }];
                let mut visited = 0usize;
                while !stack.is_empty() {
                    visited = visited.wrapping_add(1);
                    if brokk_bifrost_core::cancellation::is_cancelled_at_checkpoint(
                        Some(cancellation),
                        visited,
                    ) {
                        return Err(Error::Cancelled);
                    }
                    let frame = stack.last_mut().expect("nonempty stack");
                    let Some(entry) = frame.tree.get(frame.next) else {
                        let finished = stack.pop().expect("nonempty stack");
                        debug_assert!(
                            !finished.inside
                                || finished.proof != Some(SubtreeProof::NoNamedEntries),
                            "a tree under a named directory holds no unproven leaf"
                        );
                        if let Some(proof) = finished.proof {
                            // Flushed to the budgeted census only if the walk ends
                            // uncancelled: a stopped walk retains nothing.
                            local_proofs.insert(finished.tree.id(), proof);
                        }
                        if let Some(parent) = stack.last_mut() {
                            fold_child_tree(
                                &mut parent.proof,
                                finished.edge_interesting,
                                finished.proof,
                            );
                        }
                        continue;
                    };
                    frame.next += 1;
                    let kind = entry.kind();
                    let mode = entry.filemode();
                    let oid = entry.id();
                    // Deterministic opacity: an entry no probe can name, a link
                    // whose target is not provably a file, or a gitlink may hide
                    // a named entry. That is a retained "cannot prove clean"
                    // answer, never a transient unknown, and no frame above it
                    // is recorded as clean.
                    let Some(name) = entry.name() else {
                        return Ok(true);
                    };
                    let actual = path_component_equivalence(std::ffi::OsStr::new(name));
                    let uncertain = matches!(
                        actual,
                        PathComponentEquivalence::Uncertain
                            | PathComponentEquivalence::Known {
                                short_name_candidate: true,
                                ..
                            }
                    );
                    let file_match = matches(&actual, &file_equivs);
                    // A Unix name with a backslash can spell several components
                    // (`a\\b` is `a/b` to a package path), so it is a candidate
                    // directory and a candidate entry whatever its spelling.
                    let has_backslash = name.contains('\\');
                    let dir_match = has_backslash || matches(&actual, &dir_equivs);
                    let path = format!("{}{name}", frame.prefix);
                    let inside = frame.inside;
                    drop(entry);
                    if self.sets.overlay_absent.binary_search(&path).is_ok()
                        || self.sets.overlay_present.binary_search(&path).is_ok()
                    {
                        // Skipping any shadowed entry makes this tree's answer
                        // depend on its mount path, so it is never memoized by OID.
                        frame.proof = None;
                        continue;
                    }
                    match kind {
                        Some(ObjectType::Tree) => {
                            let edge_interesting = uncertain || has_backslash || dir_match;
                            let next_inside = inside || dir_match;
                            match subtree_proof(oid, &local_proofs) {
                                Some(SubtreeProof::Leafless) => {
                                    fold_child_tree(
                                        &mut frame.proof,
                                        edge_interesting,
                                        Some(SubtreeProof::Leafless),
                                    );
                                    continue;
                                }
                                Some(SubtreeProof::NoNamedEntries) if !next_inside => {
                                    fold_child_tree(
                                        &mut frame.proof,
                                        edge_interesting,
                                        Some(SubtreeProof::NoNamedEntries),
                                    );
                                    continue;
                                }
                                _ => {}
                            }
                            let tree = repo.find_tree(oid).map_err(git_unknown)?;
                            stack.push(Frame {
                                tree,
                                next: 0,
                                prefix: format!("{path}/"),
                                inside: next_inside,
                                edge_interesting,
                                proof: Some(SubtreeProof::Leafless),
                            });
                        }
                        Some(ObjectType::Blob) if mode == 0o120000 => {
                            // A target resolves against the mount path.
                            frame.proof = None;
                            let target = self
                                .symlink_root(&root)
                                .map(|root| {
                                    try_resolve_git_tree_symlink_unless(
                                        repo,
                                        root,
                                        &path,
                                        |tree, name| {
                                            sibling_may_alias(tree, name, Some(cancellation))
                                        },
                                    )
                                    .map_err(|e| unknown(e.to_string()))
                                })
                                .transpose();
                            // An observed cancellation answers the alias scan
                            // `true`; report it before the answer or error is used.
                            if cancellation.is_cancelled() {
                                return Err(Error::Cancelled);
                            }
                            let target = target?;
                            match target {
                                Some(
                                    GitTreeSymlinkTarget::File | GitTreeSymlinkTarget::Dangling,
                                ) => {
                                    if (inside || file_match || dir_match)
                                        && self.sets.materialized.binary_search(&path).is_err()
                                    {
                                        return Ok(true);
                                    }
                                }
                                _ => return Ok(true),
                            }
                        }
                        Some(ObjectType::Blob) if mode != 0o120000 => {
                            if inside || file_match || dir_match || uncertain || has_backslash {
                                if (inside || file_match || dir_match)
                                    && self.sets.materialized.binary_search(&path).is_err()
                                {
                                    return Ok(true);
                                }
                                frame.proof = None;
                            } else if frame.proof.is_some() {
                                frame.proof = Some(SubtreeProof::NoNamedEntries);
                            }
                        }
                        // A gitlink or an entry of unexpected kind.
                        _ => return Ok(true),
                    }
                }
                overlay_has_match()
            })
            .map_err(|error| Error::Unknown(unknown(error)))??;
        if cancellation.is_cancelled() {
            return Err(Error::Cancelled);
        }
        if let Some(region) = &census_region {
            for (index, oid) in local_proofs.keys().enumerate() {
                // A stopped flush leaves only subtrees this walk proved.
                if brokk_bifrost_core::cancellation::is_cancelled_at_checkpoint(
                    Some(cancellation),
                    index,
                ) {
                    return Err(Error::Cancelled);
                }
                drop(region.entries.insert((*oid, digest), CleanSubtreeEntry));
            }
        }
        Ok(found)
    }

    fn dirs_with_omitted_direct_files(
        &self,
        dirs: &[&str],
        match_name: &dyn Fn(&str) -> bool,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<Vec<String>, brokk_bifrost_core::analyzer::project::ConfigurationListingError> {
        use brokk_bifrost_core::analyzer::project::ConfigurationListingError as Error;
        use brokk_bifrost_core::analyzer::project::{
            PathComponentEquivalence, components_may_alias, path_component_equivalence,
        };
        if cancellation.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let parsed = dirs
            .iter()
            .map(|dir| components(dir, true))
            .collect::<Result<Vec<_>, _>>()?;
        self.objects
            .with_repository(|repo| -> Result<Vec<String>, Error> {
                let root = repo.find_tree(self.sets.tree).map_err(git_unknown)?;
                let mut memo = HashMap::new();
                let mut result = Vec::new();
                for (dir, parts) in dirs.iter().zip(&parsed) {
                    if cancellation.is_cancelled() {
                        return Err(Error::Cancelled);
                    }
                    let part_equivs = parts
                        .iter()
                        .map(|part| path_component_equivalence(std::ffi::OsStr::new(part)))
                        .collect::<Vec<_>>();
                    let reached =
                        match reach(self, repo, &root, parts, &mut memo, Some(cancellation)) {
                            Ok(reached) => reached,
                            Err(_) if cancellation.is_cancelled() => return Err(Error::Cancelled),
                            Err(error) => return Err(error.into()),
                        };
                    let mut omitted = match reached {
                        Reached::Opaque
                        | Reached::Exact(Entry {
                            node: Node::Opaque, ..
                        }) => true,
                        Reached::Exact(Entry {
                            node: Node::Tree(tree),
                            path,
                        }) => {
                            let mut found = false;
                            for (scanned, entry) in tree.iter().enumerate() {
                                if brokk_bifrost_core::cancellation::is_cancelled_at_checkpoint(
                                    Some(cancellation),
                                    scanned,
                                ) {
                                    return Err(Error::Cancelled);
                                }
                                let name = entry
                                    .name()
                                    .ok_or_else(|| unknown("a Git tree entry name is not UTF-8"))?;
                                let entry_path = format!("{path}{name}");
                                if self.sets.overlay_absent.binary_search(&entry_path).is_ok()
                                    || self.sets.overlay_present.binary_search(&entry_path).is_ok()
                                {
                                    continue;
                                }
                                match entry.kind() {
                                    Some(ObjectType::Tree) => (),
                                    Some(ObjectType::Blob | ObjectType::Commit) => {
                                        let uncertain = name.contains('\\')
                                            || matches!(
                                                path_component_equivalence(std::ffi::OsStr::new(
                                                    name
                                                )),
                                                PathComponentEquivalence::Uncertain
                                                    | PathComponentEquivalence::Known {
                                                        short_name_candidate: true,
                                                        ..
                                                    }
                                            );
                                        if (uncertain || match_name(name))
                                            && self
                                                .sets
                                                .materialized
                                                .binary_search(&entry_path)
                                                .is_err()
                                        {
                                            found = true;
                                            break;
                                        }
                                    }
                                    other => {
                                        return Err(unknown(format!(
                                            "unexpected tree entry kind {other:?}"
                                        ))
                                        .into());
                                    }
                                }
                            }
                            found
                        }
                        _ => false,
                    };
                    if !omitted && !parts.is_empty() {
                        // An observed cancellation answers `true`; the caller
                        // re-checks the token before using the answer.
                        let has_backslash_ancestor = |tree: &Tree<'_>, prefix: &str| {
                            let mut scanned = 0usize;
                            tree.iter().any(|entry| {
                                scanned = scanned.wrapping_add(1);
                                if brokk_bifrost_core::cancellation::is_cancelled_at_checkpoint(
                                    Some(cancellation),
                                    scanned,
                                ) {
                                    return true;
                                }
                                let Some(name) = entry.name() else {
                                    return true;
                                };
                                if !name.contains('\\') {
                                    return false;
                                }
                                let entry_path = format!("{prefix}{name}");
                                if self.sets.overlay_absent.binary_search(&entry_path).is_ok()
                                    || self.sets.overlay_present.binary_search(&entry_path).is_ok()
                                {
                                    return false;
                                }
                                match entry.kind() {
                                    Some(ObjectType::Blob | ObjectType::Commit) => {
                                        self.sets.materialized.binary_search(&entry_path).is_err()
                                    }
                                    _ => true,
                                }
                            })
                        };
                        let root_hit = has_backslash_ancestor(&root, "");
                        if cancellation.is_cancelled() {
                            return Err(Error::Cancelled);
                        }
                        if root_hit {
                            omitted = true;
                        } else {
                            let mut prefix_key = String::new();
                            for part in &parts[..parts.len() - 1] {
                                if !prefix_key.is_empty() {
                                    prefix_key.push('/');
                                }
                                prefix_key.push_str(part);
                                if let Some(Reached::Exact(Entry {
                                    node: Node::Tree(tree),
                                    path,
                                })) = memo.get(&prefix_key)
                                {
                                    let hit = has_backslash_ancestor(tree, path);
                                    if cancellation.is_cancelled() {
                                        return Err(Error::Cancelled);
                                    }
                                    if hit {
                                        omitted = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    if !omitted {
                        for (scanned, path) in self.sets.overlay_present.iter().enumerate() {
                            if brokk_bifrost_core::cancellation::is_cancelled_at_checkpoint(
                                Some(cancellation),
                                scanned,
                            ) {
                                return Err(Error::Cancelled);
                            }
                            if self.sets.materialized.binary_search(path).is_ok() {
                                continue;
                            }
                            if path.contains('\\') {
                                omitted = true;
                                break;
                            }
                            let overlay: Vec<_> = path.split('/').collect();
                            if overlay.len() != parts.len() + 1 {
                                continue;
                            }
                            let parents_match =
                                overlay.iter().zip(part_equivs.iter()).all(|(a, b)| {
                                    components_may_alias(
                                        &path_component_equivalence(std::ffi::OsStr::new(a)),
                                        b,
                                    )
                                });
                            let name = overlay[overlay.len() - 1];
                            if parents_match
                                && (match_name(name)
                                    || name.contains('\\')
                                    || matches!(
                                        path_component_equivalence(std::ffi::OsStr::new(name)),
                                        PathComponentEquivalence::Uncertain
                                            | PathComponentEquivalence::Known {
                                                short_name_candidate: true,
                                                ..
                                            }
                                    ))
                            {
                                omitted = true;
                                break;
                            }
                        }
                    }
                    if omitted {
                        result.push((*dir).to_owned());
                    }
                }
                if cancellation.is_cancelled() {
                    return Err(Error::Cancelled);
                }
                Ok(result)
            })
            .map_err(|error| Error::Unknown(unknown(error)))?
    }

    fn omitted_files(&self, files: &[&str]) -> Result<Vec<String>, ListingUnknown> {
        let parsed = files
            .iter()
            .map(|file| components(file, false))
            .collect::<Result<Vec<_>, _>>()?;
        self.with_repo(|repo| {
            let root = repo.find_tree(self.sets.tree).map_err(git_unknown)?;
            let mut memo = HashMap::new();
            let mut omitted = Vec::new();
            for (file, parts) in files.iter().zip(&parsed) {
                let reached = reach(self, repo, &root, parts, &mut memo, None)?;
                // A tree entry is a file or a symlink or gitlink, never a
                // directory, for the last component to name an omitted file.
                let tree_omits = match reached {
                    Reached::Opaque => true,
                    Reached::Exact(Entry {
                        node: Node::Blob | Node::Opaque,
                        path,
                    }) => self.entry_is_omitted(&path),
                    Reached::Exact(Entry {
                        node: Node::Tree(_),
                        ..
                    })
                    | Reached::Absent => false,
                };
                if tree_omits || self.present_at_is_omitted(parts) {
                    omitted.push((*file).to_string());
                }
            }
            Ok(omitted)
        })
    }

    fn dirs_with_omissions(&self, dirs: &[&str]) -> Result<Vec<String>, ListingUnknown> {
        let parsed = dirs
            .iter()
            .map(|dir| components(dir, true))
            .collect::<Result<Vec<_>, _>>()?;
        self.with_repo(|repo| {
            let root = repo.find_tree(self.sets.tree).map_err(git_unknown)?;
            let mut memo = HashMap::new();
            let mut leafless = HashSet::new();
            let mut with_omissions = Vec::new();
            for (dir, parts) in dirs.iter().zip(&parsed) {
                let reached = reach(self, repo, &root, parts, &mut memo, None)?;
                let has_omission = match reached {
                    Reached::Opaque
                    | Reached::Exact(Entry {
                        node: Node::Opaque, ..
                    }) => true,
                    Reached::Exact(Entry {
                        node: Node::Tree(tree),
                        path,
                    }) => self.subtree_has_omission(repo, tree.id(), path, &mut leafless)?,
                    Reached::Exact(Entry {
                        node: Node::Blob, ..
                    })
                    | Reached::Absent => false,
                };
                if has_omission || self.present_below_is_omitted(parts) {
                    with_omissions.push((*dir).to_string());
                }
            }
            Ok(with_omissions)
        })
    }

    fn changed_paths(
        &self,
        other: &dyn BoundedListingResolver,
    ) -> Result<Vec<String>, ListingUnknown> {
        let other_any: &dyn std::any::Any = other;
        let other = other_any
            .downcast_ref::<GitTreeResolver>()
            .ok_or_else(|| unknown("the other resolver does not read a Git tree"))?;
        if self.sets.tree == other.sets.tree && self.sets.digest == other.sets.digest {
            return Ok(Vec::new());
        }
        let mut changed: BTreeSet<String> = BTreeSet::new();
        if self.sets.tree != other.sets.tree {
            self.with_repo(|repo| {
                changed = changed_tree_paths(repo, self.sets.tree, other.sets.tree)?;
                Ok(())
            })?;
        }
        for (mine, theirs) in [
            (&self.sets.materialized, &other.sets.materialized),
            (&self.sets.overlay_present, &other.sets.overlay_present),
            (&self.sets.overlay_absent, &other.sets.overlay_absent),
        ] {
            let mine: BTreeSet<&String> = mine.iter().collect();
            let theirs: BTreeSet<&String> = theirs.iter().collect();
            changed.extend(
                mine.symmetric_difference(&theirs)
                    .map(|path| (*path).clone()),
            );
        }
        // A link's omission depends on its target, which lies outside its own
        // path, so a link can change without its entry or the overlay naming it.
        self.with_repo(|repo| {
            let mine = self.symlink_is_file(other, repo)?;
            let theirs = other.symlink_is_file(self, repo)?;
            changed.extend(
                mine.iter()
                    .filter(|(path, is_file)| theirs.get(*path) != Some(is_file))
                    .map(|(path, _)| path.clone()),
            );
            changed.extend(
                theirs
                    .keys()
                    .filter(|path| !mine.contains_key(*path))
                    .cloned(),
            );
            Ok(())
        })?;
        Ok(changed.into_iter().collect())
    }
}

#[cfg(test)]
mod configuration_omission_tests {
    use super::*;
    use brokk_bifrost_core::CancellationToken;
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    /// One clean tree (`notes.txt`) and one positive tree (`go.mod`), in a bare
    /// repository that a test can move away to prove a census answer was
    /// retained rather than recomputed.
    struct CensusFixture {
        dir: tempfile::TempDir,
        clean: GitTreeResolver,
        positive: GitTreeResolver,
        objects: Arc<RevisionObjectDatabase>,
    }

    impl CensusFixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let repo = Repository::init_bare(dir.path().join("objects.git")).unwrap();
            let blob = repo.blob(b"x").unwrap();
            let mut clean = repo.treebuilder(None).unwrap();
            clean.insert("notes.txt", blob, 0o100644).unwrap();
            let clean = clean.write().unwrap();
            let mut positive = repo.treebuilder(None).unwrap();
            positive.insert("go.mod", blob, 0o100644).unwrap();
            let positive = positive.write().unwrap();
            let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
            // Resolvers open the tree, so they exist before the repository goes.
            let resolver = |tree: Oid| {
                GitTreeResolver::open(
                    Arc::clone(&objects),
                    BoundedSets {
                        tree,
                        materialized: Arc::from([]),
                        overlay_present: Arc::from([]),
                        overlay_absent: Arc::from([]),
                        digest: [0; 32],
                    },
                )
                .unwrap()
            };
            let (clean, positive) = (resolver(clean), resolver(positive));
            Self {
                dir,
                clean,
                positive,
                objects,
            }
        }

        fn census(
            resolver: &GitTreeResolver,
        ) -> Result<bool, brokk_bifrost_core::analyzer::project::ConfigurationListingError>
        {
            resolver.any_omitted_named_entry(&["go.mod"], &["vendor"], &CancellationToken::new())
        }

        /// Make every later census read that needs the repository fail.
        fn remove_repository(&self) {
            self.objects.idle.lock().unwrap().clear();
            std::fs::rename(
                self.dir.path().join("objects.git"),
                self.dir.path().join("moved.git"),
            )
            .unwrap();
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22395: the bounded name census retains only clean subtrees, inside the retention budget"
    )]
    fn bounded_name_census_is_budgeted_and_clean_only() {
        // Unbudgeted: exact answers, nothing carried between calls.
        let fixture = CensusFixture::new();
        assert!(!CensusFixture::census(&fixture.clean).unwrap());
        assert!(CensusFixture::census(&fixture.positive).unwrap());
        fixture.remove_repository();
        assert!(CensusFixture::census(&fixture.clean).is_err());

        // Budgeted: a clean subtree survives the repository, a positive one never does.
        let fixture = CensusFixture::new();
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let lease = fixture.objects.adopt_retention_budget(&budget);
        assert!(lease.is_some());
        assert!(!CensusFixture::census(&fixture.clean).unwrap());
        assert!(CensusFixture::census(&fixture.positive).unwrap());
        fixture.remove_repository();
        assert!(!CensusFixture::census(&fixture.clean).unwrap());
        assert!(CensusFixture::census(&fixture.positive).is_err());

        // Evicted: the census recomputes and stays exact.
        let fixture = CensusFixture::new();
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let _lease = fixture.objects.adopt_retention_budget(&budget);
        assert!(!CensusFixture::census(&fixture.clean).unwrap());
        fixture
            .objects
            .bounded_name_census_region()
            .expect("adopted census region")
            .entries
            .evict_all_for_test();
        assert!(!CensusFixture::census(&fixture.clean).unwrap());
        fixture
            .objects
            .bounded_name_census_region()
            .unwrap()
            .entries
            .evict_all_for_test();
        fixture.remove_repository();
        assert!(CensusFixture::census(&fixture.clean).is_err());

        // A zero budget retains nothing and still answers exactly.
        let fixture = CensusFixture::new();
        let budget = RetentionBudget::for_test_capacity(0);
        let _lease = fixture.objects.adopt_retention_budget(&budget);
        assert!(!CensusFixture::census(&fixture.clean).unwrap());
        assert!(CensusFixture::census(&fixture.positive).unwrap());
        fixture.remove_repository();
        assert!(CensusFixture::census(&fixture.clean).is_err());

        // A second budget disables the census: still exact, nothing retained.
        let fixture = CensusFixture::new();
        let first = RetentionBudget::for_test_capacity(1_000_000);
        let second = RetentionBudget::for_test_capacity(1_000_000);
        let lease = fixture.objects.adopt_retention_budget(&first);
        assert!(lease.is_some());
        assert!(!CensusFixture::census(&fixture.clean).unwrap());
        assert!(fixture.objects.adopt_retention_budget(&second).is_none());
        assert!(fixture.objects.bounded_name_census_region().is_none());
        assert!(!CensusFixture::census(&fixture.clean).unwrap());
        assert!(fixture.objects.adopt_retention_budget(&first).is_none());
        fixture.remove_repository();
        assert!(CensusFixture::census(&fixture.clean).is_err());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22395: a Unix name with a backslash spells several path components to a Go package path"
    )]
    fn bounded_named_entry_census_treats_backslash_names_as_candidates() {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(dir.path().join("objects.git")).unwrap();
        let blob = repo
            .blob(
                b"package b
",
            )
            .unwrap();
        let mut folder = repo.treebuilder(None).unwrap();
        folder.insert("helper.go", blob, 0o100644).unwrap();
        let folder = folder.write().unwrap();
        let mut backslash_dir = repo.treebuilder(None).unwrap();
        backslash_dir.insert("a\\b", folder, 0o040000).unwrap();
        let backslash_dir = backslash_dir.write().unwrap();
        let mut backslash_file = repo.treebuilder(None).unwrap();
        backslash_file.insert("x\\y.txt", blob, 0o100644).unwrap();
        let backslash_file = backslash_file.write().unwrap();
        let mut plain = repo.treebuilder(None).unwrap();
        plain.insert("notes.txt", blob, 0o100644).unwrap();
        let plain = plain.write().unwrap();
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        let resolver = |tree: Oid, materialized: &[&str], present: &[&str]| {
            GitTreeResolver::open(
                Arc::clone(&objects),
                BoundedSets {
                    tree,
                    materialized: materialized.iter().map(|p| (*p).to_owned()).collect(),
                    overlay_present: present.iter().map(|p| (*p).to_owned()).collect(),
                    overlay_absent: Arc::from([]),
                    digest: [0; 32],
                },
            )
            .unwrap()
        };
        let census = |resolver: &GitTreeResolver| {
            resolver
                .any_omitted_named_entry(
                    &["go.mod", "go.work"],
                    &["vendor"],
                    &CancellationToken::new(),
                )
                .unwrap()
        };
        // An omitted file under a backslash directory may be `a/b/helper.go`.
        assert!(census(&resolver(backslash_dir, &[], &[])));
        // The same file, listed, hides nothing.
        assert!(!census(&resolver(backslash_dir, &["a\\b/helper.go"], &[])));
        // An omitted file whose own name has a backslash is a candidate entry.
        assert!(census(&resolver(backslash_file, &[], &[])));
        assert!(!census(&resolver(backslash_file, &["x\\y.txt"], &[])));
        // An unmaterialized overlay path with a backslash is one too.
        assert!(census(&resolver(plain, &["notes.txt"], &["a\\b/new.go"])));
        assert!(!census(&resolver(plain, &["notes.txt"], &[])));

        // A direct entry with a backslash in a probed directory fails closed.
        let mut sub = repo.treebuilder(None).unwrap();
        sub.insert("p\\q.go", blob, 0o100644).unwrap();
        let sub = sub.write().unwrap();
        let mut root = repo.treebuilder(None).unwrap();
        root.insert("sub", sub, 0o040000).unwrap();
        let root = root.write().unwrap();
        let go = |name: &str| name.ends_with(".go");
        assert_eq!(
            resolver(root, &[], &[])
                .dirs_with_omitted_direct_files(&["sub"], &go, &CancellationToken::new())
                .unwrap(),
            vec!["sub".to_owned()]
        );
        assert!(
            resolver(root, &["sub/p\\q.go"], &[])
                .dirs_with_omitted_direct_files(&["sub"], &go, &CancellationToken::new())
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            resolver(root, &[], &["sub/r\\s.txt"])
                .dirs_with_omitted_direct_files(&["sub"], &|_| false, &CancellationToken::new())
                .unwrap(),
            vec!["sub".to_owned()]
        );
        // Backslash-named ancestor trees and multi-component overlay paths also
        // fail closed when probing the slash-folded directory directly.
        assert_eq!(
            resolver(backslash_dir, &[], &[])
                .dirs_with_omitted_direct_files(&["a/b"], &go, &CancellationToken::new())
                .unwrap(),
            vec!["a/b".to_owned()]
        );
        assert_eq!(
            resolver(plain, &["notes.txt"], &["a\\b/new.go"])
                .dirs_with_omitted_direct_files(&["a/b"], &go, &CancellationToken::new())
                .unwrap(),
            vec!["a/b".to_owned()]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22395: bounded Go census memo must not inherit overlay deletions"
    )]
    fn bounded_named_census_memo_is_tree_only() {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(dir.path().join("objects.git")).unwrap();
        let blob = repo.blob(b"module example.test/app").unwrap();
        let mut builder = repo.treebuilder(None).unwrap();
        builder.insert("go.mod", blob, 0o100644).unwrap();
        let tree = builder.write().unwrap();
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let _lease = objects.adopt_retention_budget(&budget);
        let resolver = |absent: &[&str]| {
            GitTreeResolver::open(
                Arc::clone(&objects),
                BoundedSets {
                    tree,
                    materialized: Arc::from([]),
                    overlay_present: Arc::from([]),
                    overlay_absent: absent.iter().map(|p| (*p).to_owned()).collect(),
                    digest: [0; 32],
                },
            )
            .unwrap()
        };
        assert!(
            !resolver(&["go.mod"])
                .any_omitted_named_entry(
                    &["go.mod", "go.work"],
                    &["vendor"],
                    &CancellationToken::new()
                )
                .unwrap()
        );
        assert!(
            resolver(&[])
                .any_omitted_named_entry(
                    &["go.mod", "go.work"],
                    &["vendor"],
                    &CancellationToken::new()
                )
                .unwrap()
        );

        let mut clean = repo.treebuilder(None).unwrap();
        clean.insert("notes.txt", blob, 0o100644).unwrap();
        let clean_tree = clean.write().unwrap();
        let clean_resolver = GitTreeResolver::open(
            Arc::clone(&objects),
            BoundedSets {
                tree: clean_tree,
                materialized: Arc::from([]),
                overlay_present: Arc::from([]),
                overlay_absent: Arc::from([]),
                digest: [0; 32],
            },
        )
        .unwrap();
        assert!(
            !clean_resolver
                .any_omitted_named_entry(&["go.mod"], &["vendor"], &CancellationToken::new())
                .unwrap()
        );
        objects.idle.lock().unwrap().clear();
        std::fs::rename(dir.path().join("objects.git"), dir.path().join("moved.git")).unwrap();
        assert!(
            !clean_resolver
                .any_omitted_named_entry(&["go.mod"], &["vendor"], &CancellationToken::new())
                .unwrap()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22395: bounded direct Go source proof ignores nested and materialized entries"
    )]
    fn bounded_direct_source_probes_distinguish_directory_entries() {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(dir.path()).unwrap();
        let blob = repo.blob(b"x").unwrap();
        let mut nested = repo.treebuilder(None).unwrap();
        nested.insert("child.go", blob, 0o100644).unwrap();
        let nested = nested.write().unwrap();
        let mut sub = repo.treebuilder(None).unwrap();
        sub.insert("nested", nested, 0o040000).unwrap();
        sub.insert("notes.txt", blob, 0o100644).unwrap();
        sub.insert("OLD~1.GO", blob, 0o100644).unwrap();
        let sub = sub.write().unwrap();
        let mut root = repo.treebuilder(None).unwrap();
        root.insert("sub", sub, 0o040000).unwrap();
        let tree = root.write().unwrap();
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        let resolver = |present: &[&str]| {
            GitTreeResolver::open(
                Arc::clone(&objects),
                BoundedSets {
                    tree,
                    materialized: vec!["sub/OLD~1.GO".into()].into(),
                    overlay_present: present.iter().map(|p| (*p).to_owned()).collect(),
                    overlay_absent: Arc::from([]),
                    digest: [0; 32],
                },
            )
            .unwrap()
        };
        let go = |name: &str| name.to_ascii_lowercase().ends_with(".go");
        assert!(
            resolver(&[])
                .dirs_with_omitted_direct_files(&["sub"], &go, &CancellationToken::new())
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            resolver(&["sub/extra.go"])
                .dirs_with_omitted_direct_files(&["sub"], &go, &CancellationToken::new())
                .unwrap(),
            ["sub"]
        );
        assert_eq!(
            resolver(&[])
                .dirs_with_omitted_direct_files(&["SUB"], &go, &CancellationToken::new())
                .unwrap(),
            ["SUB"]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22101: bounded tree fills do not duplicate concurrent work"
    )]
    fn bounded_equivalence_claim_skips_concurrent_fill() {
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(dir.path()).unwrap();
        let blob = repo.blob(b"x").unwrap();
        let mut builder = repo.treebuilder(None).unwrap();
        builder.insert("Foo.rs", blob, 0o100644).unwrap();
        let tree = builder.write().unwrap();
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        let budget = RetentionBudget::for_test_capacity(65536);
        let region = budget.region("test.bounded.claim", None);
        let retired = AtomicBool::new(false);
        let backoff = AtomicUsize::new(0);
        let filling = AtomicBool::new(true);
        let cache = BoundedTreeCache {
            region: &region,
            budget: &budget,
            retired: &retired,
            backoff: &backoff,
            filling: &filling,
        };
        BOUNDED_TREE_EQUIVALENCE_BUILDS.with(|n| n.set(0));
        assert!(matches!(
            lookup_exact_tree(&objects, tree, None, "foo.rs", Some(cache)).unwrap(),
            ExactTreeEntry::Opaque
        ));
        assert_eq!(BOUNDED_TREE_EQUIVALENCE_BUILDS.with(|n| n.get()), 0);
        filling.store(false, Ordering::Release);
        assert!(matches!(
            lookup_exact_tree(&objects, tree, None, "foo.rs", Some(cache)).unwrap(),
            ExactTreeEntry::Opaque
        ));
        assert_eq!(BOUNDED_TREE_EQUIVALENCE_BUILDS.with(|n| n.get()), 1);
        assert!(!filling.load(Ordering::Acquire));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22101: deleted bounded entries cannot make uncertain names absent"
    )]
    fn bounded_uncertain_name_survives_overlay_deletion() {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(dir.path()).unwrap();
        let blob = repo.blob(b"x").unwrap();
        let mut src = repo.treebuilder(None).unwrap();
        src.insert("only.rs", blob, 0o100644).unwrap();
        let src = src.write().unwrap();
        let mut root = repo.treebuilder(None).unwrap();
        root.insert("src", src, 0o040000).unwrap();
        let root = root.write().unwrap();
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        assert!(matches!(
            lookup_exact_tree(
                &objects,
                root,
                Some(&|p| p == "src/only.rs"),
                "src/\u{0130}",
                None
            )
            .unwrap(),
            ExactTreeEntry::Opaque
        ));
        assert!(matches!(
            lookup_exact_tree(&objects, root, None, "src/\u{0130}", None).unwrap(),
            ExactTreeEntry::Opaque
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22101: bounded tree summaries back off under retention pressure"
    )]
    fn bounded_tree_summary_backs_off_and_recovers() {
        use brokk_bifrost_core::retention_budget::{AllocationCharge, RetentionBudget};
        use std::sync::atomic::{AtomicBool, AtomicUsize};
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(dir.path()).unwrap();
        let blob = repo.blob(b"x").unwrap();
        let mut builder = repo.treebuilder(None).unwrap();
        for i in 0..16 {
            builder
                .insert(format!("file{i:03}.rs"), blob, 0o100644)
                .unwrap();
        }
        let tree = builder.write().unwrap();
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        let budget = RetentionBudget::for_test_capacity(65536);
        let region = budget.region("test.bounded.pressure", None);
        let retired = AtomicBool::new(false);
        let backoff = AtomicUsize::new(0);
        let filling = AtomicBool::new(false);
        let cache = BoundedTreeCache {
            region: &region,
            budget: &budget,
            retired: &retired,
            backoff: &backoff,
            filling: &filling,
        };
        let pressure = AllocationCharge::acquire_required(&budget, 65536);
        BOUNDED_TREE_EQUIVALENCE_BUILDS.with(|n| n.set(0));
        for i in 0..10 {
            assert!(matches!(
                lookup_exact_tree(&objects, tree, None, &format!("missing{i}.rs"), Some(cache))
                    .unwrap(),
                ExactTreeEntry::Absent
            ));
        }
        assert_eq!(BOUNDED_TREE_EQUIVALENCE_BUILDS.with(|n| n.get()), 1);
        drop(pressure);
        for i in 0..BOUNDED_TREE_CACHE_BACKOFF_PROBES + 1 {
            assert!(matches!(
                lookup_exact_tree(&objects, tree, None, &format!("later{i}.rs"), Some(cache))
                    .unwrap(),
                ExactTreeEntry::Absent
            ));
        }
        assert_eq!(BOUNDED_TREE_EQUIVALENCE_BUILDS.with(|n| n.get()), 2);
        assert!(region.get(&tree).unwrap().is_some());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22101: oversized bounded directories must not rebuild on every miss"
    )]
    fn oversized_bounded_tree_summary_keeps_refusal_marker() {
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use std::sync::atomic::AtomicBool;
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(dir.path()).unwrap();
        let blob = repo.blob(b"x").unwrap();
        let mut builder = repo.treebuilder(None).unwrap();
        for i in 0..256 {
            builder
                .insert(format!("file{i:03}.rs"), blob, 0o100644)
                .unwrap();
        }
        let tree = builder.write().unwrap();
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        let budget = RetentionBudget::for_test_capacity(4096);
        let region = budget.region("test.bounded.oversized", None);
        let retired = AtomicBool::new(false);
        let backoff = std::sync::atomic::AtomicUsize::new(0);
        let filling = AtomicBool::new(false);
        let cache = BoundedTreeCache {
            region: &region,
            budget: &budget,
            retired: &retired,
            backoff: &backoff,
            filling: &filling,
        };
        BOUNDED_TREE_EQUIVALENCE_BUILDS.with(|n| n.set(0));
        for i in 0..10 {
            assert!(matches!(
                lookup_exact_tree(&objects, tree, None, &format!("missing{i}.rs"), Some(cache))
                    .unwrap(),
                ExactTreeEntry::Absent
            ));
        }
        assert_eq!(BOUNDED_TREE_EQUIVALENCE_BUILDS.with(|n| n.get()), 1);
        assert!(region.get(&tree).unwrap().is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22101: bounded revision lookups must retain sibling alias uncertainty"
    )]
    fn bounded_tree_aliases_do_not_prove_absence() {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(dir.path()).unwrap();
        let blob = repo.blob(b"x").unwrap();
        let mut sub = repo.treebuilder(None).unwrap();
        sub.insert("caf\u{e9}.rs", blob, 0o100644).unwrap();
        let sub = sub.write().unwrap();
        let mut root = repo.treebuilder(None).unwrap();
        root.insert("src", sub, 0o040000).unwrap();
        let root = root.write().unwrap();
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        let lookup = |path| lookup_exact_tree(&objects, root, None, path, None).unwrap();
        assert!(matches!(
            lookup("src/cafe\u{301}.rs"),
            ExactTreeEntry::Opaque
        ));
        assert!(matches!(lookup("SRC/missing.rs"), ExactTreeEntry::Opaque));
        assert!(matches!(lookup("src/FOO~1.RS"), ExactTreeEntry::Opaque));
        assert!(matches!(lookup("src/missing.rs"), ExactTreeEntry::Absent));
        assert!(matches!(lookup("src/caf\u{e9}.rs"), ExactTreeEntry::File));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18309+a15184ef2db9: empty exclusion glob made password-in-configuration-file inconclusive"
    )]
    fn bounded_tree_and_overlay_filter_omitted_paths() {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(dir.path()).unwrap();
        let blob = repo.blob(b"x").unwrap();
        let mut builder = repo.treebuilder(None).unwrap();
        builder.insert("file.py", blob, 0o100644).unwrap();
        builder.insert("config.yaml", blob, 0o100644).unwrap();
        builder
            .insert("settings.template.json", blob, 0o100644)
            .unwrap();
        let tree = builder.write().unwrap();
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        let create = |materialized: Vec<String>, present: Vec<String>, absent: Vec<String>| {
            GitTreeResolver::open(
                Arc::clone(&objects),
                BoundedSets {
                    tree,
                    materialized: materialized.into(),
                    overlay_present: present.into(),
                    overlay_absent: absent.into(),
                    digest: [0; 32],
                },
            )
            .unwrap()
        };
        let matcher = |path: &str, _| path.ends_with(".template.json");
        assert!(
            !create(vec!["settings.template.json".into()], vec![], vec![])
                .any_omitted_configuration_file(
                    &matcher,
                    &|_| true,
                    &brokk_bifrost_core::CancellationToken::default()
                )
                .unwrap()
        );
        let resolver = create(vec![], vec![], vec![]);
        let token = brokk_bifrost_core::CancellationToken::default();
        token.cancel();
        assert!(matches!(
            resolver.any_omitted_configuration_file(&|_, _| true, &|_| true, &token),
            Err(brokk_bifrost_core::analyzer::project::ConfigurationListingError::Cancelled)
        ));
        let calls = std::cell::Cell::new(0);
        assert!(
            resolver
                .any_omitted_configuration_file(
                    &|_, _| {
                        calls.set(calls.get() + 1);
                        true
                    },
                    &|_| true,
                    &brokk_bifrost_core::CancellationToken::default()
                )
                .unwrap()
        );
        assert_eq!(calls.get(), 1, "presence check stops at its first match");
        assert!(
            resolver
                .any_omitted_configuration_file(
                    &matcher,
                    &|_| true,
                    &brokk_bifrost_core::CancellationToken::default()
                )
                .unwrap()
        );
        assert!(
            resolver
                .any_omitted_configuration_file(
                    &|path, _| path.ends_with(".yaml"),
                    &|_| true,
                    &brokk_bifrost_core::CancellationToken::default()
                )
                .unwrap()
        );
        assert!(
            !create(
                vec![],
                vec!["other.py".into()],
                vec!["settings.template.json".into()]
            )
            .any_omitted_configuration_file(
                &matcher,
                &|_| true,
                &brokk_bifrost_core::CancellationToken::default()
            )
            .unwrap()
        );
        assert!(
            create(
                vec![],
                vec!["other.template.json".into()],
                vec!["settings.template.json".into()]
            )
            .any_omitted_configuration_file(
                &matcher,
                &|_| true,
                &brokk_bifrost_core::CancellationToken::default()
            )
            .unwrap()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18352: bounded configuration inventory misclassified opaque and replaced tree entries"
    )]
    fn opaque_entries_are_scoped_and_overlay_file_shadows_tree() {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(dir.path()).unwrap();
        let blob = repo.blob(b"value").unwrap();
        let link = repo.blob(b"missing").unwrap();
        let mut subtree = repo.treebuilder(None).unwrap();
        subtree.insert("secret.json", blob, 0o100644).unwrap();
        let subtree = subtree.write().unwrap();
        let empty = repo.treebuilder(None).unwrap().write().unwrap();
        let signature = git2::Signature::now("test", "test@example.com").unwrap();
        let commit = repo
            .commit(
                None,
                &signature,
                &signature,
                "submodule",
                &repo.find_tree(empty).unwrap(),
                &[],
            )
            .unwrap();
        let mut root = repo.treebuilder(None).unwrap();
        root.insert("replaced", subtree, 0o040000).unwrap();
        root.insert("link", link, 0o120000).unwrap();
        root.insert("vendor", commit, 0o160000).unwrap();
        let tree = root.write().unwrap();
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        let resolver = GitTreeResolver::open(
            objects,
            BoundedSets {
                tree,
                materialized: Arc::from([]),
                overlay_present: Arc::from(["replaced".to_owned()]),
                overlay_absent: Arc::from([]),
                digest: [0; 32],
            },
        )
        .unwrap();
        let all_json = |path: &str, _| path.ends_with(".json");
        // The overlay file replaces the tree, so its stale JSON child is gone.
        // The unrelated opaque link and gitlink do not hide an exact root file.
        assert!(
            !resolver
                .any_omitted_configuration_file(
                    &all_json,
                    &|_| false,
                    &brokk_bifrost_core::CancellationToken::default()
                )
                .unwrap()
        );
        for opaque in ["link", "vendor"] {
            assert!(
                resolver
                    .any_omitted_configuration_file(
                        &all_json,
                        &|path| path == opaque,
                        &brokk_bifrost_core::CancellationToken::default()
                    )
                    .is_err()
            );
        }
        // A wildcard can match inside either opaque entry.
        assert!(
            resolver
                .any_omitted_configuration_file(
                    &all_json,
                    &|_| true,
                    &brokk_bifrost_core::CancellationToken::default()
                )
                .is_err()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18352: dangling configuration symlinks in bounded trees created false gaps"
    )]
    fn bounded_dangling_symlinks_do_not_hide_configuration() {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(dir.path()).unwrap();
        let missing = repo.blob(b"missing.json").unwrap();
        let target = repo.blob(b"value").unwrap();
        let file_link = repo.blob(b"target.json").unwrap();
        let mut tree = repo.treebuilder(None).unwrap();
        tree.insert("settings.template.json", missing, 0o120000)
            .unwrap();
        tree.insert("file.json", file_link, 0o120000).unwrap();
        tree.insert("target.json", target, 0o100644).unwrap();
        let tree = tree.write().unwrap();
        let resolver = GitTreeResolver::open(
            Arc::new(RevisionObjectDatabase::new(&repo, &[])),
            BoundedSets {
                tree,
                materialized: Arc::from([]),
                overlay_present: Arc::from([]),
                overlay_absent: Arc::from([]),
                digest: [0; 32],
            },
        )
        .unwrap();
        let paths = resolver
            .any_omitted_configuration_file(
                &|_, _| true,
                &|_| true,
                &brokk_bifrost_core::CancellationToken::default(),
            )
            .unwrap();
        assert!(paths);
        assert!(
            !resolver
                .any_omitted_configuration_file(
                    &|path, kind| path == "settings.template.json"
                        && kind != BoundedConfigurationEntry::DanglingSymlink,
                    &|_| true,
                    &brokk_bifrost_core::CancellationToken::default()
                )
                .unwrap()
        );
    }

    /// A bare repository whose root tree holds `entries` (name, mode, blob).
    fn repo_with(entries: &[(&[u8], u32, &[u8])]) -> (tempfile::TempDir, Repository, Oid) {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(dir.path()).unwrap();
        let tree = {
            let mut builder = repo.treebuilder(None).unwrap();
            for (name, mode, content) in entries {
                let blob = repo.blob(content).unwrap();
                builder.insert(*name, blob, *mode as i32).unwrap();
            }
            builder.write().unwrap()
        };
        (dir, repo, tree)
    }

    fn resolver_for(
        repo: &Repository,
        tree: Oid,
        present: &[&str],
        materialized: &[&str],
    ) -> GitTreeResolver {
        GitTreeResolver::open(
            Arc::new(RevisionObjectDatabase::new(repo, &[])),
            BoundedSets {
                tree,
                materialized: materialized.iter().map(|path| (*path).to_owned()).collect(),
                overlay_present: present.iter().map(|path| (*path).to_owned()).collect(),
                overlay_absent: Arc::from([]),
                digest: [0; 32],
            },
        )
        .unwrap()
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22315: configuration scans and probes classified an aliased link differently"
    )]
    fn aliased_links_are_opaque_to_scans_and_probes_alike() {
        let token = brokk_bifrost_core::CancellationToken::default();
        let scan = |resolver: &GitTreeResolver| {
            resolver.any_omitted_configuration_file(
                &|path, kind| path == "cfg.json" && kind == BoundedConfigurationEntry::Symlink,
                &|_| true,
                &token,
            )
        };
        let cases: [(&str, Option<&[u8]>); 6] = [
            ("control", None),
            ("trailing dot", Some(b"real.json.")),
            ("trailing space", Some(b"real.json ")),
            ("short name", Some(b"REAL~1.JSON")),
            ("case", Some(b"REAL.json")),
            ("not utf-8", Some(b"real\xff.json")),
        ];
        for (label, sibling) in cases {
            let mut entries: Vec<(&[u8], u32, &[u8])> = vec![
                (b"cfg.json", 0o120000, b"real.json"),
                (b"real.json", 0o100644, b"x"),
            ];
            if let Some(sibling) = sibling {
                entries.push((sibling, 0o100644, b"y"));
            }
            let (_dir, repo, tree) = repo_with(&entries);
            let resolver = resolver_for(&repo, tree, &[], &[]);
            let scanned = scan(&resolver);
            let probed = resolver.omitted_files(&["cfg.json/x.rs"]);
            if label == "control" {
                assert!(matches!(scanned, Ok(true)), "{label}: {scanned:?}");
                assert_eq!(probed.unwrap(), Vec::<String>::new(), "{label}");
            } else if label == "not utf-8" {
                assert!(scanned.is_err(), "{label}");
                assert_eq!(probed.unwrap(), vec!["cfg.json/x.rs".to_owned()], "{label}");
            } else {
                assert!(
                    matches!(
                        scanned,
                        Err(brokk_bifrost_core::analyzer::project::ConfigurationListingError::Unknown(_))
                    ),
                    "{label}: {scanned:?}"
                );
                assert_eq!(probed.unwrap(), vec!["cfg.json/x.rs".to_owned()], "{label}");
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22315: a cancelled sibling scan must report Cancelled, never an alias verdict"
    )]
    fn cancellation_during_the_link_scan_is_cancelled() {
        let (_dir, repo, tree) = repo_with(&[
            (b"config.yaml", 0o100644, b"x"),
            (b"settings.template.json", 0o120000, b"target.json"),
            (b"target.json", 0o100644, b"y"),
        ]);
        let resolver = resolver_for(&repo, tree, &[], &[]);
        let token = brokk_bifrost_core::CancellationToken::default();
        let result = resolver.any_omitted_configuration_file(
            &|path, _| {
                if path == "config.yaml" {
                    token.cancel();
                }
                false
            },
            &|_| true,
            &token,
        );
        assert!(
            matches!(
                result,
                Err(brokk_bifrost_core::analyzer::project::ConfigurationListingError::Cancelled)
            ),
            "{result:?}"
        );
        let (_dir, repo, tree) = repo_with(&[(b"a", 0o100644, b"x")]);
        let tree = repo.find_tree(tree).unwrap();
        assert!(!sibling_may_alias(&tree, "a", None));
        let cancelled = brokk_bifrost_core::CancellationToken::default();
        cancelled.cancel();
        assert!(sibling_may_alias(&tree, "a", Some(&cancelled)));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22315: bounded omissions matched only folded keys, not trailing dots, short names or Unicode forms"
    )]
    fn omitted_files_and_dirs_match_by_component_equivalence() {
        let (_dir, repo, tree) = repo_with(&[
            (b"Target", 0o100644, b"x"),
            ("caf\u{e9}".as_bytes(), 0o100644, b"x"),
            (b"other.rs", 0o100644, b"x"),
        ]);
        let resolver = resolver_for(&repo, tree, &[], &["other.rs"]);
        let omitted = resolver
            .omitted_files(&[
                "target",
                "target.",
                "TARGET~1",
                "cafe\u{301}",
                "other.rs",
                "missing.rs",
            ])
            .unwrap();
        assert_eq!(
            omitted,
            vec!["target", "target.", "TARGET~1", "cafe\u{301}"],
        );

        // A short-name sibling refuses every probe at its directory level.
        let (_dir, repo, tree) = repo_with(&[(b"zzz", 0o100644, b"x")]);
        let resolver = resolver_for(&repo, tree, &["dir/Target.rs", "SHORT~1/deep.rs"], &["zzz"]);
        let probes = [
            "dir/target.rs",
            "dir./target.rs.",
            "dir/TARGET~1",
            "dir/other.rs",
            "dir",
            "short/deep.rs",
            "other/deep.rs",
            "dir/target.rs/below.rs",
        ];
        assert_eq!(resolver.omitted_files(&probes).unwrap(), probes);
        let dirs = ["", "DIR", "dir.", "DIR~1", "dir/Target.rs", "elsewhere"];
        assert_eq!(resolver.dirs_with_omissions(&dirs).unwrap(), dirs);

        // A materialized exact path still refuses its aliases in both the Git
        // tree and the overlay, matching `lookup_exact_tree`.
        let (_dir, repo, _) = repo_with(&[]);
        let blob = repo.blob(b"x").unwrap();
        let mut src = repo.treebuilder(None).unwrap();
        src.insert("lib.rs", blob, 0o100644).unwrap();
        let src = src.write().unwrap();
        let mut root = repo.treebuilder(None).unwrap();
        root.insert("src", src, 0o040000).unwrap();
        let tree = root.write().unwrap();
        let resolver = resolver_for(&repo, tree, &[], &["src/lib.rs"]);
        assert_eq!(
            resolver
                .omitted_files(&["src/lib.rs", "src/LIB.RS", "src/LIB~1.RS"])
                .unwrap(),
            vec!["src/LIB.RS", "src/LIB~1.RS"]
        );
        let (_dir, repo, tree) = repo_with(&[]);
        let resolver = resolver_for(&repo, tree, &["src/lib.rs"], &["src/lib.rs"]);
        assert_eq!(
            resolver
                .omitted_files(&["src/lib.rs", "src/LIB.RS", "src/LIB~1.RS"])
                .unwrap(),
            vec!["src/LIB.RS", "src/LIB~1.RS"]
        );

        // Shared exact directory components are inserted into the equivalence
        // summary once, so sibling files do not make their directory self-alias.
        let resolver = resolver_for(
            &repo,
            tree,
            &["dir/a.rs", "dir/b.rs"],
            &["dir/a.rs", "dir/b.rs"],
        );
        assert!(resolver.omitted_files(&["dir/a.rs"]).unwrap().is_empty());
        assert!(
            resolver
                .dirs_with_omissions(&["", "dir"])
                .unwrap()
                .is_empty()
        );

        // A wide overlay is still one exact lookup and one summary query per
        // component, rather than a scan of every directory at each level.
        let wide: Vec<String> = (0..100).map(|i| format!("dir_{i}/file.rs")).collect();
        let wide: Vec<&str> = wide.iter().map(String::as_str).collect();
        let resolver = resolver_for(&repo, tree, &wide, &[]);
        assert_eq!(
            resolver
                .omitted_files(&["NAME~1/missing.rs", "dir_0/missing.rs"])
                .unwrap(),
            vec!["NAME~1/missing.rs"]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22315: aliasing is not transitive, so a reached prefix is memoized by its raw spelling"
    )]
    fn reach_memo_is_keyed_by_the_raw_probe_prefix() {
        let (dir, repo, _) = repo_with(&[]);
        let blob = repo.blob(b"x").unwrap();
        let mut leaf = repo.treebuilder(None).unwrap();
        leaf.insert("a.rs", blob, 0o100644).unwrap();
        let leaf = leaf.write().unwrap();
        let mut root = repo.treebuilder(None).unwrap();
        root.insert("target", leaf, 0o040000).unwrap();
        root.insert("other", leaf, 0o040000).unwrap();
        let tree = root.write().unwrap();
        let _keep = dir;
        let resolver = resolver_for(&repo, tree, &[], &["target/a.rs"]);
        // `TARGET~1` may alias both directories and is refused; the exact
        // `target/a.rs` must not inherit that memoized refusal.
        assert_eq!(
            resolver
                .omitted_files(&["TARGET~1/a.rs", "target/a.rs", "other/a.rs"])
                .unwrap(),
            vec!["TARGET~1/a.rs", "other/a.rs"]
        );
        assert_eq!(
            resolver
                .omitted_files(&["target/a.rs", "TARGET~1/a.rs"])
                .unwrap(),
            vec!["TARGET~1/a.rs"]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22315: the link sibling check must agree with the shared directory equivalence"
    )]
    fn sibling_may_alias_agrees_with_directory_equivalence() {
        use brokk_bifrost_core::analyzer::project::DirectoryComponentEquivalence;
        let corpus: Vec<&[u8]> = vec![
            b"target",
            b"Target",
            b"TARGET",
            b"target.",
            b"target ",
            b"target..",
            b"target~1",
            b"TARGET~1.RS",
            b"other",
            b"a.rs",
            b"A.RS",
            "caf\u{e9}".as_bytes(),
            "cafe\u{301}".as_bytes(),
            "stra\u{df}e".as_bytes(),
            "\u{130}".as_bytes(),
            b"ctrl\x01x",
            b"zw\xe2\x80\x8bj",
            b"bad\xff",
        ];
        let (_dir, repo, _) = repo_with(&[]);
        let blob = repo.blob(b"x").unwrap();
        let mut trees = 0;
        for (i, name) in corpus.iter().enumerate() {
            for (j, other) in corpus.iter().enumerate() {
                let mut builder = repo.treebuilder(None).unwrap();
                builder.insert(*name, blob, 0o100644).unwrap();
                if i != j && name != other {
                    builder.insert(*other, blob, 0o100644).unwrap();
                }
                let tree = repo.find_tree(builder.write().unwrap()).unwrap();
                let Ok(text) = std::str::from_utf8(name) else {
                    continue;
                };
                let owned: Vec<Vec<u8>> = tree
                    .iter()
                    .map(|entry| entry.name_bytes().to_vec())
                    .collect();
                let names = owned
                    .iter()
                    .map(|bytes| std::str::from_utf8(bytes).ok().map(std::ffi::OsStr::new));
                let index = DirectoryComponentEquivalence::from_names(names);
                assert_eq!(
                    sibling_may_alias(&tree, text, None),
                    index.has_other_aliasing_sibling(std::ffi::OsStr::new(text)),
                    "{text:?} beside {other:?}"
                );
                trees += 1;
            }
        }
        assert!(trees > 200);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22315: unclassifiable probe components fail closed even when all tree entries are materialized or absent"
    )]
    fn uncertain_probe_components_fail_closed_even_when_all_entries_materialized() {
        let (_dir, repo, _) = repo_with(&[]);
        let blob = repo.blob(b"pub fn a() {}").unwrap();
        let mut src = repo.treebuilder(None).unwrap();
        src.insert("lib.rs", blob, 0o100644).unwrap();
        let src = src.write().unwrap();
        let empty = repo.treebuilder(None).unwrap().write().unwrap();
        let mut root = repo.treebuilder(None).unwrap();
        root.insert("src", src, 0o040000).unwrap();
        root.insert("empty", empty, 0o040000).unwrap();
        let tree = root.write().unwrap();
        let resolver = resolver_for(&repo, tree, &[], &["src/lib.rs"]);
        // Unclassifiable components (dotted I, control char) fail closed even
        // when the directory holds only materialized files, is empty, or does
        // not exist, while healthy sibling probes in the same batch remain
        // unaffected.
        assert_eq!(
            resolver
                .omitted_files(&[
                    "src/lib.rs",
                    "src/\u{0130}.rs",
                    "src/ctrl\x01.rs",
                    "empty/\u{0130}.rs",
                    "missing/\u{0130}.rs",
                    "src/missing.rs",
                ])
                .unwrap(),
            vec![
                "src/\u{0130}.rs",
                "src/ctrl\x01.rs",
                "empty/\u{0130}.rs",
                "missing/\u{0130}.rs",
            ]
        );
        assert_eq!(
            resolver
                .dirs_with_omissions(&["src", "empty", "src/\u{0130}", "missing/\u{0130}"])
                .unwrap(),
            vec!["src/\u{0130}", "missing/\u{0130}"]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22315: aliased probes on a deep shared-OID Git tree DAG fail closed at the root"
    )]
    fn aliased_reach_on_shared_oid_dag_fails_closed_at_root() {
        let (dir, repo, _) = repo_with(&[]);
        let _keep = dir;
        let blob = repo.blob(b"pub fn leaf() {}").unwrap();
        let mut child_oid = {
            let mut leaf = repo.treebuilder(None).unwrap();
            leaf.insert("leaf.rs", blob, 0o100644).unwrap();
            leaf.write().unwrap()
        };
        // 24 levels with two differently named links to the same child OID
        // represent 2^24 distinct paths with only 25 Git tree objects.
        let depth = 24usize;
        for _ in 0..depth {
            let mut level = repo.treebuilder(None).unwrap();
            level.insert("a", child_oid, 0o040000).unwrap();
            level.insert("b", child_oid, 0o040000).unwrap();
            child_oid = level.write().unwrap();
        }
        let exact_path = format!("{}leaf.rs", "a/".repeat(depth));
        let aliased_path = format!("{}leaf.rs", "A~1/".repeat(depth));
        let aliased_dir = "A~1/".repeat(depth).trim_end_matches('/').to_string();
        let resolver = resolver_for(&repo, child_oid, &[], &[exact_path.as_str()]);

        // The short-name probe is refused by the root's `a`/`b` siblings without
        // expanding any DAG paths; the exact materialized probe in the same
        // batch still resolves through all 24 levels and is not omitted.
        assert_eq!(
            resolver
                .omitted_files(&[aliased_path.as_str(), exact_path.as_str()])
                .unwrap(),
            vec![aliased_path]
        );
        assert_eq!(
            resolver
                .dirs_with_omissions(&[aliased_dir.as_str()])
                .unwrap(),
            vec![aliased_dir]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22315: leafless shared-OID DAG subtrees reached through directory aliases are scanned once per OID"
    )]
    fn dirs_with_omissions_memoizes_leafless_shared_oid_dag() {
        let (dir, repo, _) = repo_with(&[]);
        let _keep = dir;
        let mut child_oid = repo.treebuilder(None).unwrap().write().unwrap();
        let depth = 24usize;
        for _ in 0..depth {
            let mut level = repo.treebuilder(None).unwrap();
            level.insert("a", child_oid, 0o040000).unwrap();
            level.insert("b", child_oid, 0o040000).unwrap();
            child_oid = level.write().unwrap();
        }
        let mut root = repo.treebuilder(None).unwrap();
        root.insert("longname", child_oid, 0o040000).unwrap();
        let tree = root.write().unwrap();
        let resolver = resolver_for(&repo, tree, &[], &[]);

        SUBTREE_OMISSION_TREE_READS.with(|count| count.set(0));
        let found = resolver
            .dirs_with_omissions(&["LONGNA~1", "longname.", "longname", ""])
            .unwrap();
        let reads = SUBTREE_OMISSION_TREE_READS.with(std::cell::Cell::get);
        assert_eq!(
            found,
            vec!["LONGNA~1", "longname."],
            "aliases fail closed before the empty DAG is read"
        );
        // Exact `longname` and the root read 1 root + 25 distinct DAG tree OIDs
        // at most; the two root aliases do not expand the DAG.
        assert!(
            reads <= depth + 2,
            "expected leafless DAG to open at most {} trees, opened {reads}",
            depth + 2
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22395: leafless shared trees under vendor are visited once per tree"
    )]
    fn bounded_named_entry_leafless_vendor_dag_is_bounded() {
        let (_dir, repo, _) = repo_with(&[]);
        let mut child = repo.treebuilder(None).unwrap().write().unwrap();
        for _ in 0..24 {
            let mut level = repo.treebuilder(None).unwrap();
            level.insert("a", child, 0o040000).unwrap();
            level.insert("b", child, 0o040000).unwrap();
            child = level.write().unwrap();
        }
        let mut root = repo.treebuilder(None).unwrap();
        root.insert("vendor", child, 0o040000).unwrap();
        let resolver = resolver_for(&repo, root.write().unwrap(), &[], &[]);
        let cancellation = CancellationToken::cancel_after_checks_for_test(4096);
        assert!(matches!(
            resolver.any_omitted_named_entry(&["go.mod"], &["vendor"], &cancellation),
            Ok(false)
        ));

        let blob = repo.blob(b"package leaf").unwrap();
        let mut vendor = repo.treebuilder(None).unwrap();
        vendor.insert("leaf.go", blob, 0o100644).unwrap();
        let mut root = repo.treebuilder(None).unwrap();
        root.insert("vendor", vendor.write().unwrap(), 0o040000)
            .unwrap();
        let resolver = resolver_for(&repo, root.write().unwrap(), &[], &[]);
        assert!(matches!(
            resolver.any_omitted_named_entry(&["go.mod"], &["vendor"], &CancellationToken::new()),
            Ok(true)
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22315: exact-tree alias refusals must also be bounded omissions"
    )]
    fn opaque_exact_tree_probes_are_always_omitted() {
        let cases: [(&str, Option<&[u8]>); 9] = [
            ("control", None),
            ("case twin", Some(b"LIB.RS")),
            ("trailing dot", Some(b"lib.rs.")),
            ("trailing space", Some(b"lib.rs ")),
            ("short name", Some(b"LIB~1.RS")),
            ("unicode NFC", Some("caf\u{e9}.rs".as_bytes())),
            ("unicode NFD", Some("cafe\u{301}.rs".as_bytes())),
            ("uncertain", Some(b"ctrl\x01.rs")),
            ("not UTF-8", Some(b"lib\xff.rs")),
        ];
        let probes = [
            "src/lib.rs",
            "src/LIB.RS",
            "src/LIB~1.RS",
            "src/lib.rs.",
            "src/lib.rs ",
            "src/caf\u{e9}.rs",
            "src/cafe\u{301}.rs",
            "src/\u{0130}.rs",
            "src/ctrl\x01.rs",
            "src/missing.rs",
            "src/lib.rs/child.rs",
            "SRC/missing.rs",
        ];
        let configurations: [(&[&str], &[&str], &[&str]); 4] = [
            (&[], &["src/lib.rs"], &[]),
            (&["src/LIB.RS"], &["src/lib.rs", "src/LIB.RS"], &[]),
            (&["src/added.rs"], &["src/lib.rs"], &[]),
            (&[], &[], &["src/lib.rs"]),
        ];
        let mut opaque = 0usize;
        for (label, sibling) in cases {
            let (_dir, repo, _) = repo_with(&[]);
            let blob = repo.blob(b"x").unwrap();
            let mut src = repo.treebuilder(None).unwrap();
            src.insert("lib.rs", blob, 0o100644).unwrap();
            if let Some(sibling) = sibling {
                src.insert(sibling, blob, 0o100644).unwrap();
            }
            let src = src.write().unwrap();
            let mut root = repo.treebuilder(None).unwrap();
            root.insert("src", src, 0o040000).unwrap();
            let tree = root.write().unwrap();
            let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
            for &(present, materialized, absent) in &configurations {
                let resolver = GitTreeResolver::open(
                    Arc::clone(&objects),
                    BoundedSets {
                        tree,
                        materialized: materialized.iter().map(|path| (*path).to_owned()).collect(),
                        overlay_present: present.iter().map(|path| (*path).to_owned()).collect(),
                        overlay_absent: absent.iter().map(|path| (*path).to_owned()).collect(),
                        digest: [0; 32],
                    },
                )
                .unwrap();
                let omitted = resolver.omitted_files(&probes).unwrap();
                let is_deleted = |path: &str| absent.contains(&path);
                let deleted = (!absent.is_empty()).then_some(&is_deleted as &dyn Fn(&str) -> bool);
                for probe in probes {
                    let exact = lookup_exact_tree(&objects, tree, deleted, probe, None).unwrap();
                    if matches!(exact, ExactTreeEntry::Opaque) {
                        assert!(
                            omitted.iter().any(|path| path == probe),
                            "{label}: {probe:?} was opaque but not omitted; omitted={omitted:?}"
                        );
                        opaque += 1;
                    }
                }
            }
        }
        assert!(
            opaque > 100,
            "differential corpus exercised {opaque} refusals"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22315: nonempty shared-OID subtrees must not be memoized across differently materialized prefixes"
    )]
    fn dirs_with_omissions_does_not_memoize_nonempty_shared_oid() {
        let (dir, repo, _) = repo_with(&[]);
        let _keep = dir;
        let blob = repo.blob(b"pub fn f() {}").unwrap();
        let nested = {
            let mut b = repo.treebuilder(None).unwrap();
            b.insert("f.rs", blob, 0o100644).unwrap();
            b.write().unwrap()
        };
        let shared = {
            let mut b = repo.treebuilder(None).unwrap();
            b.insert("inner", nested, 0o040000).unwrap();
            b.write().unwrap()
        };
        let mut root = repo.treebuilder(None).unwrap();
        root.insert("x", shared, 0o040000).unwrap();
        root.insert("y", shared, 0o040000).unwrap();
        let tree = root.write().unwrap();
        // Only x/inner/f.rs is materialized; y/inner/f.rs is omitted even
        // though x and y share the exact same Git tree OID.
        let resolver = resolver_for(&repo, tree, &[], &["x/inner/f.rs"]);

        assert_eq!(
            resolver.dirs_with_omissions(&["x", "y", ""]).unwrap(),
            vec!["y", ""]
        );
        assert_eq!(
            resolver.dirs_with_omissions(&["y", "x"]).unwrap(),
            vec!["y"]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22395: a cancelled bounded census reports Cancelled and retains no clean subtree"
    )]
    fn cancelled_census_reports_cancelled_and_retains_nothing() {
        use brokk_bifrost_core::analyzer::project::ConfigurationListingError as Error;
        let fixture = CensusFixture::new();
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let _lease = fixture.objects.adopt_retention_budget(&budget);
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(matches!(
            fixture
                .clean
                .any_omitted_named_entry(&["go.mod"], &["vendor"], &cancelled),
            Err(Error::Cancelled)
        ));
        assert!(matches!(
            fixture
                .clean
                .dirs_with_omitted_direct_files(&[""], &|_| false, &cancelled),
            Err(Error::Cancelled)
        ));
        // Cancelling while the walk runs: the name matcher is called on the
        // omitted blob, so the stop lands between the walk and its answer.
        let mid_walk = CancellationToken::new();
        let result = fixture.clean.dirs_with_omitted_direct_files(
            &[""],
            &|_| {
                mid_walk.cancel();
                false
            },
            &mid_walk,
        );
        assert!(matches!(result, Err(Error::Cancelled)), "{result:?}");
        // Nothing was retained: with the repository gone the census must fail
        // instead of answering from a stopped walk.
        fixture.remove_repository();
        assert!(
            CensusFixture::census(&fixture.clean).is_err(),
            "a cancelled census must not retain a clean subtree"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22395: a gitlink in the name census was a transient unknown, not a stable answer"
    )]
    fn opaque_gitlink_is_a_stable_positive_that_keeps_clean_siblings() {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(dir.path().join("objects.git")).unwrap();
        let blob = repo.blob(b"notes").unwrap();
        let mut clean = repo.treebuilder(None).unwrap();
        clean.insert("notes.txt", blob, 0o100644).unwrap();
        let clean = clean.write().unwrap();
        let mut root = repo.treebuilder(None).unwrap();
        // `a` sorts before the gitlink, so the walk finishes it first.
        root.insert("a", clean, 0o040000).unwrap();
        root.insert("z", blob, 0o160000).unwrap();
        let root = root.write().unwrap();
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        let resolver = |tree: Oid| {
            GitTreeResolver::open(
                Arc::clone(&objects),
                BoundedSets {
                    tree,
                    materialized: Arc::from([]),
                    overlay_present: Arc::from([]),
                    overlay_absent: Arc::from([]),
                    digest: [0; 32],
                },
            )
            .unwrap()
        };
        let (root, clean) = (resolver(root), resolver(clean));
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let _lease = objects.adopt_retention_budget(&budget);
        let census = |resolver: &GitTreeResolver| {
            resolver.any_omitted_named_entry(&["go.mod"], &["vendor"], &CancellationToken::new())
        };
        assert!(census(&root).unwrap(), "a gitlink may hide a named entry");
        objects.idle.lock().unwrap().clear();
        std::fs::rename(dir.path().join("objects.git"), dir.path().join("moved.git")).unwrap();
        assert!(
            !census(&clean).unwrap(),
            "the clean sibling finished before the gitlink is retained"
        );
        assert!(
            census(&root).is_err(),
            "the tree holding the gitlink is never recorded clean"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22395: node_of kept resolving symlinks after the bounded walk was cancelled"
    )]
    fn node_of_reports_cancellation_instead_of_a_classification() {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(dir.path().join("objects.git")).unwrap();
        let target = repo.blob(b"target.txt").unwrap();
        let file = repo.blob(b"data").unwrap();
        let mut root = repo.treebuilder(None).unwrap();
        root.insert("link", target, 0o120000).unwrap();
        root.insert("target.txt", file, 0o100644).unwrap();
        let root = repo.find_tree(root.write().unwrap()).unwrap();
        let entry = root.get_name("link").unwrap();
        assert!(matches!(
            node_of(&repo, Some(&root), "link", &entry, None).unwrap(),
            Node::Blob
        ));
        let live = CancellationToken::new();
        assert!(matches!(
            node_of(&repo, Some(&root), "link", &entry, Some(&live)).unwrap(),
            Node::Blob
        ));
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(
            node_of(&repo, Some(&root), "link", &entry, Some(&cancelled)).is_err(),
            "a cancelled walk must not classify the link"
        );
    }
}

#[cfg(test)]
mod subtree_proof_tests {
    use super::*;
    use brokk_bifrost_core::CancellationToken;
    use brokk_bifrost_core::analyzer::project::{
        PathComponentEquivalence, components_may_alias, path_component_equivalence,
    };
    use brokk_bifrost_core::gitblob::{GitTreeSymlinkTarget, try_resolve_git_tree_symlink_unless};
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    fn sorted(paths: &[&str]) -> Arc<[String]> {
        let mut paths: Vec<String> = paths.iter().map(|path| (*path).to_owned()).collect();
        paths.sort();
        paths.dedup();
        paths.into()
    }

    fn resolver(
        objects: &Arc<RevisionObjectDatabase>,
        tree: Oid,
        absent: &[&str],
        present: &[&str],
        materialized: &[&str],
    ) -> GitTreeResolver {
        GitTreeResolver::open(
            Arc::clone(objects),
            BoundedSets {
                tree,
                materialized: sorted(materialized),
                overlay_present: sorted(present),
                overlay_absent: sorted(absent),
                digest: [0; 32],
            },
        )
        .unwrap()
    }

    fn census(resolver: &GitTreeResolver) -> bool {
        resolver
            .any_omitted_named_entry(&["go.mod"], &["vendor"], &CancellationToken::new())
            .unwrap()
    }

    fn tree_of(repo: &Repository, entries: &[(&str, Oid)]) -> Oid {
        let mut builder = repo.treebuilder(None).unwrap();
        for (name, oid) in entries {
            builder.insert(*name, *oid, 0o040000).unwrap();
        }
        builder.write().unwrap()
    }

    /// `leaf` holds one ordinary file; `shared` holds `leaf` under `x`.
    fn shared_fixture(repo: &Repository) -> (Oid, Oid) {
        let blob = repo.blob(b"package leaf").unwrap();
        let mut leaf = repo.treebuilder(None).unwrap();
        leaf.insert("pkg.go", blob, 0o100644).unwrap();
        let leaf = leaf.write().unwrap();
        (leaf, tree_of(repo, &[("x", leaf)]))
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22395: a clean-census skip left the parent leafless, hiding vendor/x/pkg.go"
    )]
    fn skipped_clean_child_does_not_make_its_parent_leafless_cold() {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(dir.path()).unwrap();
        let (leaf, shared) = shared_fixture(&repo);
        // `a` walks `leaf` (clean outside `vendor`); `b` then skips it as clean,
        // so `shared` must not become leafless for its mount under `vendor`.
        let root = tree_of(&repo, &[("a", leaf), ("b", shared), ("vendor", shared)]);
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        assert!(census(&resolver(&objects, root, &[], &[], &[])));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22395: a census-primed skip left the parent leafless, hiding vendor/x/pkg.go"
    )]
    fn skipped_clean_child_does_not_make_its_parent_leafless_primed() {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(dir.path()).unwrap();
        let (leaf, shared) = shared_fixture(&repo);
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let _lease = objects.adopt_retention_budget(&budget);
        // A first call retains `leaf`; the second skips it under `b`, so
        // `shared` must not become leafless for its mount under `vendor`.
        let primer = tree_of(&repo, &[("a", leaf)]);
        assert!(!census(&resolver(&objects, primer, &[], &[], &[])));
        let target = tree_of(&repo, &[("b", shared), ("vendor", shared)]);
        assert!(census(&resolver(&objects, target, &[], &[], &[])));
        assert!(
            census(&resolver(&objects, target, &[], &[], &[])),
            "retained"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22395: an overlay-shadowed entry must not be memoized by tree OID"
    )]
    fn overlay_shadowed_shared_subtree_is_not_memoized() {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(dir.path()).unwrap();
        let (leaf, shared) = shared_fixture(&repo);
        let root = tree_of(&repo, &[("b", leaf), ("vendor", leaf)]);
        let nested = tree_of(&repo, &[("b", shared), ("vendor", shared)]);
        let shadowed_tree = tree_of(&repo, &[("b", shared), ("vendor", shared)]);
        for (tree, absent) in [
            (root, "b/pkg.go"),
            (nested, "b/x/pkg.go"),
            (shadowed_tree, "b/x"),
        ] {
            let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
            let budget = RetentionBudget::for_test_capacity(1_000_000);
            let _lease = objects.adopt_retention_budget(&budget);
            for pass in ["cold", "retained"] {
                assert!(
                    census(&resolver(&objects, tree, &[absent], &[], &[])),
                    "{absent} {pass}"
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22395: short-name tree edges defeated the leafless memo of a DAG under vendor"
    )]
    fn short_name_edges_keep_leafless_dag_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(dir.path()).unwrap();
        let mut child = repo.treebuilder(None).unwrap().write().unwrap();
        for _ in 0..24 {
            child = tree_of(&repo, &[("a~1", child), ("b~2", child), ("c\\d", child)]);
        }
        let root = tree_of(&repo, &[("vendor", child)]);
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        let cancellation = CancellationToken::cancel_after_checks_for_test(4096);
        assert!(matches!(
            resolver(&objects, root, &[], &[], &[]).any_omitted_named_entry(
                &["go.mod"],
                &["vendor"],
                &cancellation
            ),
            Ok(false)
        ));
    }

    /// A memo-free walk with the same per-entry rules as `any_omitted_named_entry`.
    struct Reference<'a> {
        resolver: &'a GitTreeResolver,
        repo: &'a Repository,
        root: Tree<'a>,
        files: Vec<PathComponentEquivalence>,
        dirs: Vec<PathComponentEquivalence>,
    }

    impl Reference<'_> {
        fn is_file(&self, name: &str) -> bool {
            let actual = path_component_equivalence(std::ffi::OsStr::new(name));
            self.files
                .iter()
                .any(|candidate| components_may_alias(&actual, candidate))
        }

        fn is_dir(&self, name: &str) -> bool {
            let actual = path_component_equivalence(std::ffi::OsStr::new(name));
            name.contains('\\')
                || self
                    .dirs
                    .iter()
                    .any(|candidate| components_may_alias(&actual, candidate))
        }

        fn walk(&self, tree: &Tree<'_>, prefix: &str, inside: bool) -> bool {
            let sets = &self.resolver.sets;
            for entry in tree.iter() {
                let name = entry.name().unwrap();
                let (file_match, dir_match) = (self.is_file(name), self.is_dir(name));
                let path = format!("{prefix}{name}");
                if sets.overlay_absent.binary_search(&path).is_ok()
                    || sets.overlay_present.binary_search(&path).is_ok()
                {
                    continue;
                }
                let omitted = (inside || file_match || dir_match)
                    && sets.materialized.binary_search(&path).is_err();
                match entry.kind() {
                    Some(ObjectType::Tree) => {
                        let child = self.repo.find_tree(entry.id()).unwrap();
                        if self.walk(&child, &format!("{path}/"), inside || dir_match) {
                            return true;
                        }
                    }
                    Some(ObjectType::Blob) if entry.filemode() == 0o120000 => {
                        let target = self.resolver.symlink_root(&self.root).map(|root| {
                            try_resolve_git_tree_symlink_unless(
                                self.repo,
                                root,
                                &path,
                                |tree, name| sibling_may_alias(tree, name, None),
                            )
                            .unwrap()
                        });
                        match target {
                            Some(GitTreeSymlinkTarget::File | GitTreeSymlinkTarget::Dangling) => {
                                if omitted {
                                    return true;
                                }
                            }
                            _ => return true,
                        }
                    }
                    Some(ObjectType::Blob) => {
                        if omitted {
                            return true;
                        }
                    }
                    _ => return true,
                }
            }
            false
        }
    }

    fn reference(resolver: &GitTreeResolver, repo: &Repository) -> bool {
        let sets = &resolver.sets;
        let walker = Reference {
            resolver,
            repo,
            root: repo.find_tree(sets.tree).unwrap(),
            files: vec![path_component_equivalence(std::ffi::OsStr::new("go.mod"))],
            dirs: vec![path_component_equivalence(std::ffi::OsStr::new("vendor"))],
        };
        walker.walk(&walker.root, "", false)
            || sets.overlay_present.iter().any(|path| {
                sets.materialized.binary_search(path).is_err()
                    && (path.contains('\\')
                        || path
                            .rsplit('/')
                            .next()
                            .is_some_and(|name| walker.is_file(name))
                        || path.split('/').any(|name| walker.is_dir(name)))
            })
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % bound as u64) as usize
        }
    }

    /// Every path below `tree`, with the DAG expanded.
    fn paths_below(repo: &Repository, tree: Oid, prefix: &str, out: &mut Vec<String>) {
        let tree = repo.find_tree(tree).unwrap();
        for entry in tree.iter() {
            let path = format!("{prefix}{}", entry.name().unwrap());
            out.push(path.clone());
            if entry.kind() == Some(ObjectType::Tree) {
                paths_below(repo, entry.id(), &format!("{path}/"), out);
            }
        }
    }

    fn random_sets(
        rng: &mut Rng,
        repo: &Repository,
        tree: Oid,
    ) -> (Vec<String>, Vec<String>, Vec<String>) {
        let mut existing = Vec::new();
        paths_below(repo, tree, "", &mut existing);
        let extra = ["vendor/new.go", "x/go.mod", "new.txt", "a\\b/c", "y/vendor"];
        let pick = |rng: &mut Rng, count: usize, extra_too: bool| -> Vec<String> {
            let mut chosen = Vec::new();
            for _ in 0..rng.next(count + 1) {
                let pool = existing.len() + if extra_too { extra.len() } else { 0 };
                if pool == 0 {
                    break;
                }
                let at = rng.next(pool);
                chosen.push(if at < existing.len() {
                    existing[at].clone()
                } else {
                    extra[at - existing.len()].to_owned()
                });
            }
            chosen
        };
        let absent = pick(rng, 1, false);
        let present = if rng.next(4) == 0 {
            pick(rng, 1, true)
        } else {
            Vec::new()
        };
        // Most paths are materialized, so only a few omitted entries remain.
        let mut materialized: Vec<String> = existing
            .iter()
            .filter(|_| rng.next(100) < 85)
            .cloned()
            .collect();
        materialized.extend(pick(rng, 1, true));
        (absent, present, materialized)
    }

    #[test]
    fn shared_oid_dags_agree_with_a_memo_free_walk() {
        // Mostly ordinary names, so that the named entries are rare enough for a
        // shared subtree under `vendor` to be the only omitted entry.
        const NAMES: [&str; 12] = [
            "README", "pkg.go", "x", "y", "README", "pkg.go", "x", "y", "go.mod", "a~1", "a\\b",
            "vendor",
        ];
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_bare(dir.path()).unwrap();
        let blobs = [repo.blob(b"one").unwrap(), repo.blob(b"two").unwrap()];
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let mut positives = 0usize;
        let cases = 1500usize;
        for _ in 0..cases {
            let mut pool = vec![repo.treebuilder(None).unwrap().write().unwrap()];
            for _ in 0..5 {
                let mut builder = repo.treebuilder(None).unwrap();
                for _ in 0..1 + rng.next(3) {
                    let name = NAMES[rng.next(NAMES.len())];
                    match rng.next(5) {
                        0 | 1 => builder
                            .insert(name, pool[rng.next(pool.len())], 0o040000)
                            .map(drop),
                        2 | 3 => builder.insert(name, blobs[rng.next(2)], 0o100644).map(drop),
                        _ => {
                            let target = if rng.next(2) == 0 {
                                "pkg.go"
                            } else {
                                "missing"
                            };
                            let link = repo.blob(target.as_bytes()).unwrap();
                            builder.insert(name, link, 0o120000).map(drop)
                        }
                    }
                    .unwrap();
                }
                pool.push(builder.write().unwrap());
            }
            let mut builder = repo.treebuilder(None).unwrap();
            let shared = pool[1 + rng.next(pool.len() - 1)];
            for name in ["a", "b", "c"].iter().take(2 + rng.next(2)) {
                builder
                    .insert(*name, pool[rng.next(pool.len())], 0o040000)
                    .unwrap();
            }
            builder.insert("b", shared, 0o040000).unwrap();
            builder.insert("vendor", shared, 0o040000).unwrap();
            let root = builder.write().unwrap();

            let check = |objects: &Arc<RevisionObjectDatabase>, tree: Oid, rng: &mut Rng| {
                let (absent, present, materialized) = random_sets(rng, &repo, tree);
                let (absent, present, materialized) = (
                    absent.iter().map(String::as_str).collect::<Vec<_>>(),
                    present.iter().map(String::as_str).collect::<Vec<_>>(),
                    materialized.iter().map(String::as_str).collect::<Vec<_>>(),
                );
                let resolver = resolver(objects, tree, &absent, &present, &materialized);
                let expected = reference(&resolver, &repo);
                assert_eq!(
                    census(&resolver),
                    expected,
                    "tree {tree} absent {absent:?} present {present:?} \
                     materialized {materialized:?}"
                );
                expected
            };
            let cold = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
            positives += usize::from(check(&cold, root, &mut rng));

            let primed = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
            let budget = RetentionBudget::for_test_capacity(1_000_000);
            let _lease = primed.adopt_retention_budget(&budget);
            for _ in 0..3 {
                let primer = pool[rng.next(pool.len())];
                check(&primed, primer, &mut rng);
            }
            check(&primed, root, &mut rng);
            check(&primed, root, &mut rng);
        }
        assert!(
            positives > cases / 10 && positives < cases * 9 / 10,
            "the generator must exercise both answers: {positives} of {cases}"
        );
    }
}
