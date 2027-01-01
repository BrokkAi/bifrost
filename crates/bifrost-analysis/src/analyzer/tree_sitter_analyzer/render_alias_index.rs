//! Sparse evidence about native paths whose finding display spelling is lossy.
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use crate::analyzer::ProjectFile;
use crate::path_normalization::NormalizePath;
use brokk_bifrost_core::analyzer::project::{
    SharedWorkspaceFileListing, WorkspaceFileOmissionReason, omission_may_hide_source,
};
use brokk_bifrost_core::retention_budget::{AllocationCharge, RetentionBudget};

/// This result covers the generation listing only. Other path inventories must
/// supply their own complete evidence before a consumer can rely on `Clear`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderAliasEvidence {
    Clear,
    Ambiguous,
    Unknown,
}

struct AliasCounts {
    counts: BTreeMap<String, usize>,
    _charge: AllocationCharge,
}

struct OmissionPrefixes {
    // The value says at least one omitted native prefix was itself lossy.
    prefixes: BTreeMap<String, bool>,
    _charge: AllocationCharge,
}

/// Completeness is separate from empty maps: failed admission is unknown.
#[derive(Clone, Default)]
pub(super) struct RenderAliasIndex {
    aliases: Option<Arc<AliasCounts>>,
    omissions: Option<Arc<OmissionPrefixes>>,
    complete: bool,
    globally_unknown: bool,
}

fn rendered_lossy(path: &Path) -> Option<String> {
    if path
        .to_str()
        .is_some_and(|s| !cfg!(unix) || !s.contains('\\'))
    {
        return None;
    }
    Some(path.to_string_lossy().replace('\\', "/"))
}

// Reserve before constructing a map. The bound charges one full B-tree node
// per possible key, both the retained key and its temporary rendering, and
// the allocation control. Duplicate keys merely make the bound conservative.
fn map_base_bytes<V>() -> Option<usize> {
    std::mem::size_of::<BTreeMap<String, V>>()
        .checked_add(std::mem::size_of::<AllocationCharge>())?
        .checked_add(3 * std::mem::size_of::<usize>())
}

fn key_bound<V>(path: &Path) -> Option<usize> {
    let text = path.as_os_str().len().checked_mul(3)?;
    text.checked_mul(2)?.checked_add(
        11usize
            .checked_mul(std::mem::size_of::<(String, V)>())?
            .checked_add(16 * std::mem::size_of::<usize>())?,
    )
}

fn reserve(budget: &RetentionBudget, bytes: usize) -> Option<AllocationCharge> {
    let charge = AllocationCharge::acquire_with_control(budget, bytes);
    charge.is_charged().then_some(charge)
}

fn is_lossy(path: &Path) -> bool {
    path.to_str().is_none_or(|s| cfg!(unix) && s.contains('\\'))
}

impl RenderAliasIndex {
    pub(super) fn bytes(&self) -> u64 {
        self.aliases
            .as_ref()
            .map_or(0, |value| value._charge.bytes())
            + self
                .omissions
                .as_ref()
                .map_or(0, |value| value._charge.bytes())
    }

    pub(super) fn build(
        listing: Option<&SharedWorkspaceFileListing>,
        budget: &RetentionBudget,
    ) -> Self {
        let Some((files, omissions, _)) = listing.map(SharedWorkspaceFileListing::parts) else {
            return Self::default();
        };
        let Some((mut alias_bytes, mut omission_bytes)) =
            map_base_bytes::<usize>().zip(map_base_bytes::<bool>())
        else {
            return Self::default();
        };
        let mut alias_keys = false;
        let mut omission_keys = false;
        for file in files.iter().filter(|file| is_lossy(file.rel_path())) {
            alias_keys = true;
            let Some(bytes) = key_bound::<usize>(file.rel_path())
                .and_then(|bytes| alias_bytes.checked_add(bytes))
            else {
                return Self::default();
            };
            alias_bytes = bytes;
        }
        for omission in omissions.iter() {
            if matches!(
                omission.reason,
                WorkspaceFileOmissionReason::DanglingSymlink
                    | WorkspaceFileOmissionReason::NonRegular
                    | WorkspaceFileOmissionReason::SymlinkToNonRegular
                    | WorkspaceFileOmissionReason::NonUtf8Name
            ) || omission.path.is_absolute()
                || omission.path.as_os_str().is_empty()
                || matches!(
                    omission.reason,
                    WorkspaceFileOmissionReason::Unknown | WorkspaceFileOmissionReason::NotSelected
                )
            {
                continue;
            }
            if is_lossy(&omission.path) {
                alias_keys = true;
                let Some(bytes) = key_bound::<usize>(&omission.path)
                    .and_then(|bytes| alias_bytes.checked_add(bytes))
                else {
                    return Self::default();
                };
                alias_bytes = bytes;
            }
            if omission_may_hide_source(omission.reason) {
                omission_keys = true;
                let Some(bytes) = key_bound::<bool>(&omission.path)
                    .and_then(|bytes| omission_bytes.checked_add(bytes))
                else {
                    return Self::default();
                };
                omission_bytes = bytes;
            }
        }
        let alias_charge = if alias_keys {
            let Some(charge) = reserve(budget, alias_bytes) else {
                return Self::default();
            };
            Some(charge)
        } else {
            None
        };
        let omission_charge = if omission_keys {
            let Some(charge) = reserve(budget, omission_bytes) else {
                return Self::default();
            };
            Some(charge)
        } else {
            None
        };
        let mut counts = BTreeMap::<String, usize>::new();
        for file in files.iter() {
            if let Some(key) = rendered_lossy(file.rel_path()) {
                let count = counts.entry(key).or_default();
                let Some(next) = count.checked_add(1) else {
                    return Self::default();
                };
                *count = next;
            }
        }
        let mut prefixes = BTreeMap::<String, bool>::new();
        let mut globally_unknown = false;
        for omission in omissions.iter() {
            if matches!(
                omission.reason,
                WorkspaceFileOmissionReason::DanglingSymlink
                    | WorkspaceFileOmissionReason::NonRegular
                    | WorkspaceFileOmissionReason::SymlinkToNonRegular
                    | WorkspaceFileOmissionReason::NonUtf8Name
            ) {
                continue;
            }
            if omission.path.is_absolute()
                || omission.path.as_os_str().is_empty()
                || matches!(
                    omission.reason,
                    WorkspaceFileOmissionReason::Unknown | WorkspaceFileOmissionReason::NotSelected
                )
            {
                globally_unknown = true;
                continue;
            }
            if !is_lossy(&omission.path) && !omission_may_hide_source(omission.reason) {
                continue;
            }
            let path = omission.path.clone().normalize();
            let lossy = rendered_lossy(&path);
            if let Some(key) = &lossy {
                let count = counts.entry(key.clone()).or_default();
                let Some(next) = count.checked_add(1) else {
                    return Self::default();
                };
                *count = next;
            }
            if omission_may_hide_source(omission.reason) {
                let rendered = lossy
                    .clone()
                    .unwrap_or_else(|| path.to_string_lossy().replace('\\', "/"));
                *prefixes.entry(rendered).or_default() |= lossy.is_some();
            }
        }
        Self {
            aliases: alias_charge.map(|charge| {
                Arc::new(AliasCounts {
                    counts,
                    _charge: charge,
                })
            }),
            omissions: omission_charge.map(|charge| {
                Arc::new(OmissionPrefixes {
                    prefixes,
                    _charge: charge,
                })
            }),
            complete: true,
            globally_unknown,
        }
    }

    pub(super) fn update(
        &self,
        old: &SharedWorkspaceFileListing,
        new: &SharedWorkspaceFileListing,
        changed: &std::collections::BTreeSet<ProjectFile>,
        budget: &RetentionBudget,
    ) -> Self {
        if !Arc::ptr_eq(old.omissions(), new.omissions()) {
            return Self::build(Some(new), budget);
        }
        if !self.complete {
            return Self::default();
        }
        let changed_lossy = || {
            changed.iter().filter(move |file| {
                old.files().contains(*file) != new.files().contains(*file)
                    && is_lossy(file.rel_path())
            })
        };
        if changed_lossy().next().is_none() {
            return self.clone();
        }
        let Some(mut bytes) = map_base_bytes::<usize>() else {
            return Self::default();
        };
        for key in self.aliases.iter().flat_map(|value| value.counts.keys()) {
            let Some(next) = key_bound::<usize>(Path::new(key)).and_then(|n| bytes.checked_add(n))
            else {
                return Self::default();
            };
            bytes = next;
        }
        for file in changed_lossy() {
            let Some(next) = key_bound::<usize>(file.rel_path()).and_then(|n| bytes.checked_add(n))
            else {
                return Self::default();
            };
            bytes = next;
        }
        let Some(charge) = reserve(budget, bytes) else {
            return Self::default();
        };
        let mut counts = self
            .aliases
            .as_ref()
            .map_or_else(BTreeMap::new, |value| value.counts.clone());
        for file in changed_lossy() {
            let key = rendered_lossy(file.rel_path()).expect("lossy path was checked");
            if new.files().contains(file) {
                let count = counts.entry(key).or_default();
                let Some(next) = count.checked_add(1) else {
                    return Self::default();
                };
                *count = next;
            } else {
                let Some(count) = counts.get_mut(&key) else {
                    return Self::default();
                };
                *count -= 1;
                if *count == 0 {
                    counts.remove(&key);
                }
            }
        }
        Self {
            aliases: (!counts.is_empty()).then(|| {
                Arc::new(AliasCounts {
                    counts,
                    _charge: charge,
                })
            }),
            omissions: self.omissions.clone(),
            complete: true,
            globally_unknown: self.globally_unknown,
        }
    }

    pub(super) fn lookup(&self, path: &str) -> RenderAliasEvidence {
        use RenderAliasEvidence::*;
        if !self.complete {
            return Unknown;
        }
        if self
            .aliases
            .as_ref()
            .is_some_and(|aliases| aliases.counts.contains_key(path))
        {
            return Ambiguous;
        }
        for (index, _) in path.match_indices('/') {
            if let Some(lossy_prefix) = self
                .omissions
                .as_ref()
                .and_then(|omissions| omissions.prefixes.get(&path[..index]))
            {
                let suffix = &path[index + 1..];
                if *lossy_prefix
                    || suffix.contains('\u{fffd}')
                    || (cfg!(unix) && suffix.contains('/'))
                {
                    return Ambiguous;
                }
            }
        }
        if self.globally_unknown
            && (path.contains('\u{fffd}') || (cfg!(unix) && path.contains('/')))
        {
            Unknown
        } else {
            Clear
        }
    }

    /// Whether a listed or omitted native path other than `prefix` itself may
    /// be displayed as `prefix` or as a path below it. A literal path scope
    /// matches displayed paths, so a file named `foo.go\x.js` on Unix is in
    /// the scope `foo.go`.
    pub(super) fn lookup_prefix(&self, prefix: &str) -> RenderAliasEvidence {
        use RenderAliasEvidence::*;
        use std::ops::Bound;
        if !self.complete || self.globally_unknown || prefix.is_empty() {
            return Unknown;
        }
        if self.aliases.is_none() && self.omissions.is_none() {
            return Clear;
        }
        // Keys such as `foo.go-x` sort between `foo.go` and `foo.go/x`, so the
        // key itself and the keys below it are separate lookups.
        let below = format!("{prefix}/");
        fn holds<V>(map: &BTreeMap<String, V>, prefix: &str, below: &str) -> bool {
            map.contains_key(prefix)
                || map
                    .range::<str, _>((Bound::Included(below), Bound::Unbounded))
                    .next()
                    .is_some_and(|(key, _)| key.starts_with(below))
        }
        let aliased = self
            .aliases
            .as_ref()
            .is_some_and(|aliases| holds(&aliases.counts, prefix, &below));
        let omitted = self.omissions.as_ref().is_some_and(|omissions| {
            holds(&omissions.prefixes, prefix, &below)
                || prefix
                    .match_indices('/')
                    .any(|(index, _)| omissions.prefixes.contains_key(&prefix[..index]))
        });
        if aliased || omitted { Ambiguous } else { Clear }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::analyzer::project::WorkspaceFileOmission;
    #[cfg(unix)]
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    fn listing(
        files: &[&str],
        omissions: Vec<WorkspaceFileOmission>,
    ) -> SharedWorkspaceFileListing {
        SharedWorkspaceFileListing::new(
            Arc::new(
                files
                    .iter()
                    .map(|p| {
                        ProjectFile::new(
                            brokk_bifrost_core::test_support::absolute_test_root("workspace"),
                            *p,
                        )
                    })
                    .collect(),
            ),
            Arc::new(omissions),
        )
    }

    #[cfg(unix)]
    #[test]
    fn incremental_add_remove_rename_matches_rebuild() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut current = listing(&["src/main.rs", "src\\main.rs"], vec![]);
        let mut index = RenderAliasIndex::build(Some(&current), &budget);
        assert_eq!(index.lookup("src/main.rs"), RenderAliasEvidence::Ambiguous);
        let cases = [
            (
                vec!["src/main.rs", "src\\main.rs", "x\\new.rs"],
                vec!["x\\new.rs"],
            ),
            (vec!["src/main.rs", "x\\new.rs"], vec!["src\\main.rs"]),
            (
                vec!["src/main.rs", "y\\renamed.rs"],
                vec!["x\\new.rs", "y\\renamed.rs"],
            ),
            (vec!["src/main.rs"], vec!["y\\renamed.rs"]),
        ];
        for (files, changed) in cases {
            let next = SharedWorkspaceFileListing::new(
                Arc::new(
                    files
                        .iter()
                        .map(|p| {
                            ProjectFile::new(
                                brokk_bifrost_core::test_support::absolute_test_root("workspace"),
                                *p,
                            )
                        })
                        .collect(),
                ),
                Arc::clone(current.omissions()),
            );
            let changed: BTreeSet<_> = changed
                .iter()
                .map(|p| {
                    ProjectFile::new(
                        brokk_bifrost_core::test_support::absolute_test_root("workspace"),
                        *p,
                    )
                })
                .collect();
            index = index.update(&current, &next, &changed, &budget);
            let rebuilt = RenderAliasIndex::build(Some(&next), &budget);
            for path in ["src/main.rs", "x/new.rs", "y/renamed.rs", "standalone.rs"] {
                assert_eq!(index.lookup(path), rebuilt.lookup(path), "{path}");
            }
            current = next;
        }
    }

    #[test]
    fn omissions_and_admission_fail_closed() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let omitted = WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: PathBuf::from("src"),
            reason: WorkspaceFileOmissionReason::WalkError,
            bounded: None,
        };
        let files = listing(&[], vec![omitted]);
        let index = RenderAliasIndex::build(Some(&files), &budget);
        assert_eq!(
            index.lookup("src/nested/file.rs"),
            if cfg!(unix) {
                RenderAliasEvidence::Ambiguous
            } else {
                RenderAliasEvidence::Clear
            }
        );
        assert_eq!(index.lookup("src/file.rs"), RenderAliasEvidence::Clear);
        assert_eq!(
            index.lookup("src/x\u{fffd}.rs"),
            RenderAliasEvidence::Ambiguous
        );
        let refused = RenderAliasIndex::build(Some(&files), &RetentionBudget::retain_nothing());
        assert_eq!(refused.lookup("src/file.rs"), RenderAliasEvidence::Unknown);
    }

    #[cfg(unix)]
    #[test]
    fn counter_overflow_fails_closed() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let current = listing(&[], vec![]);
        let next_files: BTreeSet<_> = [ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("workspace"),
            r"src\main.rs",
        )]
        .into_iter()
        .collect();
        let next = SharedWorkspaceFileListing::new(
            Arc::new(next_files.clone()),
            Arc::clone(current.omissions()),
        );
        let mut index = RenderAliasIndex::build(Some(&current), &budget);
        index.aliases = Some(Arc::new(AliasCounts {
            counts: BTreeMap::from([("src/main.rs".into(), usize::MAX)]),
            _charge: reserve(&budget, 2048).unwrap(),
        }));
        let updated = index.update(&current, &next, &next_files, &budget);
        assert_eq!(updated.lookup("src/main.rs"), RenderAliasEvidence::Unknown);
    }

    #[cfg(unix)]
    #[test]
    fn invalid_native_bytes_and_unbounded_omission_are_not_clear() {
        use std::os::unix::ffi::OsStringExt;
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let invalid = PathBuf::from(std::ffi::OsString::from_vec(b"src/x\xff.rs".to_vec()));
        let files = SharedWorkspaceFileListing::new(
            Arc::new(
                [ProjectFile::new(
                    brokk_bifrost_core::test_support::absolute_test_root("workspace"),
                    invalid,
                )]
                .into_iter()
                .collect(),
            ),
            Arc::new(Vec::new()),
        );
        let index = RenderAliasIndex::build(Some(&files), &budget);
        assert_eq!(
            index.lookup("src/x\u{fffd}.rs"),
            RenderAliasEvidence::Ambiguous
        );
        let unknown = listing(
            &[],
            vec![WorkspaceFileOmission {
                directory_entries: None,
                link_target: None,
                path: PathBuf::new(),
                reason: WorkspaceFileOmissionReason::Unknown,
                bounded: None,
            }],
        );
        let index = RenderAliasIndex::build(Some(&unknown), &budget);
        assert_eq!(index.lookup("src/main.rs"), RenderAliasEvidence::Unknown);
        assert_eq!(index.lookup("main.rs"), RenderAliasEvidence::Clear);
    }

    #[test]
    fn batch_generation_must_match_on_each_lookup() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let files = listing(&["src/main.rs"], vec![]);
        let first = super::super::GenerationWorkspaceMembership::new(Some(files.clone()), &budget);
        let second = super::super::GenerationWorkspaceMembership::new(Some(files), &budget);
        assert_eq!(
            first.listing_render_alias_evidence(&first, "src/main.rs"),
            RenderAliasEvidence::Clear
        );
        assert_eq!(
            second.listing_render_alias_evidence(&first, "src/main.rs"),
            RenderAliasEvidence::Unknown
        );
    }

    #[cfg(unix)]
    #[test]
    fn required_membership_reserves_before_optional_alias_index() {
        use super::super::GenerationWorkspaceMembership;
        let files = listing(&["src/main.rs", r"src\main.rs"], vec![]);
        let baseline_budget = RetentionBudget::for_test_capacity(0);
        let baseline = GenerationWorkspaceMembership::new(Some(files.clone()), &baseline_budget);
        let required = baseline_budget.accounted_bytes();
        assert_eq!(
            baseline.listing_render_alias_evidence(&baseline, "src/main.rs"),
            RenderAliasEvidence::Unknown
        );
        let budget = RetentionBudget::for_test_capacity(required + 1);
        let record = GenerationWorkspaceMembership::new(Some(files), &budget);
        assert_eq!(budget.accounted_bytes(), required);
        assert!(record.listing().is_ok());
        assert_eq!(
            record.listing_render_alias_evidence(&record, "src/main.rs"),
            RenderAliasEvidence::Unknown
        );
    }
    #[cfg(unix)]
    #[test]
    fn membership_point_updates_match_fresh_rebuild_and_reject_old_pin() {
        use super::super::GenerationWorkspaceMembership;
        use crate::analyzer::Project;
        use brokk_bifrost_core::analyzer::project::{
            FilesystemProject, IgnoreTestEnvironment, WorkspaceFileListingCache,
            age_ignore_test_inputs,
        };

        let dir = tempfile::tempdir().unwrap();
        let _environment = IgnoreTestEnvironment::new(&dir.path().join("home"));
        let root = dir.path().join("workspace");
        std::fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("native")).unwrap();
        std::fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(root.join("native/main.cpp"), "int main() {}\n").unwrap();
        std::fs::write(root.join("anchor.rs"), "fn anchor() {}\n").unwrap();
        age_ignore_test_inputs(&root);
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, Arc::clone(&cache)).unwrap();
        let budget = RetentionBudget::for_test_capacity(16 * 1024 * 1024);
        let mut current = GenerationWorkspaceMembership::capture(&project, &budget);
        assert!(
            current.lineage.is_some(),
            "fixture must supply point lineage"
        );
        assert_eq!(
            current.listing_render_alias_evidence(&current, "src/main.rs"),
            RenderAliasEvidence::Clear
        );

        // Each path event advances the listing's point lineage, including both
        // halves of a rename. The old pinned membership must never certify the
        // newly published membership.
        for (added, removed) in [
            (Some(r"src\main.rs"), None),
            (Some(r"src\other.rs"), Some(r"src\main.rs")),
            (None, Some(r"src\other.rs")),
        ] {
            let before = current.lineage;
            let mut changed = BTreeSet::new();
            if let Some(path) = removed {
                std::fs::remove_file(root.join(path)).unwrap();
                let file = ProjectFile::new(&root, path);
                assert!(cache.update_path(&file, false));
                changed.insert(file);
            }
            if let Some(path) = added {
                std::fs::write(root.join(path), "fn extra() {}\n").unwrap();
                let file = ProjectFile::new(&root, path);
                assert!(cache.update_path(&file, true));
                changed.insert(file);
            }
            let observed = project.all_files_with_ignore_observation().unwrap();
            if added == Some(r"src\main.rs") {
                // Measure the required point-update charge independently, then
                // leave one byte beyond it: the optional index must decline.
                let baseline_budget = RetentionBudget::for_test_capacity(0);
                let baseline = GenerationWorkspaceMembership::observe_captured_update(
                    &current,
                    before,
                    observed.clone(),
                    &changed,
                    &project,
                    &baseline_budget,
                );
                assert_eq!(baseline.point_predecessor, Some(current.id));
                let required = baseline_budget.accounted_bytes();
                let limited_budget = RetentionBudget::for_test_capacity(required + 1);
                let limited = GenerationWorkspaceMembership::observe_captured_update(
                    &current,
                    before,
                    observed.clone(),
                    &changed,
                    &project,
                    &limited_budget,
                );
                assert_eq!(limited.point_predecessor, Some(current.id));
                assert_eq!(limited_budget.accounted_bytes(), required);
                assert_eq!(
                    limited.listing_render_alias_evidence(&limited, "src/main.rs"),
                    RenderAliasEvidence::Unknown
                );
            }
            let next = GenerationWorkspaceMembership::observe_captured_update(
                &current, before, observed, &changed, &project, &budget,
            );
            assert_eq!(
                next.point_predecessor,
                Some(current.id),
                "must exercise point update"
            );
            let rebuilt = GenerationWorkspaceMembership::capture(&project, &budget);
            for path in ["src/main.rs", "src/other.rs", "native/main.cpp"] {
                assert_eq!(
                    next.listing_render_alias_evidence(&next, path),
                    rebuilt.listing_render_alias_evidence(&rebuilt, path),
                    "{path}"
                );
                assert_eq!(
                    next.listing_render_alias_evidence(&current, path),
                    RenderAliasEvidence::Unknown
                );
            }
            current = next;
        }
    }

    #[test]
    fn prefix_lookup_covers_every_path_displayed_below_a_file() {
        use RenderAliasEvidence::*;
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let omission = |path: &str, reason| WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: PathBuf::from(path),
            reason,
            bounded: None,
        };
        let link = |path| omission(path, WorkspaceFileOmissionReason::SymlinkToDirectory);
        let lookup = |files: &[&str], omissions, prefix| {
            RenderAliasIndex::build(Some(&listing(files, omissions)), &budget).lookup_prefix(prefix)
        };
        assert_eq!(lookup(&["foo.go", "foo.go-other"], vec![], "foo.go"), Clear);
        assert_eq!(lookup(&["foo.go"], vec![], ""), Unknown);
        for path in ["compaction.go", "internal/cache/clockpro.go"] {
            let links = vec![link("internal/mkbench/testdata/data-symlink")];
            assert_eq!(lookup(&[path], links, path), Clear, "{path}");
        }
        for (omitted, prefix, expected) in [
            ("a", "a/foo.go", Ambiguous),
            ("foo.go", "foo.go", Ambiguous),
            ("foo.go/sub", "foo.go", Ambiguous),
            ("foo.go-other", "foo.go", Clear),
        ] {
            assert_eq!(
                lookup(&[], vec![link(omitted)], prefix),
                expected,
                "{omitted}"
            );
        }
        let unknown = vec![omission("", WorkspaceFileOmissionReason::Unknown)];
        assert_eq!(lookup(&["foo.go"], unknown, "foo.go"), Unknown);
        assert_eq!(RenderAliasIndex::default().lookup_prefix("foo.go"), Unknown);
    }

    #[cfg(unix)]
    #[test]
    fn prefix_lookup_finds_backslash_names_past_sorted_neighbors() {
        use RenderAliasEvidence::*;
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        for (file, expected) in [
            (r"foo.go\extra.js", Ambiguous),
            (r"foo.go-other\extra.js", Clear),
            (r"a\foo.go", Clear),
        ] {
            // `foo.go-x/y` sorts between `foo.go` and `foo.go/extra.js`.
            let files = listing(&["foo.go", r"foo.go-x\y", file], vec![]);
            let index = RenderAliasIndex::build(Some(&files), &budget);
            assert_eq!(index.lookup_prefix("foo.go"), expected, "{file}");
        }
        let omitted = WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: PathBuf::from(r"foo.go\sub"),
            reason: WorkspaceFileOmissionReason::SymlinkToDirectory,
            bounded: None,
        };
        let index = RenderAliasIndex::build(Some(&listing(&["foo.go"], vec![omitted])), &budget);
        assert_eq!(index.lookup_prefix("foo.go"), Ambiguous);
    }
}
