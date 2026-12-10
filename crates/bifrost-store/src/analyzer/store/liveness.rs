#[cfg(test)]
use brokk_bifrost_core::analyzer::ProjectFile;
#[cfg(test)]
use brokk_bifrost_core::contained_read::ContainedRoot;
#[cfg(test)]
use brokk_bifrost_core::gitblob;
pub use brokk_bifrost_store_api::liveness::*;
#[cfg(test)]
use git2::{Oid, Repository};
#[cfg(test)]
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::Arc,
};
#[cfg(test)]
mod tests {
    use super::*;
    use crate::gitblob::test_repo::{
        commit_all, commit_paths, init_repo, refresh_index_stat_preserving_oid,
    };
    use brokk_bifrost_test_macros::hardwon;
    use git2::{IndexAddOption, ObjectType};

    /// A retained listing is keyed on the snapshot it was derived from, not on
    /// a map's generation counter: `fork_from_snapshot` restarts every map at
    /// generation 0, so two unrelated maps share a counter value, while the
    /// frozen snapshot itself stays one identity across forks and changes with
    /// any path change (#14587).
    #[test]
    fn fork_from_snapshot_keeps_snapshot_identity_and_a_change_moves_it() {
        let temp = tempfile::tempdir().unwrap();
        let first = project_file(temp.path(), "first.rs");
        let second = project_file(temp.path(), "second.rs");
        let oid = Oid::hash_object(ObjectType::Blob, b"fn f() {}\n").unwrap();
        let origin = LivePathMap::trust_filesystem_generation();
        origin.refresh([LivePathEntry::filesystem(first.clone(), oid)]);
        let frozen = origin.snapshot();
        assert!(frozen.is_generation_trusted());

        let fork = origin.fork_from_snapshot(Arc::clone(&frozen));
        assert!(
            Arc::ptr_eq(&fork.snapshot(), &frozen),
            "same content, same identity"
        );

        let unrelated = LivePathMap::trust_filesystem_generation();
        unrelated.refresh([LivePathEntry::filesystem(second, oid)]);
        let unrelated_fork = unrelated.fork_from_snapshot(unrelated.snapshot());
        assert!(
            !Arc::ptr_eq(&unrelated_fork.snapshot(), &frozen),
            "two forks both restart at generation 0 yet name different snapshots"
        );

        fork.refresh([LivePathEntry::filesystem(first.clone(), Oid::zero())]);
        assert!(
            !Arc::ptr_eq(&fork.snapshot(), &frozen),
            "a path change mints a new snapshot"
        );

        let overlay = LivePathMap::trust_filesystem_generation();
        overlay.refresh([LivePathEntry::overlay(first, oid)]);
        assert!(
            !overlay.snapshot().is_generation_trusted(),
            "an overlay path is never a basis for reuse"
        );
    }

    #[test]
    fn git_snapshots_distinguish_disk_validation_from_unsaved_overlay_provenance() {
        let temp = tempfile::tempdir().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("tracked.rs"), "fn tracked() {}\n").unwrap();
        commit_all(&repo, "init");
        let disk = project_file(temp.path(), "disk.rs");
        let unsaved = project_file(temp.path(), "unsaved.rs");
        let bytes = b"fn disk() {}\n";
        std::fs::write(disk.abs_path(), bytes).unwrap();
        let disk_oid = Oid::hash_object(ObjectType::Blob, bytes).unwrap();
        let overlay_oid = Oid::hash_object(ObjectType::Blob, b"unsaved buffer").unwrap();
        let liveness = Liveness::new(repo).unwrap();
        liveness
            .refresh_overlay([
                LivePathEntry::filesystem(disk.clone(), disk_oid),
                LivePathEntry::overlay(unsaved.clone(), overlay_oid),
            ])
            .unwrap();
        let snapshot = liveness.snapshot().unwrap();
        assert!(snapshot.has_overlay_paths());
        assert_eq!(snapshot.overlay_files(), std::slice::from_ref(&unsaved));
        assert!(snapshot.is_overlay_path(&unsaved));
        assert!(!snapshot.is_overlay_path(&disk));
        assert_eq!(snapshot.validated_oid_for_path(&disk), Some(disk_oid));
        assert_eq!(snapshot.validated_oid_for_path(&unsaved), Some(overlay_oid));
        assert!(snapshot.validate([&disk, &unsaved].into_iter()).is_empty());
        std::fs::write(disk.abs_path(), "changed to a different length").unwrap();
        std::fs::write(unsaved.abs_path(), "unrelated disk bytes").unwrap();
        assert_eq!(snapshot.validated_oid_for_path(&disk), None);
        assert_eq!(snapshot.validated_oid_for_path(&unsaved), Some(overlay_oid));
        assert_eq!(snapshot.validate([&disk, &unsaved].into_iter()), vec![disk]);
        liveness.remove_overlay_paths([unsaved.clone()]);
        let next = liveness.snapshot().unwrap();
        assert!(!next.has_overlay_paths());
        assert!(!next.is_overlay_path(&unsaved));
        assert!(snapshot.has_overlay_paths());
        assert!(snapshot.is_overlay_path(&unsaved));
    }

    fn project_file(root: &Path, rel: &str) -> ProjectFile {
        ProjectFile::new(root.canonicalize().unwrap(), PathBuf::from(rel))
    }

    /// The canonicalize storm: `rel_path_from_workdir` used to canonicalize
    /// every file's absolute path, which is one `readlink` per path component
    /// per workspace file. The reconciliation it performs is a property of the
    /// root, so it is resolved once per root.
    #[test]
    #[hardwon("e7831df9bf30: workspace-root canonicalization ran once per file")]
    fn the_workspace_root_is_canonicalized_once_not_once_per_file() {
        const FILES: usize = 24;

        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        for index in 0..FILES {
            std::fs::write(
                temp.path().join(format!("f{index}.rs")),
                format!("fn f{index}() {{}}\n"),
            )
            .unwrap();
        }
        commit_all(&repo, "init");

        let liveness = Liveness::new(repo).unwrap();
        assert_eq!(
            liveness.canonicalizations(),
            0,
            "construction resolves the git workdir on its own, before this counter exists"
        );
        for index in 0..FILES {
            let file = project_file(temp.path(), &format!("f{index}.rs"));
            assert!(
                liveness
                    .oids_for_files(std::slice::from_ref(&file))
                    .unwrap()
                    .contains_key(&file),
                "f{index}.rs resolves"
            );
        }
        assert_eq!(
            liveness.canonicalizations(),
            1,
            "one canonicalize for the workspace root, not one per file"
        );
    }

    /// The guard the storm fix has to keep: a workspace root that IS a symlink
    /// into the repository -- the #1793 shape -- still yields
    /// repository-relative paths, because it is exactly the root that gets
    /// canonicalized.
    #[cfg(unix)]
    #[test]
    #[hardwon("e7831df9bf30: canonicalized symlink roots lost repository-relative paths")]
    fn a_symlinked_workspace_root_still_resolves_repository_relative_paths() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo_root = temp.path().join("repo");
        std::fs::create_dir(&repo_root).unwrap();
        let repo = init_repo(&repo_root);
        std::fs::create_dir_all(repo_root.join("packages/app/src")).unwrap();
        std::fs::write(
            repo_root.join("packages/app/src/db.rs"),
            "pub fn connection() {}\n",
        )
        .unwrap();
        commit_all(&repo, "init");
        let linked_root = temp.path().join("linked-app");
        std::os::unix::fs::symlink(repo_root.join("packages/app"), &linked_root).unwrap();

        let liveness = Liveness::new(repo).unwrap();
        let file = ProjectFile::new(linked_root, "src/db.rs");
        assert_eq!(
            liveness.rel_path_from_workdir(&file).unwrap(),
            PathBuf::from("packages/app/src/db.rs")
        );

        let index_oid = Repository::open(&repo_root)
            .unwrap()
            .index()
            .unwrap()
            .get_path(Path::new("packages/app/src/db.rs"), 0)
            .unwrap()
            .id;
        let outcome = liveness.oid_for_path(&file).unwrap();
        let gitblob::LiveOidOutcome::Resolved(resolution) = outcome else {
            panic!("expected a resolved outcome, got {outcome:?}");
        };
        assert_eq!(resolution.oid, index_oid);
        assert_eq!(
            liveness.canonicalizations(),
            1,
            "resolving the symlinked root is the one canonicalize"
        );
    }

    #[test]
    fn concurrent_bulk_oid_projection_preserves_nested_workspace_paths() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        let module = temp.path().join("module");
        std::fs::create_dir(&module).unwrap();
        std::fs::write(module.join("a.rs"), "fn a() {}\n").unwrap();
        std::fs::write(module.join("b.py"), "def b(): pass\n").unwrap();
        commit_all(&repo, "init");

        let file_a = project_file(&module, "a.rs");
        let file_b = project_file(&module, "b.py");
        let index = repo.index().unwrap();
        let oid_a = index.get_path(Path::new("module/a.rs"), 0).unwrap().id;
        let oid_b = index.get_path(Path::new("module/b.py"), 0).unwrap().id;
        let liveness = Arc::new(Liveness::new(repo).unwrap());

        let (resolved_a, resolved_b) = std::thread::scope(|scope| {
            let liveness_a = Arc::clone(&liveness);
            let file_a_for_thread = file_a.clone();
            let a = scope.spawn(move || liveness_a.oids_for_files(&[file_a_for_thread]));
            let liveness_b = Arc::clone(&liveness);
            let file_b_for_thread = file_b.clone();
            let b = scope.spawn(move || liveness_b.oids_for_files(&[file_b_for_thread]));
            (a.join().unwrap().unwrap(), b.join().unwrap().unwrap())
        });

        assert_eq!(resolved_a.get(&file_a), Some(&oid_a));
        assert_eq!(resolved_b.get(&file_b), Some(&oid_b));
    }

    /// The batched projection is seeded by one working-tree scan, so it must
    /// answer for the working tree as it is now and not as that scan found it.
    /// Serving the scan's answer to a later call is what made `update_paths`
    /// re-register the pre-edit blob, which hid the edit from every
    /// blob-keyed reader for the rest of the session.
    #[test]
    #[hardwon("3bc986fde50a: the memoized startup scan returned an old blob id after a file edit")]
    fn editing_file_changes_bulk_oid_after_the_first_projection() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("a.rs"), "fn old() {}\n").unwrap();
        commit_all(&repo, "init");

        let file = project_file(temp.path(), "a.rs");
        let liveness = Liveness::new(repo).unwrap();
        let before = liveness
            .oids_for_files(std::slice::from_ref(&file))
            .unwrap();
        assert_eq!(
            before.get(&file),
            Some(&Oid::hash_object(ObjectType::Blob, b"fn old() {}\n").unwrap())
        );

        std::fs::write(temp.path().join("a.rs"), "fn new() {}\n").unwrap();
        let after = liveness
            .oids_for_files(std::slice::from_ref(&file))
            .unwrap();

        assert_eq!(
            after.get(&file),
            Some(&Oid::hash_object(ObjectType::Blob, b"fn new() {}\n").unwrap())
        );
    }

    /// A file created after the seeding scan has no scanned entry at all, so
    /// the projection must read it rather than report it as absent.
    #[test]
    #[hardwon(
        "3bc986fde50a: a file created after startup was absent from bulk identity projection"
    )]
    fn bulk_projection_resolves_a_file_created_after_the_first_projection() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("a.rs"), "fn a() {}\n").unwrap();
        commit_all(&repo, "init");

        let existing = project_file(temp.path(), "a.rs");
        let liveness = Liveness::new(repo).unwrap();
        liveness.oids_for_files(&[existing]).unwrap();

        std::fs::write(temp.path().join("b.rs"), "fn b() {}\n").unwrap();
        let created = project_file(temp.path(), "b.rs");
        let resolved = liveness
            .oids_for_files(std::slice::from_ref(&created))
            .unwrap();

        assert_eq!(
            resolved.get(&created),
            Some(&Oid::hash_object(ObjectType::Blob, b"fn b() {}\n").unwrap())
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "f7e2d59ae806: warm bulk OID projection missed edits made after its startup scan"
    )]
    fn bulk_oid_projection_observes_edits_after_the_startup_scan() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("a.rs"), "fn old() {}\n").unwrap();
        commit_all(&repo, "init");

        let file = project_file(temp.path(), "a.rs");
        let liveness = Liveness::new(repo).unwrap();
        let before = liveness
            .oids_for_files(std::slice::from_ref(&file))
            .unwrap();
        assert_eq!(
            before.get(&file),
            Some(&Oid::hash_object(ObjectType::Blob, b"fn old() {}\n").unwrap())
        );

        // A full-refresh sweep after an out-of-band edit reuses the memoized
        // startup scan; the stat check must reject the stale index OID.
        std::fs::write(temp.path().join("a.rs"), "fn refreshed() {}\n").unwrap();
        let after = liveness
            .oids_for_files(std::slice::from_ref(&file))
            .unwrap();
        assert_eq!(
            after.get(&file),
            Some(&Oid::hash_object(ObjectType::Blob, b"fn refreshed() {}\n").unwrap())
        );
    }

    #[test]
    #[hardwon(
        "d75a40b646f3: clean CRLF identity used canonical Git bytes instead of working bytes"
    )]
    fn bulk_oid_projection_hashes_clean_eol_transformed_bytes() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        let source_path = temp.path().join("a.cs");
        std::fs::write(&source_path, "class A {}\n").unwrap();
        commit_all(&repo, "source");

        // The attribute is committed before the line-ending conversion so Git
        // treats the CRLF worktree bytes as clean.
        std::fs::write(temp.path().join(".gitattributes"), "*.cs text eol=crlf\n").unwrap();
        commit_paths(&repo, &[".gitattributes"], "attributes");
        std::fs::write(&source_path, "class A {}\r\n").unwrap();

        // Match the index stat Git records after a transformed checkout while
        // retaining the canonical LF blob OID. This exercises the clean fast
        // path; a stat-only implementation would incorrectly return the index
        // OID without hashing the visible CRLF bytes.
        let index_oid = refresh_index_stat_preserving_oid(&repo, "a.cs");

        assert!(
            brokk_bifrost_core::gitblob::worktree_statuses(&repo, None)
                .unwrap()
                .is_empty(),
            "Git must treat the transformed worktree as clean"
        );
        let visible_oid = Oid::hash_object(ObjectType::Blob, b"class A {}\r\n").unwrap();
        assert_ne!(visible_oid, index_oid, "LF and CRLF OIDs must differ");

        let file = project_file(temp.path(), "a.cs");
        let liveness = Liveness::new(repo).unwrap();
        let resolved = liveness
            .oids_for_files(std::slice::from_ref(&file))
            .unwrap();
        assert_eq!(resolved.get(&file), Some(&visible_oid));
        assert_ne!(resolved.get(&file), Some(&index_oid));
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("f7e2d59ae806: an unrelated unreadable file aborted a scoped identity projection")]
    fn bulk_oid_projection_ignores_unreadable_files_outside_the_request() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("a.rs"), "fn a() {}\n").unwrap();
        commit_all(&repo, "init");

        // An untracked, unreadable file elsewhere in the worktree models
        // another process's live database (for example a locked SQLite file
        // under `.bifrost/cache` on Windows). It must not fail the scan for
        // files the analyzer actually requested.
        let locked = temp.path().join("locked.db");
        std::fs::write(&locked, "junk").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();

        let file = project_file(temp.path(), "a.rs");
        let liveness = Liveness::new(repo).unwrap();
        let resolved = liveness
            .oids_for_files(std::slice::from_ref(&file))
            .unwrap();
        assert_eq!(
            resolved.get(&file),
            Some(&Oid::hash_object(ObjectType::Blob, b"fn a() {}\n").unwrap())
        );

        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    #[test]
    #[hardwon("f7e2d59ae806: ignored requested files were omitted from working-tree identity")]
    fn ignored_requested_file_uses_its_working_bytes() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join(".gitignore"), "generated.rs\n").unwrap();
        commit_all(&repo, "init");
        std::fs::write(temp.path().join("generated.rs"), "fn generated() {}\n").unwrap();

        let file = project_file(temp.path(), "generated.rs");
        let liveness = Liveness::new(repo).unwrap();
        let resolved = liveness
            .oids_for_files(std::slice::from_ref(&file))
            .unwrap();
        assert_eq!(
            resolved.get(&file),
            Some(&Oid::hash_object(ObjectType::Blob, b"fn generated() {}\n").unwrap())
        );
    }

    #[test]
    fn untracked_overlay_appears_in_snapshot_until_index_wins() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("tracked.rs"), "fn tracked() {}\n").unwrap();
        commit_all(&repo, "init");
        std::fs::write(temp.path().join("fresh.rs"), "fn fresh() {}\n").unwrap();

        let file = project_file(temp.path(), "fresh.rs");
        let oid = Oid::hash_object(ObjectType::Blob, b"fn fresh() {}\n").unwrap();
        let liveness = Liveness::new(repo).unwrap();
        liveness
            .refresh_overlay([LivePathEntry::filesystem(file.clone(), oid)])
            .unwrap();

        let snapshot = liveness.snapshot().unwrap();
        assert_eq!(snapshot.oid_for_path(&file), Some(oid));
        assert_eq!(snapshot.paths_for_oid(oid), std::slice::from_ref(&file));

        {
            let repo = Repository::open(temp.path()).unwrap();
            let mut index = repo.index().unwrap();
            index.add_path(Path::new("fresh.rs")).unwrap();
            index.write().unwrap();
        }
        liveness
            .refresh_overlay([LivePathEntry::filesystem(file.clone(), oid)])
            .unwrap();

        let snapshot = liveness.snapshot().unwrap();
        assert_eq!(snapshot.oid_for_path(&file), Some(oid));
        assert_eq!(snapshot.paths_for_oid(oid), &[file]);
    }

    #[test]
    fn tracked_overlay_overrides_index_snapshot() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("tracked.rs"), "fn disk() {}\n").unwrap();
        commit_all(&repo, "init");

        let file = project_file(temp.path(), "tracked.rs");
        let overlay_oid = Oid::hash_object(ObjectType::Blob, b"fn overlay() {}\n").unwrap();
        let liveness = Liveness::new(repo).unwrap();
        liveness
            .refresh_overlay([LivePathEntry::overlay(file.clone(), overlay_oid)])
            .unwrap();

        let snapshot = liveness.snapshot().unwrap();
        assert_eq!(snapshot.oid_for_path(&file), Some(overlay_oid));
        assert!(snapshot.is_overlay_path(&file));
        assert_eq!(snapshot.paths_for_oid(overlay_oid), &[file]);
    }

    #[test]
    fn same_size_index_rewrite_invalidates_memoized_snapshot() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("a.rs"), "fn old() {}\n").unwrap();
        commit_all(&repo, "init");

        let file = project_file(temp.path(), "a.rs");
        let liveness = Liveness::new(repo).unwrap();
        let first = liveness.snapshot().unwrap();
        let old_oid = first.oid_for_path(&file).unwrap();

        std::fs::write(temp.path().join("a.rs"), "fn new() {}\n").unwrap();
        {
            let repo = Repository::open(temp.path()).unwrap();
            let mut index = repo.index().unwrap();
            index
                .add_all(["a.rs"].iter(), IndexAddOption::DEFAULT, None)
                .unwrap();
            index.write().unwrap();
        }

        let second = liveness.snapshot().unwrap();
        let new_oid = second.oid_for_path(&file).unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert_ne!(old_oid, new_oid);
        assert_eq!(
            new_oid,
            Oid::hash_object(ObjectType::Blob, b"fn new() {}\n").unwrap()
        );
    }

    #[test]
    fn filesystem_validated_oid_for_path_rechecks_memoized_snapshots() {
        let temp = tempfile::TempDir::new().unwrap();
        std::fs::write(temp.path().join("a.rs"), "fn a() {}\n").unwrap();
        std::fs::write(temp.path().join("b.rs"), "fn b() {}\n").unwrap();
        let file_a = project_file(temp.path(), "a.rs");
        let file_b = project_file(temp.path(), "b.rs");
        let oid_a = Oid::hash_object(ObjectType::Blob, b"fn a() {}\n").unwrap();
        let oid_b = Oid::hash_object(ObjectType::Blob, b"fn b() {}\n").unwrap();

        reset_stat_call_count_for_test();
        let map = LivePathMap::default();
        map.refresh([
            LivePathEntry::filesystem(file_a.clone(), oid_a),
            LivePathEntry::filesystem(file_b.clone(), oid_b),
        ]);
        let snapshot = map.snapshot();
        let stats_after_build = stat_call_count_for_test();
        assert!(
            stats_after_build > 0,
            "refreshing the map and building the first snapshot must validate on disk at least once"
        );

        // Filesystem-backed entries must re-check the path even when the
        // LiveSnapshot itself is memoized. Direct analyzers do not have a
        // watcher, so this validation is what prevents a later out-of-band
        // edit from serving stale rows.
        for _ in 0..5 {
            assert_eq!(snapshot.validated_oid_for_path(&file_a), Some(oid_a));
            assert_eq!(snapshot.validated_oid_for_path(&file_b), Some(oid_b));
            assert!(snapshot.validate([&file_a, &file_b].into_iter()).is_empty());
        }
        assert!(
            stat_call_count_for_test() > stats_after_build,
            "filesystem-backed snapshots must keep revalidating memoized entries"
        );

        // Repeated LivePathMap::snapshot() calls with no mutation between
        // them must keep returning the same memoized Arc, not rebuild.
        let stats_before_snapshot_again = stat_call_count_for_test();
        let snapshot_again = map.snapshot();
        assert!(Arc::ptr_eq(&snapshot, &snapshot_again));
        assert_eq!(stat_call_count_for_test(), stats_before_snapshot_again);
    }

    #[test]
    #[hardwon("f5a431a2edac: refreshed paths reused stale stat validation")]
    fn refresh_bumps_generation_and_forces_revalidation_on_next_snapshot() {
        // Models the watcher-driven write path: `SearchToolsService::
        // apply_watcher_delta`/`apply_changed_files` -> analyzer `update()` ->
        // `resolve_live_oids` -> `LivePathMap::refresh` for exactly the
        // changed files, which is the existing invalidation plumbing this
        // milestone's memoization relies on.
        let temp = tempfile::TempDir::new().unwrap();
        std::fs::write(temp.path().join("a.rs"), "fn a() {}\n").unwrap();
        let file_a = project_file(temp.path(), "a.rs");
        let oid_a = Oid::hash_object(ObjectType::Blob, b"fn a() {}\n").unwrap();

        reset_stat_call_count_for_test();
        let map = LivePathMap::default();
        map.refresh([LivePathEntry::filesystem(file_a.clone(), oid_a)]);
        let snapshot = map.snapshot();
        assert_eq!(snapshot.validated_oid_for_path(&file_a), Some(oid_a));
        let stats_before_change = stat_call_count_for_test();

        // Simulate a watcher-reported edit landing on disk, then the write
        // path reporting it to `live_paths`.
        std::fs::write(temp.path().join("a.rs"), "fn a2() {}\n").unwrap();
        let new_oid_a = Oid::hash_object(ObjectType::Blob, b"fn a2() {}\n").unwrap();
        map.refresh([LivePathEntry::filesystem(file_a.clone(), new_oid_a)]);

        let new_snapshot = map.snapshot();
        assert!(
            !Arc::ptr_eq(&snapshot, &new_snapshot),
            "a real content change must bump the generation and force a fresh LiveSnapshot"
        );
        assert_eq!(
            new_snapshot.validated_oid_for_path(&file_a),
            Some(new_oid_a)
        );
        assert!(
            stat_call_count_for_test() > stats_before_change,
            "the changed path must be re-validated before its new oid is trusted"
        );

        // The old snapshot Arc may still be held by a concurrent reader, but
        // filesystem validation must refuse its now-stale path instead of
        // serving the old oid.
        assert_eq!(snapshot.validated_oid_for_path(&file_a), None);
    }

    /// The stat-paired token answers only for an identity that was captured
    /// with a filesystem stat, and it re-checks that stat every time.
    ///
    /// This is what lets a caller reuse content-derived work without reading
    /// the file. It must therefore refuse three cases the ordinary live-oid
    /// answer accepts: an overlay identity, an identity recorded under a
    /// trusted filesystem generation, and a path whose stat has changed. The
    /// hashed non-Git identity is the case that shows the two questions are
    /// separate: it stays live while its content stops being reusable.
    #[test]
    fn reusable_identity_honors_stat_and_explicit_generation_contracts() {
        let temp = tempfile::TempDir::new().unwrap();
        std::fs::write(temp.path().join("a.rs"), "fn a() {}\n").unwrap();
        let file = project_file(temp.path(), "a.rs");
        let oid = Oid::hash_object(ObjectType::Blob, b"fn a() {}\n").unwrap();

        let map = LivePathMap::default();
        map.refresh([LivePathEntry::filesystem(file.clone(), oid)]);
        let snapshot = map.snapshot();
        assert_eq!(snapshot.reusable_oid_for_path(&file), Some(oid));

        // An overlay identity has no filesystem stat to pair with, so the file
        // on disk says nothing about the content this identity describes.
        let overlay_map = LivePathMap::default();
        overlay_map.refresh([LivePathEntry::overlay(file.clone(), oid)]);
        let overlay_snapshot = overlay_map.snapshot();
        assert_eq!(overlay_snapshot.oid_for_path(&file), Some(oid));
        assert!(overlay_snapshot.is_overlay_path(&file));
        assert_eq!(overlay_snapshot.reusable_oid_for_path(&file), None);

        // An analyzer that owns its filesystem generation needs no stat: an
        // out-of-band edit is outside that snapshot until explicit refresh.
        let trusting_map = LivePathMap::trust_filesystem_generation();
        trusting_map.refresh([LivePathEntry::filesystem(file.clone(), oid)]);
        let trusting_snapshot = trusting_map.snapshot();
        assert_eq!(trusting_snapshot.validated_oid_for_path(&file), Some(oid));
        assert_eq!(trusting_snapshot.reusable_oid_for_path(&file), Some(oid));

        // An identity hashed here, outside a Git repository, answers the two
        // questions separately: it is live for the generation that indexed it,
        // and its content is reusable only while the file still holds it.
        let hashed_map = LivePathMap::default();
        hashed_map.refresh([LivePathEntry::filesystem_hashed(file.clone(), oid)]);
        let hashed_snapshot = hashed_map.snapshot();
        assert_eq!(hashed_snapshot.validated_oid_for_path(&file), Some(oid));
        assert_eq!(hashed_snapshot.reusable_oid_for_path(&file), Some(oid));

        // An edit behind the map's back is refused by the re-check, even
        // though the map still holds the entry.
        std::fs::write(temp.path().join("a.rs"), "fn a() { edited(); }\n").unwrap();
        assert_eq!(snapshot.oid_for_path(&file), Some(oid));
        assert_eq!(snapshot.reusable_oid_for_path(&file), None);
        assert_eq!(trusting_snapshot.reusable_oid_for_path(&file), Some(oid));

        // The same edit decouples the hashed entry's two answers. The analyzer
        // indexed the old bytes and no one has told it otherwise, so it must
        // keep answering from that generation; but the file no longer provably
        // holds those bytes, so nothing derived from them may be reused.
        assert_eq!(hashed_snapshot.validated_oid_for_path(&file), Some(oid));
        assert_eq!(hashed_snapshot.reusable_oid_for_path(&file), None);
        // A forked map rebuilds its snapshot from the same states, so this
        // exercises the build path rather than the memoized snapshot: a hashed
        // entry must survive it too.
        assert_eq!(
            hashed_map.fork().snapshot().validated_oid_for_path(&file),
            Some(oid)
        );
    }

    #[test]
    fn equal_content_transition_from_overlay_to_filesystem_changes_provenance() {
        let temp = tempfile::TempDir::new().unwrap();
        std::fs::write(temp.path().join("a.rs"), "fn a() {}\n").unwrap();
        let file = project_file(temp.path(), "a.rs");
        let oid = Oid::hash_object(ObjectType::Blob, b"fn a() {}\n").unwrap();

        let map = LivePathMap::trust_filesystem_generation();
        map.refresh([LivePathEntry::overlay(file.clone(), oid)]);
        let overlay_snapshot = map.snapshot();
        assert!(overlay_snapshot.is_overlay_path(&file));

        map.refresh([LivePathEntry::filesystem(file.clone(), oid)]);
        let filesystem_snapshot = map.snapshot();
        assert!(!Arc::ptr_eq(&overlay_snapshot, &filesystem_snapshot));
        assert!(!filesystem_snapshot.is_overlay_path(&file));
        assert_eq!(filesystem_snapshot.reusable_oid_for_path(&file), Some(oid));
    }

    #[test]
    #[hardwon("f5a431a2edac: replace_all discarded an unchanged validated snapshot")]
    fn replace_all_with_unchanged_content_keeps_the_memoized_snapshot() {
        // Models `UpdateStrategy::Manual`'s explicit `update_files()`/full
        // rebuild path and `requires_full_refresh`: `replace_all` always
        // re-stats every path once (that is the full sweep this call
        // performs), but if nothing on disk actually differs, the map's
        // generation must not bump and the already-validated snapshot must
        // keep being served without another rebuild.
        let temp = tempfile::TempDir::new().unwrap();
        std::fs::write(temp.path().join("a.rs"), "fn a() {}\n").unwrap();
        let file_a = project_file(temp.path(), "a.rs");
        let oid_a = Oid::hash_object(ObjectType::Blob, b"fn a() {}\n").unwrap();

        let map = LivePathMap::default();
        map.replace_all([LivePathEntry::filesystem(file_a.clone(), oid_a)]);
        let snapshot = map.snapshot();
        assert_eq!(snapshot.validated_oid_for_path(&file_a), Some(oid_a));

        map.replace_all([LivePathEntry::filesystem(file_a.clone(), oid_a)]);
        let same_snapshot = map.snapshot();
        assert!(
            Arc::ptr_eq(&snapshot, &same_snapshot),
            "a no-op full refresh must not discard the memoized snapshot"
        );
    }

    #[test]
    #[hardwon("f5a431a2edac: changed replace_all content reused the old validated snapshot")]
    fn replace_all_with_changed_content_rebuilds_the_snapshot() {
        let temp = tempfile::TempDir::new().unwrap();
        std::fs::write(temp.path().join("a.rs"), "fn a() {}\n").unwrap();
        std::fs::write(temp.path().join("b.rs"), "fn b() {}\n").unwrap();
        let file_a = project_file(temp.path(), "a.rs");
        let file_b = project_file(temp.path(), "b.rs");
        let oid_a = Oid::hash_object(ObjectType::Blob, b"fn a() {}\n").unwrap();
        let oid_b = Oid::hash_object(ObjectType::Blob, b"fn b() {}\n").unwrap();

        let map = LivePathMap::default();
        map.replace_all([LivePathEntry::filesystem(file_a.clone(), oid_a)]);
        let snapshot = map.snapshot();

        // A full-refresh delta (e.g. `requires_full_refresh`) that now also
        // reports `b.rs` must clear the old stamps: the new snapshot must be
        // a distinct instance, and both files must resolve correctly.
        map.replace_all([
            LivePathEntry::filesystem(file_a.clone(), oid_a),
            LivePathEntry::filesystem(file_b.clone(), oid_b),
        ]);
        let new_snapshot = map.snapshot();
        assert!(!Arc::ptr_eq(&snapshot, &new_snapshot));
        assert_eq!(new_snapshot.validated_oid_for_path(&file_a), Some(oid_a));
        assert_eq!(new_snapshot.validated_oid_for_path(&file_b), Some(oid_b));
    }

    #[test]
    fn invalidating_startup_oids_refreshes_bulk_working_tree_identities() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("a.rs"), "fn old() {}\n").unwrap();
        commit_all(&repo, "init");

        let file = project_file(temp.path(), "a.rs");
        let liveness = Liveness::new(repo).unwrap();
        let initial = liveness
            .oids_for_files(std::slice::from_ref(&file))
            .unwrap();
        assert_eq!(
            initial.get(&file),
            Some(&Oid::hash_object(ObjectType::Blob, b"fn old() {}\n").unwrap())
        );

        std::fs::write(temp.path().join("a.rs"), "fn refreshed() {}\n").unwrap();
        liveness.invalidate_startup_oids();
        let refreshed = liveness
            .oids_for_files(std::slice::from_ref(&file))
            .unwrap();
        assert_eq!(
            refreshed.get(&file),
            Some(&Oid::hash_object(ObjectType::Blob, b"fn refreshed() {}\n").unwrap())
        );
    }

    fn oid_set(snapshot: &LiveSnapshot) -> BTreeSet<Oid> {
        snapshot.oids().collect()
    }

    /// Overlays are added and then removed on a real Git working tree. After
    /// each step the snapshot's blob set and overlay list must equal what the
    /// test wrote: removing an overlay must bring back the committed blob of a
    /// tracked file and drop an unsaved file entirely, even though the Git
    /// index did not change between the two snapshots.
    #[test]
    fn removing_overlays_restores_the_index_view() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("a.rs"), "fn a_disk() {}\n").unwrap();
        commit_all(&repo, "init");
        std::fs::write(temp.path().join("b.rs"), "fn b() {}\n").unwrap();

        let a = project_file(temp.path(), "a.rs");
        let b = project_file(temp.path(), "b.rs");
        let unsaved = project_file(temp.path(), "unsaved.rs");
        let a_disk = Oid::hash_object(ObjectType::Blob, b"fn a_disk() {}\n").unwrap();
        let a_buffer = Oid::hash_object(ObjectType::Blob, b"fn a_buffer() {}\n").unwrap();
        let b_disk = Oid::hash_object(ObjectType::Blob, b"fn b() {}\n").unwrap();
        let unsaved_buffer = Oid::hash_object(ObjectType::Blob, b"fn unsaved() {}\n").unwrap();

        let liveness = Liveness::new(repo).unwrap();
        let initial = liveness.snapshot().unwrap();
        assert_eq!(oid_set(&initial), BTreeSet::from([a_disk]));
        assert!(initial.overlay_files().is_empty());

        liveness
            .refresh_overlay([
                LivePathEntry::overlay(a.clone(), a_buffer),
                LivePathEntry::filesystem(b.clone(), b_disk),
                LivePathEntry::overlay(unsaved.clone(), unsaved_buffer),
            ])
            .unwrap();
        let overlaid = liveness.snapshot().unwrap();
        assert_eq!(
            oid_set(&overlaid),
            BTreeSet::from([a_buffer, b_disk, unsaved_buffer]),
            "the replaced committed blob of a.rs must leave the live OID set"
        );
        assert_eq!(overlaid.overlay_files(), &[a.clone(), unsaved.clone()]);
        assert!(overlaid.paths_for_oid(a_disk).is_empty());

        // A removal that names no overlay path is not a change: the fresh
        // view is semantically identical, even though every test snapshot is
        // now built fresh rather than memoized (D3).
        liveness.remove_overlay_paths([project_file(temp.path(), "never-overlaid.rs")]);
        let unchanged = liveness.snapshot().unwrap();
        assert_eq!(oid_set(&unchanged), oid_set(&overlaid));
        assert_eq!(unchanged.overlay_files(), overlaid.overlay_files());
        assert_eq!(unchanged.oid_for_path(&a), overlaid.oid_for_path(&a));

        liveness.remove_overlay_paths([a.clone(), unsaved.clone()]);
        let restored = liveness.snapshot().unwrap();
        assert_eq!(oid_set(&restored), BTreeSet::from([a_disk, b_disk]));
        assert!(restored.overlay_files().is_empty());
        assert_eq!(restored.oid_for_path(&a), Some(a_disk));
        assert!(!restored.is_overlay_path(&a));
        assert_eq!(restored.oid_for_path(&unsaved), None);
        assert_eq!(restored.oid_for_path(&b), Some(b_disk));
    }

    /// The accessor hands out the scan that `oids_for_files` took, never takes
    /// one itself, and stops handing it out once it is invalidated.
    #[test]
    fn taken_startup_identity_is_the_scan_the_handle_took() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("a.rs"), "fn a() {}\n").unwrap();
        commit_all(&repo, "init");
        let a = project_file(temp.path(), "a.rs");
        let committed = Oid::hash_object(ObjectType::Blob, b"fn a() {}\n").unwrap();

        let liveness = Liveness::new(repo).unwrap();
        assert!(liveness.taken_startup_identity().is_none());
        assert!(
            liveness.taken_startup_identity().is_none(),
            "asking for the scan must not take one"
        );

        liveness.oids_for_files(std::slice::from_ref(&a)).unwrap();
        let first = liveness
            .taken_startup_identity()
            .expect("oids_for_files takes the startup scan");
        let root = ContainedRoot::open(temp.path()).unwrap();
        let resolved = first
            .resolve_with_metadata(
                &Repository::open(temp.path()).unwrap(),
                &root,
                &[gitblob::WorkingTreePath {
                    index_key: Some("a.rs".to_string()),
                    owning_relative: PathBuf::from("a.rs"),
                }],
            )
            .unwrap();
        assert_eq!(
            resolved.first().map(|outcome| match outcome {
                gitblob::LiveOidOutcome::Resolved(resolution) => resolution.oid,
                other => panic!("expected a resolved outcome, got {other:?}"),
            }),
            Some(committed)
        );
        liveness.oids_for_files(std::slice::from_ref(&a)).unwrap();
        assert!(Arc::ptr_eq(
            &first,
            &liveness.taken_startup_identity().unwrap()
        ));

        liveness.invalidate_startup_oids();
        assert!(liveness.taken_startup_identity().is_none());
        liveness.oids_for_files(std::slice::from_ref(&a)).unwrap();
        assert!(!Arc::ptr_eq(
            &first,
            &liveness.taken_startup_identity().unwrap()
        ));
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14723: the test index view could not observe a disk refusal or its repair")]
    fn test_index_view_reflects_disk_refusal_and_repair_without_index_change() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("target.txt"), "inside\n").unwrap();
        std::fs::write(temp.path().join("sibling.rs"), "fn sibling() {}\n").unwrap();
        std::os::unix::fs::symlink("target.txt", temp.path().join("link.txt")).unwrap();
        commit_all(&repo, "init");
        let outside = tempfile::TempDir::new().unwrap();
        std::fs::write(outside.path().join("secret.txt"), "secret\n").unwrap();

        let liveness = Liveness::new(repo).unwrap();
        let target_oid = Oid::hash_object(ObjectType::Blob, b"inside\n").unwrap();
        let sibling_oid = Oid::hash_object(ObjectType::Blob, b"fn sibling() {}\n").unwrap();
        let overlay_oid = Oid::hash_object(ObjectType::Blob, b"fn unsaved() {}\n").unwrap();
        let link = project_file(temp.path(), "link.txt");
        let sibling = project_file(temp.path(), "sibling.rs");
        let unsaved = project_file(temp.path(), "unsaved.rs");
        liveness
            .refresh_overlay([LivePathEntry::overlay(unsaved.clone(), overlay_oid)])
            .unwrap();

        // A valid tracked alias contributes its target's bytes even though the
        // index records a symbolic link for it.
        let (initial, refusals) = liveness.snapshot_with_refusals().unwrap();
        assert!(refusals.is_empty(), "{refusals:?}");
        assert_eq!(initial.oid_for_path(&link), Some(target_oid));
        assert_eq!(initial.oid_for_path(&sibling), Some(sibling_oid));
        assert_eq!(initial.oid_for_path(&unsaved), Some(overlay_oid));

        // Swap the alias for an escape: no index or overlay change. The fresh
        // view omits the path and reports the typed witness; siblings and the
        // unsaved buffer are unaffected.
        std::fs::remove_file(link.abs_path()).unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret.txt"), link.abs_path()).unwrap();
        let (swapped, refusals) = liveness.snapshot_with_refusals().unwrap();
        assert_eq!(swapped.oid_for_path(&link), None);
        assert_eq!(refusals.len(), 1, "{refusals:?}");
        assert_eq!(
            refusals
                .get(&link)
                .map(|refusal| refusal.rel_path.as_path()),
            Some(Path::new("link.txt")),
            "{refusals:?}"
        );
        assert_eq!(swapped.oid_for_path(&sibling), Some(sibling_oid));
        assert_eq!(swapped.oid_for_path(&unsaved), Some(overlay_oid));

        // Repair: the alias contributes its target's bytes again, with the
        // index and the overlay still unchanged.
        std::fs::remove_file(link.abs_path()).unwrap();
        std::os::unix::fs::symlink("target.txt", link.abs_path()).unwrap();
        let (repaired, refusals) = liveness.snapshot_with_refusals().unwrap();
        assert!(refusals.is_empty(), "{refusals:?}");
        assert_eq!(repaired.oid_for_path(&link), Some(target_oid));
        assert_eq!(repaired.oid_for_path(&sibling), Some(sibling_oid));
        assert_eq!(repaired.oid_for_path(&unsaved), Some(overlay_oid));
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14723: live identity resolved and validated through the caller's spelling")]
    fn live_identity_uses_owning_root_and_paired_stat() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo_root = temp.path().join("repo");
        std::fs::create_dir(&repo_root).unwrap();
        let repo = init_repo(&repo_root);
        std::fs::write(repo_root.join("f.rs"), "fn f() {}\n").unwrap();
        commit_all(&repo, "init");
        let alias = temp.path().join("alias");
        std::os::unix::fs::symlink(&repo_root, &alias).unwrap();
        let expected = Oid::hash_object(ObjectType::Blob, b"fn f() {}\n").unwrap();

        let liveness = Liveness::new(repo).unwrap();
        let file = ProjectFile::new(&alias, "f.rs");

        // Point resolution goes through the owning (aliased) root.
        let outcome = liveness.oid_for_path(&file).unwrap();
        let gitblob::LiveOidOutcome::Resolved(point) = outcome else {
            panic!("expected a resolved outcome, got {outcome:?}");
        };
        assert_eq!(point.oid, expected);

        // Batch resolution pairs the startup stamp, with one canonicalization
        // for the aliased root and zero per-file canonicalizations.
        let before = liveness.canonicalizations();
        let batch = liveness
            .oids_and_stats_for_files(std::slice::from_ref(&file))
            .unwrap();
        let gitblob::LiveOidOutcome::Resolved(resolution) = &batch[&file] else {
            panic!("expected a resolved outcome, got {:?}", batch[&file]);
        };
        assert_eq!(resolution.oid, expected);
        assert_eq!(
            liveness.canonicalizations(),
            before + 1,
            "one root spelling reconcile, zero per-file canonicalizations"
        );

        // The paired stamp admits disk state without another stat pass.
        let map = LivePathMap::default();
        map.refresh([LivePathEntry::filesystem_with_stat(
            file.clone(),
            expected,
            resolution.stat.clone(),
        )]);
        let snapshot = map.snapshot();
        assert_eq!(snapshot.validated_oid_for_path(&file), Some(expected));

        // A swap between resolution and admission is caught by the captured
        // stamp: the old OID is never validated against another file's stat.
        std::fs::write(repo_root.join("f.rs"), "fn swapped() {}\n").unwrap();
        assert_eq!(snapshot.validated_oid_for_path(&file), None);

        // A checked path that points into a sibling outside its owning root
        // is a typed refusal, never a resolution and never an outside read.
        let sibling = temp.path().join("sibling");
        std::fs::create_dir(&sibling).unwrap();
        std::fs::write(sibling.join("secret.rs"), "fn secret() {}\n").unwrap();
        let outer = temp.path().join("outer");
        std::fs::create_dir(&outer).unwrap();
        std::os::unix::fs::symlink("../sibling/secret.rs", outer.join("leak.rs")).unwrap();
        let leaked = ProjectFile::new(&outer, "leak.rs");
        assert!(
            matches!(
                liveness.oid_for_path(&leaked).unwrap(),
                gitblob::LiveOidOutcome::Refused(_)
            ),
            "a path escaping its owning root is refused"
        );
    }

    #[test]
    #[hardwon("#14723: LiveSnapshot::validate stat'd the caller's spelling, not the stored root")]
    fn live_snapshot_validates_through_the_stored_owning_root() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo_root = temp.path().join("repo");
        std::fs::create_dir_all(repo_root.join("inner")).unwrap();
        let repo_root = repo_root.canonicalize().unwrap();
        std::fs::write(repo_root.join("inner/f.rs"), "fn f() {}\n").unwrap();
        let expected = Oid::hash_object(ObjectType::Blob, b"fn f() {}\n").unwrap();

        // Two overlapping roots spell the same absolute path.
        let outer_file = ProjectFile::new(&repo_root, "inner/f.rs");
        let inner_file = ProjectFile::new(repo_root.join("inner"), "f.rs");
        assert_eq!(outer_file.abs_path(), inner_file.abs_path());

        let map = LivePathMap::default();
        map.refresh([LivePathEntry::filesystem(outer_file.clone(), expected)]);
        let snapshot = map.snapshot();
        // Found through the same absolute spelling; the stat check goes
        // through the stored state's owning root, not the caller's spelling.
        assert!(snapshot.validate([&inner_file].into_iter()).is_empty());
        std::fs::write(repo_root.join("inner/f.rs"), "fn changed() {}\n").unwrap();
        assert_eq!(
            snapshot.validate([&inner_file].into_iter()),
            vec![inner_file.clone()]
        );

        // Overlay and immutable-revision states never take a working-tree
        // stat, and an immutable revision's bytes are always reusable.
        let overlay_file = ProjectFile::new(&repo_root, "buffer.rs");
        let revision_file = ProjectFile::new(&repo_root, "revision.rs");
        let map = LivePathMap::default();
        map.refresh([
            LivePathEntry::overlay(overlay_file.clone(), expected),
            LivePathEntry::immutable_revision(revision_file.clone(), expected),
        ]);
        let snapshot = map.snapshot();
        assert!(
            snapshot
                .validate([&overlay_file, &revision_file].into_iter())
                .is_empty()
        );
        assert_eq!(
            snapshot.validated_oid_for_path(&revision_file),
            Some(expected)
        );
        assert_eq!(
            snapshot.reusable_oid_for_path(&revision_file),
            Some(expected)
        );
        assert_eq!(snapshot.reusable_oid_for_path(&overlay_file), None);
    }

    #[test]
    #[hardwon("#14723: PathState equality conflated immutable-revision and hashed provenance")]
    fn path_state_equality_distinguishes_provenance_and_owning_root() {
        let temp = tempfile::TempDir::new().unwrap();
        std::fs::write(temp.path().join("a.rs"), "fn a() {}\n").unwrap();
        let file = project_file(temp.path(), "a.rs");
        let oid = Oid::hash_object(ObjectType::Blob, b"fn a() {}\n").unwrap();

        // Same OID, different provenance: a change, never a false no-op.
        let map = LivePathMap::default();
        map.refresh([LivePathEntry::immutable_revision(file.clone(), oid)]);
        let revision_snapshot = map.snapshot();
        map.refresh([LivePathEntry::filesystem_hashed(file.clone(), oid)]);
        let hashed_snapshot = map.snapshot();
        assert!(
            !Arc::ptr_eq(&revision_snapshot, &hashed_snapshot),
            "an ImmutableRevision <-> FilesystemHashed transition at the same OID must change the generation"
        );
        assert!(!hashed_snapshot.is_overlay_path(&file));
        map.refresh([LivePathEntry::immutable_revision(file.clone(), oid)]);
        let restored_snapshot = map.snapshot();
        assert!(!Arc::ptr_eq(&hashed_snapshot, &restored_snapshot));

        // Same OID and provenance and owning authority: no change.
        map.refresh([LivePathEntry::immutable_revision(file.clone(), oid)]);
        assert!(Arc::ptr_eq(&restored_snapshot, &map.snapshot()));

        // Same OID and provenance, different owning authority: a change.
        #[cfg(unix)]
        {
            let alias = temp.path().join("alias");
            std::os::unix::fs::symlink(temp.path(), &alias).unwrap();
            let owning = ProjectFile::new(&alias, "a.rs");
            map.refresh([LivePathEntry::filesystem_hashed(file.clone(), oid)]);
            let before = map.snapshot();
            map.refresh([
                LivePathEntry::filesystem_hashed(file.clone(), oid).with_owning_file(&owning)
            ]);
            assert!(
                !Arc::ptr_eq(&before, &map.snapshot()),
                "a same-OID authority transition must change the generation"
            );
        }
    }

    #[test]
    #[hardwon("#14723: a disk-only retirement withdrew overlay and revision identities")]
    fn refresh_and_retire_disk_preserves_non_disk_provenance() {
        let temp = tempfile::TempDir::new().unwrap();
        std::fs::write(temp.path().join("disk.rs"), "fn disk() {}\n").unwrap();
        let disk = project_file(temp.path(), "disk.rs");
        let buffer = project_file(temp.path(), "buffer.rs");
        let revision = project_file(temp.path(), "revision.rs");
        let oid = Oid::hash_object(ObjectType::Blob, b"fn disk() {}\n").unwrap();

        let map = LivePathMap::default();
        map.refresh([
            LivePathEntry::filesystem(disk.clone(), oid),
            LivePathEntry::overlay(buffer.clone(), oid),
            LivePathEntry::immutable_revision(revision.clone(), oid),
        ]);
        // A disk refusal retires only the disk-backed binding; overlay and
        // immutable-revision identities are independently authorized.
        map.refresh_and_retire_disk([], [disk.clone(), buffer.clone(), revision.clone()]);
        let snapshot = map.snapshot();
        assert_eq!(snapshot.oid_for_path(&disk), None);
        assert_eq!(snapshot.oid_for_path(&buffer), Some(oid));
        assert_eq!(snapshot.oid_for_path(&revision), Some(oid));

        // A positive disk entry that fails its contained stat retires itself.
        let missing = project_file(temp.path(), "missing.rs");
        map.refresh_and_retire_disk([LivePathEntry::filesystem(missing.clone(), oid)], []);
        assert_eq!(map.snapshot().oid_for_path(&missing), None);

        // The unconditional arm withdraws a closed overlay under the same
        // lock, while the revision identity stays.
        map.refresh_and_retire([], [], [buffer.clone()]);
        let snapshot = map.snapshot();
        assert_eq!(snapshot.oid_for_path(&buffer), None);
        assert_eq!(snapshot.oid_for_path(&revision), Some(oid));

        // A refreshed file is never retired by either arm.
        map.refresh_and_retire(
            [LivePathEntry::immutable_revision(revision.clone(), oid)],
            [revision.clone()],
            [revision.clone()],
        );
        assert_eq!(map.snapshot().oid_for_path(&revision), Some(oid));
    }
}

/// `LivePathMap` against a small reference model.
///
/// The model is a plain map from file to (blob, overlay provenance) plus a map
/// from file to its additional storage-language mounts. It has no generation
/// counter and no memoized snapshot, so a missed generation bump, a mount that
/// outlives its path, or a dropped removal step in the real map shows up as a
/// difference from the model. A snapshot is taken after every operation, which
/// is what makes a stale memoized snapshot observable.
#[cfg(test)]
mod live_path_map_properties {
    use super::*;
    use git2::ObjectType;
    use proptest::prelude::*;

    /// Files 0..3 exist on disk; file 3 never does.
    const FILES: usize = 4;
    const MISSING_FILE: usize = 3;
    const OIDS: usize = 3;
    const LANGS: [&str; 2] = ["mount-a", "mount-b"];
    const PRIMARY_LANG: &str = "primary";

    #[derive(Clone, Copy, Debug)]
    enum Kind {
        Filesystem,
        FilesystemHashed,
        Overlay,
    }

    #[derive(Clone, Debug)]
    enum Op {
        Refresh(Vec<(usize, usize, Kind)>),
        ReplaceAll(Vec<(usize, usize, Kind)>),
        Remove(Vec<usize>),
        ReplaceMounts(usize, Vec<usize>),
        Fork,
        ForkFromSnapshot,
    }

    fn kind() -> impl Strategy<Value = Kind> {
        prop_oneof![
            Just(Kind::Filesystem),
            Just(Kind::FilesystemHashed),
            Just(Kind::Overlay)
        ]
    }

    fn entries() -> impl Strategy<Value = Vec<(usize, usize, Kind)>> {
        prop::collection::vec((0..FILES, 0..OIDS, kind()), 0..5)
    }

    fn op() -> impl Strategy<Value = Op> {
        prop_oneof![
            4 => entries().prop_map(Op::Refresh),
            2 => entries().prop_map(Op::ReplaceAll),
            3 => prop::collection::vec(0..FILES, 0..3).prop_map(Op::Remove),
            3 => (0..LANGS.len(), prop::collection::vec(0..FILES, 0..4))
                .prop_map(|(lang, files)| Op::ReplaceMounts(lang, files)),
            1 => Just(Op::Fork),
            1 => Just(Op::ForkFromSnapshot),
        ]
    }

    #[derive(Default)]
    struct Model {
        paths: std::collections::BTreeMap<usize, (usize, bool)>,
        mounts: std::collections::BTreeMap<usize, BTreeSet<usize>>,
    }

    impl Model {
        /// The state a refreshed entry has, or `None` when the map must drop
        /// the path: a stat-checked filesystem identity for a missing file.
        fn state(trust: bool, file: usize, oid: usize, kind: Kind) -> Option<(usize, bool)> {
            match kind {
                Kind::Filesystem if !trust && file == MISSING_FILE => None,
                Kind::Filesystem | Kind::FilesystemHashed => Some((oid, false)),
                Kind::Overlay => Some((oid, true)),
            }
        }

        fn apply(&mut self, trust: bool, op: &Op) {
            match op {
                Op::Refresh(entries) => {
                    for &(file, oid, kind) in entries {
                        match Self::state(trust, file, oid, kind) {
                            Some(state) => {
                                self.paths.insert(file, state);
                            }
                            None => {
                                self.paths.remove(&file);
                                self.mounts.remove(&file);
                            }
                        }
                    }
                }
                Op::ReplaceAll(entries) => {
                    self.paths = entries
                        .iter()
                        .filter_map(|&(file, oid, kind)| {
                            Self::state(trust, file, oid, kind).map(|state| (file, state))
                        })
                        .collect();
                    let paths = &self.paths;
                    self.mounts.retain(|file, _| paths.contains_key(file));
                }
                Op::Remove(files) => {
                    for file in files {
                        self.paths.remove(file);
                        self.mounts.remove(file);
                    }
                }
                Op::ReplaceMounts(lang, files) => {
                    for mounts in self.mounts.values_mut() {
                        mounts.remove(lang);
                    }
                    self.mounts.retain(|_, mounts| !mounts.is_empty());
                    for file in files {
                        if self.paths.contains_key(file) {
                            self.mounts.entry(*file).or_default().insert(*lang);
                        }
                    }
                }
                Op::Fork | Op::ForkFromSnapshot => {}
            }
        }
    }

    fn live_entry(file: ProjectFile, oid: Oid, kind: Kind) -> LivePathEntry {
        match kind {
            Kind::Filesystem => LivePathEntry::filesystem(file, oid),
            Kind::FilesystemHashed => LivePathEntry::filesystem_hashed(file, oid),
            Kind::Overlay => LivePathEntry::overlay(file, oid),
        }
    }

    fn check(map: &LivePathMap, model: &Model, files: &[ProjectFile], oids: &[Oid], step: usize) {
        let snapshot = map.snapshot();
        let expected_files = model
            .paths
            .keys()
            .map(|&file| files[file].clone())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            map.files().into_iter().collect::<BTreeSet<_>>(),
            expected_files,
            "step {step}: files"
        );
        assert_eq!(
            snapshot.oids().collect::<BTreeSet<_>>(),
            model
                .paths
                .values()
                .map(|&(oid, _)| oids[oid])
                .collect::<BTreeSet<_>>(),
            "step {step}: live oids"
        );
        let expected_overlays = model
            .paths
            .iter()
            .filter(|(_, (_, overlay))| *overlay)
            .map(|(&file, _)| files[file].clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        assert_eq!(
            snapshot.overlay_files(),
            expected_overlays.as_slice(),
            "step {step}: overlay files"
        );
        for (index, file) in files.iter().enumerate() {
            assert_eq!(
                snapshot.oid_for_path(file),
                model.paths.get(&index).map(|&(oid, _)| oids[oid]),
                "step {step}: oid of file {index}"
            );
            for (lang_index, lang) in LANGS.iter().enumerate() {
                let expected = model
                    .mounts
                    .get(&index)
                    .is_some_and(|mounts| mounts.contains(&lang_index));
                assert_eq!(
                    snapshot.is_mounted_under(file, PRIMARY_LANG, lang),
                    expected,
                    "step {step}: file {index} mounted under {lang}"
                );
            }
        }
        for (oid_index, oid) in oids.iter().enumerate() {
            let mut actual = snapshot.paths_for_oid(*oid).to_vec();
            actual.sort();
            let expected = model
                .paths
                .iter()
                .filter(|(_, (oid, _))| *oid == oid_index)
                .map(|(&file, _)| files[file].clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            assert_eq!(actual, expected, "step {step}: paths of oid {oid_index}");
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]
        #[test]
        fn live_path_map_matches_reference_model(
            trust in any::<bool>(),
            ops in prop::collection::vec(op(), 1..24),
        ) {
            let temp = tempfile::TempDir::new().unwrap();
            let root = temp.path().canonicalize().unwrap();
            let files = (0..FILES)
                .map(|index| {
                    let rel = format!("f{index}.rs");
                    if index != MISSING_FILE {
                        std::fs::write(root.join(&rel), format!("fn f{index}() {{}}\n")).unwrap();
                    }
                    ProjectFile::new(root.clone(), PathBuf::from(rel))
                })
                .collect::<Vec<_>>();
            let oids = (0..OIDS)
                .map(|index| {
                    Oid::hash_object(ObjectType::Blob, format!("blob {index}").as_bytes()).unwrap()
                })
                .collect::<Vec<_>>();
            let mut map = if trust {
                LivePathMap::trust_filesystem_generation()
            } else {
                LivePathMap::default()
            };
            let mut model = Model::default();
            for (step, op) in ops.iter().enumerate() {
                let entries = |entries: &[(usize, usize, Kind)]| {
                    entries
                        .iter()
                        .map(|&(file, oid, kind)| live_entry(files[file].clone(), oids[oid], kind))
                        .collect::<Vec<_>>()
                };
                match op {
                    Op::Refresh(list) => map.refresh(entries(list)),
                    Op::ReplaceAll(list) => map.replace_all(entries(list)),
                    Op::Remove(list) => map.remove(list.iter().map(|&file| files[file].clone())),
                    Op::ReplaceMounts(lang, list) => map.replace_additional_mounts(
                        LANGS[*lang],
                        list.iter().map(|&file| files[file].clone()),
                    ),
                    Op::Fork => map = map.fork(),
                    Op::ForkFromSnapshot => map = map.fork_from_snapshot(map.snapshot()),
                }
                model.apply(trust, op);
                check(&map, &model, &files, &oids, step);
            }
        }
    }
}
