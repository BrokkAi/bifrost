//! A request-owned view of the workspace inputs used by JVM dependency discovery.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::analyzer::project::{Project, ProjectSourceSnapshot};

#[cfg(test)]
use super::dependency_discovery::DiscoveryInputs;

use super::dependency_discovery::{
    LiveDiscoveryInputs, MAX_BUILD_METADATA_BYTES, is_discovery_manifest,
};

#[derive(Debug)]
pub(crate) struct SelectedInputs {
    files: Arc<BTreeSet<ProjectFile>>,
    file_set_digest: [u8; 32],
    omissions: Arc<Vec<brokk_bifrost_core::analyzer::project::WorkspaceFileOmission>>,
    manifests: BTreeMap<PathBuf, ManifestCapture>,
    /// The first manifest the listing names that the disk could not give: gone,
    /// replaced by a directory or a link that leaves the workspace, or
    /// unreadable. Only a listing from an earlier `update_paths` can name a
    /// file that is gone, so a retained listing treats this as membership drift.
    unreadable_listed_manifest: Option<PathBuf>,
    /// What a retained listing cannot say about the disk of the capture, taken
    /// at capture and compared again at validation: see [`RetainedChecks`].
    retained_checks: Option<RetainedChecks>,
}

/// The classifications a retained listing needs fresh from the disk. A walk
/// makes them as it lists; a listing from an earlier `update_paths` does not,
/// so the capture takes them and validation takes them again. A difference
/// is membership drift that only `update_paths` can clear.
#[derive(Debug)]
struct RetainedChecks {
    /// The manifests the symlink classification covers: those readable at
    /// capture, before any is excluded from the selection.
    covered: Vec<PathBuf>,
    /// Each manifest, and each directory above one, that is now a symbolic
    /// link, as the omission a walk would report for it.
    symlinks: Vec<brokk_bifrost_core::analyzer::project::WorkspaceFileOmission>,
    /// Local parent poms on disk that the listing lacks.
    unlisted_parents: Vec<PathBuf>,
}

impl RetainedChecks {
    fn same_as(&self, other: &Self) -> bool {
        same_omissions(&self.symlinks, &other.symlinks)
            && self.unlisted_parents == other.unlisted_parents
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::analyzer::project::{FilesystemProject, WorkspaceFileListingCache};
    #[cfg(unix)]
    use brokk_bifrost_test_macros::hardwon;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20912: omission validation must compare all evidence and preserve duplicate rows"
    )]
    fn omission_comparison_preserves_complete_evidence() {
        use brokk_bifrost_core::analyzer::project::{
            BoundedConfigurationEntry, BoundedListingResolver, BoundedTreeOmission,
            ConfigurationListingError, ListingUnknown, WorkspaceFileOmission,
            WorkspaceFileOmissionReason,
        };
        struct Resolver;
        impl BoundedListingResolver for Resolver {
            fn any_omitted_configuration_file(
                &self,
                _keep: &dyn Fn(&str, BoundedConfigurationEntry) -> bool,
                _may_hide_below: &dyn Fn(&str) -> bool,
                _cancellation: &brokk_bifrost_core::CancellationToken,
            ) -> Result<bool, ConfigurationListingError> {
                unimplemented!()
            }
            fn any_omitted_named_entry(
                &self,
                _: &[&str],
                _: &[&str],
                _: &brokk_bifrost_core::CancellationToken,
            ) -> Result<bool, brokk_bifrost_core::analyzer::project::ConfigurationListingError>
            {
                Err(ListingUnknown {
                    reason: "test resolver has no named-entry census".into(),
                }
                .into())
            }
            fn dirs_with_omitted_direct_files(
                &self,
                _: &[&str],
                _: &dyn Fn(&str) -> bool,
                _: &brokk_bifrost_core::CancellationToken,
            ) -> Result<Vec<String>, brokk_bifrost_core::analyzer::project::ConfigurationListingError>
            {
                Err(ListingUnknown {
                    reason: "test resolver has no direct-entry census".into(),
                }
                .into())
            }
            fn omitted_files(&self, _files: &[&str]) -> Result<Vec<String>, ListingUnknown> {
                unimplemented!()
            }
            fn dirs_with_omissions(&self, _dirs: &[&str]) -> Result<Vec<String>, ListingUnknown> {
                unimplemented!()
            }
            fn changed_paths(
                &self,
                _other: &dyn BoundedListingResolver,
            ) -> Result<Vec<String>, ListingUnknown> {
                unimplemented!()
            }
        }
        let base = WorkspaceFileOmission {
            path: "link".into(),
            reason: WorkspaceFileOmissionReason::SymlinkToDirectory,
            link_target: Some("docs".into()),
            directory_entries: None,
            bounded: None,
        };
        let mut target = base.clone();
        target.link_target = Some("other".into());
        let mut empty = base.clone();
        empty.directory_entries = Some(Arc::from([]));
        let mut entry = base.clone();
        entry.directory_entries = Some(Arc::from([PathBuf::from("a")]));
        let mut bounded = base.clone();
        bounded.bounded = Some(Arc::new(BoundedTreeOmission::new(
            git2::Oid::zero(),
            Vec::<String>::new(),
        )));
        let mut other_bounded = base.clone();
        other_bounded.bounded = Some(Arc::new(BoundedTreeOmission::new(
            git2::Oid::zero(),
            vec!["different".to_owned()],
        )));
        let mut resolved = base.clone();
        resolved.bounded = Some(Arc::new(
            BoundedTreeOmission::new(git2::Oid::zero(), Vec::<String>::new())
                .with_resolver(Arc::new(Resolver)),
        ));
        let row = std::slice::from_ref(&base);
        assert!(!same_omissions(&[base.clone(), base.clone()], row));
        for different in [&target, &empty, &entry, &bounded, &resolved] {
            assert!(!same_omissions(row, std::slice::from_ref(different)));
        }
        assert!(!same_omissions(
            std::slice::from_ref(&empty),
            std::slice::from_ref(&entry)
        ));
        assert!(!same_omissions(
            std::slice::from_ref(&bounded),
            std::slice::from_ref(&resolved)
        ));
        assert!(!same_omissions(
            std::slice::from_ref(&bounded),
            std::slice::from_ref(&other_bounded)
        ));
        assert!(same_omissions(
            &[bounded.clone(), resolved.clone()],
            &[resolved, bounded]
        ));
    }

    fn setup() -> (TempDir, Arc<FilesystemProject>) {
        let temp = TempDir::new().unwrap();
        fs::write(temp.path().join("pom.xml"), "valid").unwrap();
        let root = temp.path().canonicalize().unwrap();
        let listing = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = Arc::new(FilesystemProject::with_cached_listing(root, listing).unwrap());
        (temp, project)
    }

    /// The capture answers discovery's bounded read exactly as the live
    /// read does, at the bound and past it, for text that decodes lossily
    /// and for binary content, and retains nothing past the bound.
    #[test]
    fn captured_bounded_sources_match_live_reads() {
        let (temp, project) = setup();
        let at_bound = vec![b'a'; MAX_BUILD_METADATA_BYTES];
        let past_bound = vec![b'a'; MAX_BUILD_METADATA_BYTES + 1];
        for (name, bytes) in [
            ("nested/pom.xml", b"small".as_slice()),
            ("build.sbt", b"scalaVersion := \"2.13.16\"".as_slice()),
            ("scala.sbt", b"scalaVersion := \"2.13.16\"".as_slice()),
            ("bound/pom.xml", at_bound.as_slice()),
            ("oversized/pom.xml", past_bound.as_slice()),
            ("invalid/pom.xml", b"\xffbad".as_slice()),
            ("binary/pom.xml", b"bin\0ary".as_slice()),
            ("buildSrc/build/libs/plugin.jar", past_bound.as_slice()),
        ] {
            let path = temp.path().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        }
        // Explicit invalidation makes the new files visible to the capture.
        project.invalidate_cached_file_listing();
        let selected = capture(project.as_ref()).unwrap();
        for name in [
            "nested/pom.xml",
            "build.sbt",
            "scala.sbt",
            "bound/pom.xml",
            "oversized/pom.xml",
            "invalid/pom.xml",
            "binary/pom.xml",
        ] {
            let file = ProjectFile::new(project.root().to_path_buf(), name);
            assert_eq!(
                selected.bounded_source(&file, MAX_BUILD_METADATA_BYTES),
                project
                    .read_source_limited(&file, MAX_BUILD_METADATA_BYTES)
                    .ok()
                    .flatten(),
                "{name}"
            );
        }
        assert!(
            !selected
                .manifests
                .contains_key(std::path::Path::new("buildSrc/build/libs/plugin.jar"))
        );
        assert!(selected.validate(project.as_ref()).is_ok());
        // Changed manifest bytes are captured from the project's live read,
        // not from the initial listing snapshot.
        fs::write(temp.path().join("pom.xml"), "changed").unwrap();
        let selected = capture(project.as_ref()).unwrap();
        let file = ProjectFile::new(project.root().to_path_buf(), "pom.xml");
        assert_eq!(
            selected.bounded_source(&file, MAX_BUILD_METADATA_BYTES),
            project
                .read_source_limited(&file, MAX_BUILD_METADATA_BYTES)
                .unwrap()
        );
    }

    #[test]
    fn cached_listing_misses_new_nested_manifest() {
        let (temp, project) = setup();
        let selected = capture(project.as_ref()).unwrap();
        let nested = temp.path().join("module/pom.xml");
        fs::create_dir_all(nested.parent().unwrap()).unwrap();
        fs::write(nested, "new").unwrap();
        assert!(matches!(
            selected.validate(project.as_ref()),
            Err(CaptureDrift::FileSet(_))
        ));
    }

    #[test]
    fn validation_distinguishes_listing_manifest_and_absence_drift() {
        let (temp, project) = setup();
        let selected = capture(project.as_ref()).unwrap();
        fs::write(temp.path().join("pom.xml"), "other").unwrap();
        assert!(
            matches!(selected.validate(project.as_ref()), Err(CaptureDrift::Manifest(path)) if path == std::path::Path::new("pom.xml"))
        );

        fs::write(temp.path().join("pom.xml"), "valid").unwrap();
        fs::write(temp.path().join("unlisted.txt"), "x").unwrap();
        assert!(matches!(
            selected.validate(project.as_ref()),
            Err(CaptureDrift::FileSet(path)) if path == std::path::Path::new(".")
        ));

        fs::remove_file(temp.path().join("unlisted.txt")).unwrap();
        fs::write(temp.path().join("settings.xml"), "x").unwrap();
        assert!(
            matches!(selected.validate(project.as_ref()), Err(CaptureDrift::Absence(path)) if path == std::path::Path::new("settings.xml"))
        );
    }

    /// A symlink is an omission, not a listed file. Capture stores walk 1's
    /// omissions; validation must see the link that appears afterwards.
    #[cfg(unix)]
    #[test]
    #[hardwon("#16262: validate_scope compared walk 1's omissions with themselves")]
    fn validation_reports_symlink_omission_drift() {
        let (temp, project) = setup();
        let selected = capture(project.as_ref()).unwrap();
        assert!(selected.validate(project.as_ref()).is_ok());
        std::os::unix::fs::symlink("pom.xml", temp.path().join("linked.xml")).unwrap();
        assert!(
            matches!(
                selected.validate(project.as_ref()),
                Err(CaptureDrift::FileSet(path)) if path == std::path::Path::new(".")
            ),
            "a symlink created after capture must change the omissions"
        );
    }
}

/// One manifest as discovery's bounded read sees it.
#[derive(Debug)]
pub(crate) enum ManifestCapture {
    Present(ProjectSourceSnapshot),
    /// Oversized, binary or unreadable: discovery's bounded read answers
    /// nothing for it, and the selection records it as a partial manifest.
    Unread,
    /// A deterministic bounded/content rejection, rather than an I/O failure.
    BoundedOut,
    Absent,
}

/// Discovery reads a manifest through the same bounded read and treats an
/// oversized or unreadable one as unread, so a read error is that answer
/// rather than a capture failure. Only the bounded bytes are retained.
fn read_manifest(project: &dyn Project, file: &ProjectFile) -> ManifestCapture {
    use brokk_bifrost_analysis::analyzer::store::workspace_inputs::metadata_project;
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
    let provider = metadata_project(project, file.rel_path());
    let (admitted, kind) = provider.lookup_literal(file.rel_path());
    let Some(admitted) = admitted.filter(|_| kind == WorkspacePathKind::File) else {
        return ManifestCapture::Unread;
    };
    match provider.read_source_snapshot_limited(&admitted, MAX_BUILD_METADATA_BYTES) {
        Ok(Some(snapshot)) => ManifestCapture::Present(snapshot),
        Ok(None) => ManifestCapture::BoundedOut,
        Err(error)
            if error.get_ref().is_some_and(|cause| {
                cause.is::<brokk_bifrost_core::analyzer::project::BinarySourceRejection>()
            }) =>
        {
            ManifestCapture::BoundedOut
        }
        Err(_) => ManifestCapture::Unread,
    }
}

#[derive(Debug)]
pub(crate) enum CaptureDrift {
    FileSet(PathBuf),
    Manifest(PathBuf),
    Absence(PathBuf),
    /// A retained listing's classifications no longer hold (see
    /// [`RetainedChecks`]); only `update_paths` refreshes the listing.
    Membership(PathBuf),
    Read(PathBuf, io::Error),
}

fn digest(files: &BTreeSet<ProjectFile>) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"bifrost-jvm-selected-file-set:v1");
    hash.sequence("files", &files.iter().collect::<Vec<_>>(), |hash, file| {
        hash.field(
            "path",
            brokk_bifrost_core::path_utils::rel_path_string(file).as_bytes(),
        );
    });
    hash.finish()
}

/// Compare every omission occurrence, including whether bounded evidence has a resolver.
fn same_omissions(
    left: &[brokk_bifrost_core::analyzer::project::WorkspaceFileOmission],
    right: &[brokk_bifrost_core::analyzer::project::WorkspaceFileOmission],
) -> bool {
    if left.len() != right.len() {
        return false;
    }
    if left.is_empty() {
        return true;
    }
    fn keys(
        rows: &[brokk_bifrost_core::analyzer::project::WorkspaceFileOmission],
    ) -> Vec<(
        &brokk_bifrost_core::analyzer::project::WorkspaceFileOmission,
        Option<bool>,
    )> {
        let mut rows = rows
            .iter()
            .map(|row| {
                (
                    row,
                    row.bounded
                        .as_ref()
                        .map(|bounded| bounded.resolver().is_some()),
                )
            })
            .collect::<Vec<_>>();
        rows.sort_unstable();
        rows
    }
    keys(left) == keys(right)
}

#[cfg(test)]
fn capture(project: &dyn Project) -> io::Result<SelectedInputs> {
    let scope = super::dependency_discovery::manifest_scope(project, &Default::default());
    Ok(capture_listing(&scope, scope.files_with_omissions()?))
}

/// Capture the listing and the bytes of every manifest discovery reads.
/// Other dependency inputs, such as `buildSrc` sources, are fenced by the
/// listing only: metadata discovery never reads them, and the build tools
/// that do read them from disk themselves, which keeps tool modes
/// uncertified.
pub(crate) fn capture_listing(
    scope: &LiveDiscoveryInputs<'_>,
    listing: brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing,
) -> SelectedInputs {
    scope.capture_boundary(|| {
        let project = scope.project;
        let (files, omissions, _) = listing.into_parts();
        let mut manifests = BTreeMap::new();
        let mut unreadable_listed_manifest = None;
        for file in files.iter().filter(|file| is_discovery_manifest(file)) {
            let capture = read_manifest(project, file);
            if matches!(capture, ManifestCapture::Unread) && unreadable_listed_manifest.is_none() {
                unreadable_listed_manifest = Some(file.rel_path().to_path_buf());
            }
            manifests.insert(file.rel_path().to_path_buf(), capture);
        }
        for path in [
            "pom.xml",
            "settings.xml",
            "build.gradle",
            "build.gradle.kts",
            "settings.gradle",
            "settings.gradle.kts",
            "gradle.properties",
            "gradle.lockfile",
            "gradle/libs.versions.toml",
            "gradle/wrapper/gradle-wrapper.properties",
            ".mvn/maven.config",
            ".mvn/jvm.config",
            ".mvn/extensions.xml",
            ".mvn/wrapper/maven-wrapper.properties",
        ] {
            let path = PathBuf::from(path);
            if !files.contains(&ProjectFile::new(
                project.root().to_path_buf(),
                path.clone(),
            )) {
                use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
                let provider =
                    brokk_bifrost_analysis::analyzer::store::workspace_inputs::metadata_project(
                        project, &path,
                    );
                let (file, kind) = provider.lookup_literal(&path);
                let capture = match (file, kind) {
                    (Some(file), WorkspacePathKind::File) => read_manifest(project, &file),
                    (None, WorkspacePathKind::Absent) => ManifestCapture::Absent,
                    _ => ManifestCapture::Unread,
                };
                manifests.insert(path, capture);
            }
        }
        SelectedInputs {
            file_set_digest: digest(&files),
            omissions,
            files,
            manifests,
            unreadable_listed_manifest,
            retained_checks: None,
        }
    })
}

/// For each manifest path, the omission a walk reports for it when it, or a
/// directory above it, is a symbolic link (the outermost link is reported) or
/// cannot be classified, and the manifests so classified, which a walk does not
/// list. Each component is an lstat beneath the workspace root, never followed.
fn classify_manifest_paths(
    project: &dyn Project,
    paths: &[PathBuf],
) -> (
    Vec<brokk_bifrost_core::analyzer::project::WorkspaceFileOmission>,
    BTreeSet<PathBuf>,
) {
    use brokk_bifrost_core::analyzer::project::{
        WorkspaceFileOmission, WorkspaceFileOmissionReason,
    };
    let mut classified = BTreeMap::<PathBuf, Option<WorkspaceFileOmissionReason>>::new();
    let mut excluded = BTreeSet::new();
    for path in paths {
        // Root first: a link above the manifest hides it from a walk.
        let mut prefix = PathBuf::new();
        let components = path.components().collect::<Vec<_>>();
        for (index, component) in components.iter().enumerate() {
            prefix.push(component);
            let last = index + 1 == components.len();
            let reason = classified.entry(prefix.clone()).or_insert_with(|| {
                match project.entry_is_symlink(&prefix) {
                    Ok(true) if last => Some(WorkspaceFileOmissionReason::Symlink),
                    Ok(true) => Some(WorkspaceFileOmissionReason::SymlinkToDirectory),
                    Ok(false) => None,
                    Err(_) => Some(WorkspaceFileOmissionReason::Unknown),
                }
            });
            if reason.is_some() {
                excluded.insert(path.clone());
                break;
            }
        }
    }
    let omissions = classified
        .into_iter()
        .filter_map(|(path, reason)| {
            Some(WorkspaceFileOmission {
                directory_entries: None,
                link_target: None,
                path,
                reason: reason?,
                bounded: None,
            })
        })
        .collect();
    (omissions, excluded)
}

impl super::dependency_discovery::DiscoveryInputs for SelectedInputs {
    fn files(&self) -> io::Result<Arc<BTreeSet<ProjectFile>>> {
        self.files()
    }

    fn files_with_omissions(
        &self,
    ) -> io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing> {
        let omissions = if let Some(checks) = &self.retained_checks {
            let mut omissions = (*self.omissions).clone();
            omissions.extend(checks.symlinks.iter().cloned());
            Arc::new(omissions)
        } else {
            Arc::clone(&self.omissions)
        };
        Ok(
            brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing::new(
                Arc::clone(&self.files),
                omissions,
            ),
        )
    }

    fn bounded_source(&self, file: &ProjectFile, max_bytes: usize) -> Option<String> {
        self.bounded_source(file, max_bytes)
    }
}

impl SelectedInputs {
    pub(crate) fn files(&self) -> io::Result<Arc<BTreeSet<ProjectFile>>> {
        Ok(Arc::clone(&self.files))
    }

    pub(crate) fn bounded_source(&self, file: &ProjectFile, max_bytes: usize) -> Option<String> {
        assert_eq!(
            max_bytes, MAX_BUILD_METADATA_BYTES,
            "the capture holds manifests read at discovery's bound"
        );
        debug_assert!(is_discovery_manifest(file));
        let captured = self.manifests.get(file.rel_path());
        debug_assert!(
            captured.is_some(),
            "discovery read outside captured manifests"
        );
        match captured? {
            ManifestCapture::Present(snapshot) => Some(snapshot.source().to_owned()),
            ManifestCapture::Unread | ManifestCapture::BoundedOut | ManifestCapture::Absent => None,
        }
    }

    /// The first manifest the captured listing names that was unreadable at
    /// capture; see [`SelectedInputs::unreadable_listed_manifest`].
    pub(crate) fn unreadable_listed_manifest(&self) -> Option<&std::path::Path> {
        self.unreadable_listed_manifest.as_deref()
    }

    /// Take, for a retained listing, the classifications a walk would have
    /// made (see [`RetainedChecks`]), so validation can compare them. A
    /// manifest that is now a link, or lies under one, or that this view cannot
    /// classify, is removed from the captured files and manifests exactly as a
    /// walk would not list it, so the selection never resolves dependencies
    /// from it (a link may name another pom). Its omission stays recorded, so
    /// the selection is incomplete. An unclassifiable entry is excluded and
    /// reported as an `Unknown` omission, as a walk reports an entry it cannot
    /// read: it is not listed and could hide a manifest.
    pub(crate) fn record_retained_checks(&mut self, project: &dyn Project) {
        let covered = self
            .manifests
            .iter()
            .filter(|(_, capture)| matches!(capture, ManifestCapture::Present(_)))
            .map(|(path, _)| path.clone())
            .collect::<Vec<_>>();
        let (symlinks, excluded) = classify_manifest_paths(project, &covered);
        if !excluded.is_empty() {
            let mut files = (*self.files).clone();
            for path in &excluded {
                files.remove(&ProjectFile::new(
                    project.root().to_path_buf(),
                    path.clone(),
                ));
                self.manifests.remove(path);
            }
            self.files = Arc::new(files);
        }
        self.retained_checks = Some(RetainedChecks {
            covered,
            symlinks,
            unlisted_parents: self.unlisted_local_parent_poms(project),
        });
    }

    /// The omissions the capture's retained checks found, which could hide a
    /// manifest, and the unlisted local parents: paths that make the selection
    /// incomplete. Empty when the capture took no retained checks.
    pub(crate) fn retained_check_paths(&self) -> Vec<PathBuf> {
        let Some(checks) = &self.retained_checks else {
            return Vec::new();
        };
        checks
            .symlinks
            .iter()
            .filter(|omission| super::dependency_discovery::omission_could_hide_manifest(omission))
            .map(|omission| omission.path.clone())
            .chain(checks.unlisted_parents.iter().cloned())
            .collect()
    }

    fn retained_checks_now(&self, project: &dyn Project, taken: &RetainedChecks) -> RetainedChecks {
        RetainedChecks {
            covered: taken.covered.clone(),
            symlinks: classify_manifest_paths(project, &taken.covered).0,
            unlisted_parents: self.unlisted_local_parent_poms(project),
        }
    }

    /// The local parent poms that the captured poms name through their
    /// `<relativePath>`, that are a file on disk but absent from the captured
    /// listing. The listing came from an earlier `update_paths`, so such a
    /// parent was created since: the selection read the child without the
    /// parent's properties and managed versions.
    fn unlisted_local_parent_poms(&self, project: &dyn Project) -> Vec<PathBuf> {
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        let sources = self
            .files
            .iter()
            .filter(|file| super::dependency_discovery::is_maven_pom(file))
            .filter_map(|file| {
                self.bounded_source(file, MAX_BUILD_METADATA_BYTES)
                    .map(|source| (file.rel_path().to_path_buf(), source))
            })
            .collect::<Vec<_>>();
        let inputs = sources
            .iter()
            .map(|(path, source)| super::dependency_evidence::Input {
                path,
                source,
                digest: None,
            })
            .collect::<Vec<_>>();
        let listed = |path: &std::path::Path| {
            self.files
                .contains(&ProjectFile::new(project.root().to_path_buf(), path))
        };
        let mut candidates = super::dependency_evidence::local_parent_pom_paths(&inputs);
        candidates.sort();
        candidates.dedup();
        candidates
            .into_iter()
            .filter(|path| !listed(path))
            .filter(|path| {
                let provider =
                    brokk_bifrost_analysis::analyzer::store::workspace_inputs::metadata_project(
                        project, path,
                    );
                provider.lookup_literal(path).1 == WorkspacePathKind::File
            })
            .collect()
    }

    pub(crate) fn validate_scope(
        &self,
        scope: &LiveDiscoveryInputs<'_>,
    ) -> Result<(), CaptureDrift> {
        scope.capture_boundary(|| {
            let project = scope.project;
            if let Some(taken) = &self.retained_checks {
                let now = self.retained_checks_now(project, taken);
                if !taken.same_as(&now) {
                    return Err(CaptureDrift::Membership(PathBuf::from(".")));
                }
            }
            // A retained listing is the capture's own pair, so a file set or
            // omission comparison would compare it with itself. Manifest
            // content and the absence of the probed names still come from the
            // disk, below.
            if !scope.reads_retained_listing() {
                let (current, omissions, _) = scope
                    .authoritative_listing()
                    .map_err(|error| CaptureDrift::Read(PathBuf::from("."), error))?
                    .into_parts();
                for (path, capture) in &self.manifests {
                    if matches!(capture, ManifestCapture::Absent)
                        && current.iter().any(|file| file.rel_path() == path)
                    {
                        return Err(CaptureDrift::Absence(path.clone()));
                    }
                }
                if digest(&current) != self.file_set_digest
                    || !same_omissions(&omissions, &self.omissions)
                {
                    return Err(CaptureDrift::FileSet(PathBuf::from(".")));
                }
            }
            for (path, capture) in &self.manifests {
                if matches!(capture, ManifestCapture::Absent) {
                    let provider =
                        brokk_bifrost_analysis::analyzer::store::workspace_inputs::metadata_project(
                            project, path,
                        );
                    if provider.lookup_literal(path).1
                        != brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::Absent
                    {
                        return Err(CaptureDrift::Absence(path.clone()));
                    }
                    continue;
                }
                let file = ProjectFile::new(project.root().to_path_buf(), path.clone());
                let unchanged = match (capture, read_manifest(project, &file)) {
                    (ManifestCapture::Present(captured), ManifestCapture::Present(current)) => {
                        captured.oid() == current.oid()
                    }
                    (ManifestCapture::BoundedOut, ManifestCapture::BoundedOut) => true,
                    // A retained listing's manifest that was gone at capture
                    // and still is: the capture refused it before selection
                    // when the selection reads manifests, so it reaches here
                    // only when none is read, and nothing depends on it.
                    (ManifestCapture::Unread, ManifestCapture::Unread) => {
                        scope.reads_retained_listing() && self.files.contains(&file)
                    }
                    _ => false,
                };
                if !unchanged {
                    return Err(CaptureDrift::Manifest(path.clone()));
                }
            }
            Ok(())
        })
    }

    #[cfg(test)]
    fn validate(&self, project: &dyn Project) -> Result<(), CaptureDrift> {
        self.validate_scope(&super::dependency_discovery::manifest_scope(
            project,
            &Default::default(),
        ))
    }
}
