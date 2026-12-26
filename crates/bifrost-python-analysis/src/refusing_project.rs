//! Test fake: a disk project whose selected view refuses to read chosen files
//! while armed. Listings and every other read delegate to the disk project, so
//! an analyzer can index the files before the view starts refusing them.

use brokk_bifrost_core::analyzer::project::{
    Project, ProjectSourceSnapshot, ProjectViewStamp, SharedWorkspaceFileListing, TestProject,
};
use brokk_bifrost_core::analyzer::{Language, ProjectFile};
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

pub(crate) struct RefusingReadProject {
    delegate: TestProject,
    refused: BTreeSet<PathBuf>,
    armed: AtomicBool,
    error: Mutex<fn(&Path) -> io::Error>,
    listing_fails: AtomicBool,
}

impl RefusingReadProject {
    /// `refused` names workspace-relative paths; reads of them fail once armed.
    pub(crate) fn new(delegate: TestProject, refused: &[&str]) -> Arc<Self> {
        Arc::new(Self {
            delegate,
            refused: refused.iter().map(PathBuf::from).collect(),
            armed: AtomicBool::new(false),
            error: Mutex::new(|_| io::Error::other("the selected view refused this source")),
            listing_fails: AtomicBool::new(false),
        })
    }

    /// Make the Python file listing fail while set.
    pub(crate) fn fail_listing(&self, fails: bool) {
        self.listing_fails.store(fails, Ordering::SeqCst);
    }

    /// The error a refused read fails with, from the refused workspace path.
    pub(crate) fn fail_with(&self, error: fn(&Path) -> io::Error) {
        *self.error.lock().expect("refusing project error poisoned") = error;
    }

    pub(crate) fn arm(&self, armed: bool) {
        self.armed.store(armed, Ordering::SeqCst);
    }

    fn check(&self, file: &ProjectFile) -> io::Result<()> {
        if self.armed.load(Ordering::SeqCst) && self.refused.contains(file.rel_path()) {
            return Err(self.error.lock().expect("refusing project error poisoned")(
                file.rel_path(),
            ));
        }
        Ok(())
    }
}

impl Project for RefusingReadProject {
    fn parent_lookup_policy(&self) -> brokk_bifrost_core::contained_read::ParentLookupPolicy {
        self.delegate.parent_lookup_policy()
    }

    fn project_read_slot(
        &self,
    ) -> Option<&brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot> {
        self.delegate.project_read_slot()
    }
    fn install_read_recorder(
        &self,
        capability: brokk_bifrost_core::analyzer::project_reads::ReadCapability,
    ) -> bool {
        self.delegate.install_read_recorder(capability)
    }
    fn invalidate_cached_file_listing(&self) {
        self.delegate.invalidate_cached_file_listing();
    }
    fn file_listing_stamp(&self) -> Option<Vec<ProjectViewStamp>> {
        self.delegate.file_listing_stamp()
    }
    fn root(&self) -> &Path {
        self.delegate.root()
    }
    fn ignore_rules_digest(&self) -> io::Result<[u8; 32]> {
        self.delegate.ignore_rules_digest()
    }
    fn analyzer_languages(&self) -> BTreeSet<Language> {
        self.delegate.analyzer_languages()
    }
    fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
        self.delegate.all_files()
    }
    fn all_files_with_omissions(&self) -> io::Result<SharedWorkspaceFileListing> {
        self.delegate.all_files_with_omissions()
    }
    fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
        if self.listing_fails.load(Ordering::SeqCst) {
            return Err(io::Error::other("the file listing failed"));
        }
        self.delegate.analyzable_files(language)
    }
    fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
        self.delegate.file_by_rel_path(rel_path)
    }
    fn workspace_file_listing_count(&self) -> usize {
        self.delegate.workspace_file_listing_count()
    }
    fn read_source(&self, file: &ProjectFile) -> io::Result<String> {
        self.check(file)?;
        self.delegate.read_source(file)
    }
    fn read_source_snapshot(&self, file: &ProjectFile) -> io::Result<ProjectSourceSnapshot> {
        self.check(file)?;
        self.delegate.read_source_snapshot(file)
    }
}

/// A Python workspace analyzer over a [`RefusingReadProject`], built while it
/// still reads every file. Arm the project to make the refused reads fail.
pub(crate) fn refusing_workspace(
    files: &[(&str, &str)],
    refused: &[&str],
) -> (
    crate::inline_project::BuiltInlineTestProject,
    Arc<RefusingReadProject>,
    brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
) {
    let mut builder = crate::inline_project::InlineTestProject::with_language(Language::Python);
    for (path, source) in files {
        builder = builder.file(*path, *source);
    }
    let fixture = builder.build();
    let project = RefusingReadProject::new(fixture.project().clone(), refused);
    let workspace = brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer::build_ephemeral_footgun(
        Arc::clone(&project) as Arc<dyn Project>,
        brokk_bifrost_analysis::test_support::no_host_jdk_config(),
    )
    .expect("ephemeral Python workspace builds");
    (fixture, project, workspace)
}
