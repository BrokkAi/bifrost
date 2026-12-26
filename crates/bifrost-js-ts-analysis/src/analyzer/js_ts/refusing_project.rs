//! Test fake: a disk project whose selected view, once armed, refuses to read
//! chosen files or serves other text for them. Listings and every other read
//! delegate to the disk project, so an analyzer indexes the files while the
//! view still reads them and then sees the view change under it.

use brokk_bifrost_core::analyzer::project::{
    Project, ProjectSourceSnapshot, ProjectViewStamp, SharedWorkspaceFileListing, TestProject,
};
use brokk_bifrost_core::analyzer::{Language, ProjectFile};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub(crate) struct RefusingReadProject {
    delegate: TestProject,
    refused: BTreeSet<PathBuf>,
    /// Text served instead of the indexed bytes, by workspace-relative path.
    substituted: Mutex<BTreeMap<PathBuf, String>>,
    armed: AtomicBool,
}

impl RefusingReadProject {
    /// `refused` names workspace-relative paths whose reads fail once armed.
    pub(crate) fn new(delegate: TestProject, refused: &[&str]) -> Arc<Self> {
        Arc::new(Self {
            delegate,
            refused: refused.iter().map(PathBuf::from).collect(),
            substituted: Mutex::new(BTreeMap::new()),
            armed: AtomicBool::new(false),
        })
    }

    pub(crate) fn arm(&self, armed: bool) {
        self.armed.store(armed, Ordering::SeqCst);
    }

    /// Once armed, serve `text` for `path` instead of its indexed bytes.
    pub(crate) fn substitute(&self, path: &str, text: &str) {
        self.substituted
            .lock()
            .expect("substitution map")
            .insert(PathBuf::from(path), text.to_string());
    }

    fn check(&self, file: &ProjectFile) -> io::Result<()> {
        if self.armed.load(Ordering::SeqCst) && self.refused.contains(file.rel_path()) {
            return Err(io::Error::other("the selected view refused this source"));
        }
        Ok(())
    }

    fn substitute_for(&self, file: &ProjectFile) -> Option<String> {
        if !self.armed.load(Ordering::SeqCst) {
            return None;
        }
        self.substituted
            .lock()
            .expect("substitution map")
            .get(file.rel_path())
            .cloned()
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
        if let Some(text) = self.substitute_for(file) {
            return Ok(text);
        }
        self.delegate.read_source(file)
    }
    fn read_source_snapshot(&self, file: &ProjectFile) -> io::Result<ProjectSourceSnapshot> {
        self.check(file)?;
        if let Some(text) = self.substitute_for(file) {
            return Ok(ProjectSourceSnapshot::disk(text));
        }
        self.delegate.read_source_snapshot(file)
    }
}

/// Write `files` under a fresh root and build a TypeScript analyzer over a
/// [`RefusingReadProject`], unarmed so that it indexes every file.
pub(crate) fn refusing_typescript_project(
    files: &[(&str, &str)],
    refused: &[&str],
) -> (
    tempfile::TempDir,
    Arc<RefusingReadProject>,
    crate::TypescriptAnalyzer,
) {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical temp dir");
    for (path, source) in files {
        ProjectFile::new(root.clone(), *path)
            .write(*source)
            .expect("write source");
    }
    let project = RefusingReadProject::new(TestProject::new(root, Language::TypeScript), refused);
    let analyzer = crate::TypescriptAnalyzer::new(Arc::clone(&project) as Arc<dyn Project>);
    (temp, project, analyzer)
}
