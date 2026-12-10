pub(crate) mod ignore_inputs;
use super::project_reads::{
    PathObservation, ProjectReadReceipt, ProjectReadSlot, ReadCapability, WorkspacePathKind,
    listing_read, path_kind_for_error, publish_directory, publish_directory_kind, publish_file_set,
    publish_git_ignore_presence_only, publish_ignore_rules, publish_omission_evidence,
    publish_path_observation, publish_receipt, record_omission_certification,
    workspace_path_kind_for_root,
};
use crate::analyzer::common::{language_for_file, workspace_language_for_file};
use crate::analyzer::{Language, ProjectFile};
use crate::contained_read::{
    self, ChildComponentProbe, ContainedRoot, DirectoryIdentity, ParentLookupPolicy,
};
use crate::gitblob;
use crate::path_normalization::NormalizePath;
use git2::{ObjectType, Oid};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use ignore::{WalkBuilder, WalkState};
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use ignore_inputs::observe_next_preflight_for_tests;
pub use ignore_inputs::{IgnoreInputPreflight, InputReceiptUnavailable};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::SystemTime;

static NEXT_PROJECT_VIEW_ID: AtomicU64 = AtomicU64::new(1);

fn next_project_view_id() -> u64 {
    NEXT_PROJECT_VIEW_ID
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
        .expect("project view id space exhausted")
}

/// Content identity constructed only for immutable revision content. A project
/// whose files can change must never hold one.
#[derive(Clone, Debug)]
pub struct ImmutableTreeIdentity {
    digest: [u8; 32],
}

impl ImmutableTreeIdentity {
    /// Bind the materialized inventory and omissions to their source tree.
    pub fn from_tree(
        tree: &git2::Tree<'_>,
        visible: &BTreeSet<PathBuf>,
        omissions: &[WorkspaceFileOmission],
    ) -> Self {
        Self::with_domain(b"revision-image-view:v2", tree, visible, omissions)
    }

    /// Bind a tree selection whose pinned tree supplies exact absence authority.
    pub fn from_tree_selection(
        tree: &git2::Tree<'_>,
        visible: &BTreeSet<PathBuf>,
        omissions: &[WorkspaceFileOmission],
    ) -> Self {
        Self::with_domain(
            b"revision-image-selection-view:v1",
            tree,
            visible,
            omissions,
        )
    }

    fn with_domain(
        domain: &[u8],
        tree: &git2::Tree<'_>,
        visible: &BTreeSet<PathBuf>,
        omissions: &[WorkspaceFileOmission],
    ) -> Self {
        let mut hash = crate::analyzer::canonical_hash::CanonicalHasher::new(domain);
        hash.field("tree", tree.id().as_bytes());
        // Hash each component's own encoded bytes as a sequence: a Unix name
        // containing a backslash stays one component distinct from a nested
        // path, and non-UTF-8 names are not collapsed by lossy conversion.
        for path in visible {
            let components = path.components().collect::<Vec<_>>();
            hash.sequence("path", &components, |hash, component| {
                hash.value(component.as_os_str().as_encoded_bytes());
            });
        }
        for omission in omissions {
            hash.field("omission", format!("{omission:?}").as_bytes());
        }
        Self {
            digest: hash.finish(),
        }
    }
}

/// An owner-local view revision, optionally paired with the view it wraps.
///
/// Stamps cannot be serialized into persisted keys.
/// ```compile_fail
/// use brokk_bifrost_core::analyzer::project::ProjectViewStamp;
/// fn persisted<T: serde::Serialize>() {}
/// persisted::<ProjectViewStamp>();
/// ```
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ProjectViewStamp {
    view_id: u64,
    generation: u64,
    content: Option<[u8; 32]>,
    delegate: Option<Box<ProjectViewStamp>>,
}

impl ProjectViewStamp {
    /// Stamp a privately owned immutable image by its complete content identity.
    pub fn immutable_content(identity: &ImmutableTreeIdentity) -> Self {
        Self {
            view_id: 0,
            generation: 0,
            content: Some(identity.digest),
            delegate: None,
        }
    }

    /// Frame this process-local view identity for in-memory request keys only.
    pub fn hash_into(&self, hash: &mut crate::analyzer::canonical_hash::CanonicalHasher) {
        let mut cursor = Some(self);
        while let Some(stamp) = cursor {
            hash.field(
                "content",
                stamp.content.as_ref().map_or(&[][..], |c| &c[..]),
            );
            hash.field("view_id", &stamp.view_id.to_be_bytes());
            hash.field("generation", &stamp.generation.to_be_bytes());
            cursor = stamp.delegate.as_deref();
            hash.field("has_delegate", &[u8::from(cursor.is_some())]);
        }
    }

    fn own(view_id: u64, generation: u64) -> Self {
        Self {
            view_id,
            generation,
            content: None,
            delegate: None,
        }
    }

    fn over(mut self, delegate: ProjectViewStamp) -> Self {
        self.delegate = Some(Box::new(delegate));
        self
    }
}

impl crate::retention_budget::RetainedBytes for ProjectViewStamp {
    fn retained_bytes(&self) -> usize {
        let inline = std::mem::size_of::<Self>();
        let allocation = crate::allocation_size::allocation_size(inline);
        let mut bytes = inline;
        let mut delegate = self.delegate.as_deref();
        while let Some(stamp) = delegate {
            bytes += allocation;
            delegate = stamp.delegate.as_deref();
        }
        bytes
    }
}

/// The operation whose failure prevented an ignore observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IgnoreObservationOperation {
    Listing,
    Matcher,
}

/// An observation failure is neither an ignored nor a visible answer.
#[derive(Clone, Debug)]
pub struct IgnoreObservationError {
    pub path: PathBuf,
    pub operation: IgnoreObservationOperation,
    pub cause: Arc<io::Error>,
}

impl IgnoreObservationError {
    pub fn new(
        path: impl Into<PathBuf>,
        operation: IgnoreObservationOperation,
        cause: io::Error,
    ) -> Self {
        if let Some(error) = cause
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<Self>())
        {
            return error.clone();
        }
        Self {
            path: path.into(),
            operation,
            cause: Arc::new(cause),
        }
    }
}
impl std::fmt::Display for IgnoreObservationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ignore {:?} observation for {}: {}",
            self.operation,
            self.path.display(),
            self.cause
        )
    }
}
impl std::error::Error for IgnoreObservationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.cause.as_ref())
    }
}
impl From<IgnoreObservationError> for io::Error {
    fn from(error: IgnoreObservationError) -> Self {
        Self::new(error.cause.kind(), error)
    }
}

#[cfg(test)]
thread_local! {
 static IGNORE_FAILURE_LOGS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
 static MATCHER_ACQUISITIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn capture_ignore_matcher(
    root: &Path,
    files: &BTreeSet<ProjectFile>,
) -> Result<Arc<BifrostIgnoreMatcher>, IgnoreObservationError> {
    BifrostIgnoreMatcher::build(root, files)
        .map(Arc::new)
        .map_err(|cause| {
            let error =
                IgnoreObservationError::new(root, IgnoreObservationOperation::Matcher, cause);
            eprintln!("workspace ignore observation incomplete: {error}");
            #[cfg(test)]
            IGNORE_FAILURE_LOGS.with(|count| count.set(count.get() + 1));
            error
        })
}

fn ignore_matcher_receipt(
    matcher: &Result<Arc<BifrostIgnoreMatcher>, IgnoreObservationError>,
    files: &BTreeSet<ProjectFile>,
) -> ProjectReadReceipt {
    match matcher {
        Ok(matcher) => matcher.receipt_for(files),
        Err(cause) => ProjectReadReceipt {
            incomplete: Some(cause.clone()),
            ..ProjectReadReceipt::default()
        },
    }
}

/// Reuse evidence for a successfully observed selection. Unavailable proof
/// does not discard the owner's source selection or certify rule equality.
#[derive(Debug, Clone)]
pub enum IgnoreRulesEvidence {
    Known([u8; 32]),
    Unavailable(IgnoreObservationError),
}

/// Decisions and selection captured together for a supplied listing.
#[derive(Clone, Debug)]
pub struct IgnoreObservation {
    pub ignored: Vec<bool>,
    pub selected: BTreeSet<ProjectFile>,
    pub rules_evidence: IgnoreRulesEvidence,
}

pub const BIFROST_IGNORE_FILE_NAME: &str = ".bifrostignore";

fn files_for_language(
    files: &BTreeSet<ProjectFile>,
    language: Language,
    mut file_language: impl FnMut(&ProjectFile) -> Language,
) -> BTreeSet<ProjectFile> {
    files
        .iter()
        .filter(|file| file_language(file) == language)
        .cloned()
        .collect()
}

fn relative_path_from_normalized_root<'a>(abs_path: &'a Path, root: &Path) -> Option<&'a Path> {
    abs_path.strip_prefix(root).ok()
}

fn relative_path_under_root(abs_path: &Path, root: &Path) -> Option<PathBuf> {
    let normalized = abs_path.to_path_buf().normalize();
    relative_path_from_normalized_root(&normalized, root).map(Path::to_path_buf)
}

/// One workspace tree's `.bifrostignore` rules, compiled per directory.
///
/// `.bifrostignore` uses gitignore syntax and excludes the paths it matches
/// from code intelligence -- the analyzable file set and
/// [`Project::is_bifrostignored`] -- while leaving them in the file-tool view
/// that [`Project::all_files`] serves. Every project that answers those
/// questions answers them through this matcher, so one interpretation of the
/// rules serves the working tree and any other tree a request analyzes.
///
/// The rules arrive through the caller rather than from the filesystem, because
/// a project does not necessarily keep its bytes there: an exported revision
/// image can hold empty placeholder files and serve every byte from the
/// repository's object database, so reading `.bifrostignore` from that root
/// would compile an empty rule set and ignore nothing.
#[derive(Debug)]
pub struct BifrostIgnoreMatcher {
    root: PathBuf,
    by_directory: HashMap<PathBuf, Gitignore>,
    directories: HashSet<PathBuf>,
    rules_digest: [u8; 32],
    listing_receipt: ProjectReadReceipt,
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static MATCHER_RECEIPT_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Count matcher receipt constructions on the calling thread.
#[cfg(any(test, feature = "test-support"))]
pub fn measure_matcher_receipts<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = MATCHER_RECEIPT_COUNT.with(std::cell::Cell::get);
    let result = f();
    let after = MATCHER_RECEIPT_COUNT.with(std::cell::Cell::get);
    (result, after - before)
}

/// Git ignores a byte-order mark at the start of an ignore file, and so does
/// the `ignore` crate's own file reader. Rules fed line by line must too.
const UTF8_BOM: &str = "\u{feff}";

/// Candidate directories are shared by compilation and retained-matcher reuse.
fn ignore_rule_directories(root: &Path, files: &BTreeSet<ProjectFile>) -> HashSet<PathBuf> {
    // `ProjectFile` normalizes its root, so callers that hold a canonicalized
    // (on Windows, verbatim) root must compare against the same spelling.
    let root = root.to_path_buf().normalize();
    let root = root.as_path();
    let mut directories = HashSet::from([root.to_path_buf()]);
    for file in files {
        let abs_path = file.abs_path();
        let mut directory = abs_path.parent();
        while let Some(path) = directory {
            if !path.starts_with(root) {
                break;
            }
            directories.insert(path.to_path_buf());
            if path == root {
                break;
            }
            directory = path.parent();
        }
    }

    directories
}

impl BifrostIgnoreMatcher {
    /// Compile the ignore file of every directory that contains one of `files`,
    /// plus `root` itself.
    ///
    /// `read_ignore_file` receives the absolute path of each candidate
    /// `.bifrostignore` and answers `None` for a directory that has none. It is
    /// the only source of rule bytes: nothing here reads the filesystem. The
    /// root is normalized to the spelling [`ProjectFile`] uses.
    pub fn build_with(
        root: &Path,
        files: &BTreeSet<ProjectFile>,
        mut read_ignore_file: impl FnMut(&Path) -> io::Result<Option<String>>,
    ) -> io::Result<Self> {
        // `ProjectFile` normalizes its root, including collapsing a Windows
        // verbatim prefix to the ordinary drive spelling. Compile the rules
        // against that same spelling: `ignore` strips a candidate's absolute
        // path with `Path::strip_prefix`, which cannot strip a canonicalized
        // (verbatim) root from an ordinary candidate, so a directory-only rule
        // would silently miss the directory itself.
        let root = root.to_path_buf().normalize();
        let root = root.as_path();
        let directories = ignore_rule_directories(root, files);

        let mut by_directory = HashMap::new();
        let mut rule_sets = Vec::new();
        for directory in &directories {
            let ignore_file = directory.join(BIFROST_IGNORE_FILE_NAME);
            let Some(rules) = read_ignore_file(&ignore_file)? else {
                continue;
            };
            let mut builder = GitignoreBuilder::new(directory);
            let mut normalized_rules = Vec::<String>::new();
            for (index, line) in rules.lines().enumerate() {
                let line = if index == 0 {
                    line.trim_start_matches(UTF8_BOM)
                } else {
                    line
                };
                // Match GitignoreBuilder's normalization of rule VALUES:
                // comments/empty lines add no glob; escaped trailing spaces
                // remain part of the pattern. Preserve precedence order.
                let normalized = if line.ends_with("\\ ") {
                    line
                } else {
                    line.trim_end()
                };
                if !normalized.is_empty() && !normalized.starts_with('#') {
                    normalized_rules.push(normalized.to_owned());
                }
                builder
                    .add_line(Some(ignore_file.clone()), line)
                    .map_err(|error| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "failed to parse Bifrost ignore file {} line {}: {error}",
                                ignore_file.display(),
                                index + 1
                            ),
                        )
                    })?;
            }
            let matcher = builder.build().map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "failed to compile Bifrost ignore file {}: {error}",
                        ignore_file.display()
                    ),
                )
            })?;
            if !normalized_rules.is_empty() {
                let relative = directory
                    .strip_prefix(root)
                    .expect("ignore directory belongs to root");
                rule_sets.push((
                    crate::path_utils::workspace_relative_slash_path(relative),
                    normalized_rules,
                ));
            }
            by_directory.insert(directory.clone(), matcher);
        }

        rule_sets.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        let mut hash = crate::analyzer::canonical_hash::CanonicalHasher::new(
            b"bifrost-workspace-ignore-rules:v1",
        );
        // Bifrost has no implicit .bifrostignore patterns. Name that default
        // explicitly so a future built-in rule change must rotate it.
        hash.field("builtin_rules", b"none:v1");
        hash.sequence("directories", &rule_sets, |hash, (directory, rules)| {
            hash.field("directory", directory.as_bytes());
            hash.sequence("rules", rules, |hash, rule| {
                hash.field("rule", rule.as_bytes())
            });
        });
        let mut matcher = Self {
            root: root.to_path_buf(),
            by_directory,
            directories,
            rules_digest: hash.finish(),
            listing_receipt: ProjectReadReceipt::default(),
        };
        matcher.listing_receipt = matcher.receipt_for(files);
        Ok(matcher)
    }

    /// Compile the ignore files the filesystem holds beneath `root`. A
    /// candidate path that is not a regular file contributes no rules, exactly
    /// as a directory with no ignore file does. A candidate that resolves
    /// outside the workspace is read anyway, so its refusal fails the rules
    /// as an unreadable ignore file does, rather than silently dropping them.
    fn build(root: &Path, files: &BTreeSet<ProjectFile>) -> io::Result<Self> {
        let held = ContainedRoot::open(root)?;
        Self::build_held(&held, files)
    }

    fn build_held(held: &ContainedRoot, files: &BTreeSet<ProjectFile>) -> io::Result<Self> {
        // `build_with` normalizes the root; strip that same spelling so the
        // held read still receives a workspace-relative path.
        let root = held.root().to_path_buf().normalize();
        Self::build_with(&root, files, |path| {
            let rel = path
                .strip_prefix(&root)
                .expect("ignore files lie beneath their root");
            match held.metadata(rel) {
                Ok(metadata) if metadata.is_file() => {}
                Ok(_) => return Ok(None),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    return Ok(None);
                }
                Err(error) if contained_read::refusal(&error).is_some() => {
                    let parent = rel.parent().expect("ignore file has a parent");
                    match held.metadata(parent) {
                        Err(parent_error) if contained_read::refusal(&parent_error).is_some() => {
                            return Ok(None);
                        }
                        Err(parent_error) => return Err(parent_error),
                        Ok(_) => return Err(error),
                    }
                }
                Err(error) => return Err(error),
            }
            #[cfg(any(test, feature = "test-support"))]
            super::project_reads::count_project_io(super::project_reads::ProjectIo::Rule);
            let bytes = held.read(rel)?;
            String::from_utf8(bytes)
                .map(Some)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
        })
    }

    /// The complete listing certificate built beside these same rule inputs.
    pub fn listing_receipt(&self) -> ProjectReadReceipt {
        self.listing_receipt.clone()
    }

    /// Whether `directory` (absolute) contributed an ignore file to these rules.
    fn has_rules_directory(&self, directory: &Path) -> bool {
        self.by_directory.contains_key(directory)
    }

    fn receipt_for(&self, files: &BTreeSet<ProjectFile>) -> ProjectReadReceipt {
        #[cfg(any(test, feature = "test-support"))]
        MATCHER_RECEIPT_COUNT.with(|count| count.set(count.get() + 1));
        let paths = files
            .iter()
            .map(|file| {
                (
                    crate::path_utils::rel_path_string(file),
                    self.is_ignored(file),
                )
            })
            .collect::<Vec<_>>();
        let selected = files
            .iter()
            .filter(|file| {
                Language::ANALYZABLE.contains(&file.language()) && !self.is_ignored(file)
            })
            .map(crate::path_utils::rel_path_string)
            .collect::<Vec<_>>();
        super::project_reads::file_set_receipt_from_entries(paths, selected, self.rules_digest)
    }

    pub const fn rules_digest(&self) -> [u8; 32] {
        self.rules_digest
    }

    pub fn empty_rules_digest() -> [u8; 32] {
        Self::build_with(Path::new(""), &BTreeSet::new(), |_| Ok(None))
            .expect("empty ignore rules build")
            .rules_digest()
    }

    /// Whether the rules exclude `file` from code intelligence, honoring
    /// directory rules and later whitelist rules the way Git does.
    pub fn is_ignored(&self, file: &ProjectFile) -> bool {
        self.is_ignored_with_kind(file, false)
    }

    fn is_ignored_with_kind(&self, file: &ProjectFile, is_dir: bool) -> bool {
        let mut active = Vec::new();
        if let Some(matcher) = self.by_directory.get(&self.root) {
            active.push(matcher);
        }

        let mut directory = self.root.clone();
        if let Some(parent) = file.rel_path().parent() {
            for component in parent.components() {
                directory.push(component);
                if Self::last_match_is_ignored(&active, &directory, true) {
                    return true;
                }
                if let Some(matcher) = self.by_directory.get(&directory) {
                    active.push(matcher);
                }
            }
        }

        Self::last_match_is_ignored(&active, &file.abs_path(), is_dir)
    }

    /// Whether `rel_path` is ignored beneath this matcher's workspace root.
    pub fn is_ignored_path(&self, rel_path: &Path) -> bool {
        self.is_ignored(&ProjectFile::new(self.root.clone(), rel_path.to_path_buf()))
    }

    #[cfg(any(windows, test))]
    fn is_ignored_directory_path(&self, rel_path: &Path) -> bool {
        self.is_ignored_with_kind(
            &ProjectFile::new(self.root.clone(), rel_path.to_path_buf()),
            true,
        )
    }

    fn last_match_is_ignored(matchers: &[&Gitignore], path: &Path, is_dir: bool) -> bool {
        let mut ignored = false;
        for matcher in matchers {
            let candidate = matcher.matched(path, is_dir);
            if candidate.is_ignore() {
                ignored = true;
            } else if candidate.is_whitelist() {
                ignored = false;
            }
        }
        ignored
    }
}

/// Outcome of [`Project::probe_exact_path_absence`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProjectPathAbsence {
    /// Recorded exact-path read proved the path is absent, not matched by
    /// `.bifrostignore` or `.gitignore`, not behind a symlink or omission, and
    /// free of case-fold collisions.
    ProvenAbsent,
    /// Path exists (file, directory, symlink, or other), matches an ignore
    /// rule, escapes the workspace, or could not be safely observed.
    PresentOrUnproven,
}

/// Outcome of [`Project::probe_selected_path_absence`] (Pin D1, #14723): a
/// refusal-aware selected-path absence observation. Unlike
/// [`ProjectPathAbsence`], a contained read refusal is distinguished from
/// both presence and absence, and an operational failure is distinguished
/// from a denial, so receipt verification can fail closed on either.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SelectedPathAbsence {
    /// The project's authoritative view proves no file is selected at the path.
    Absent,
    /// The project's authoritative view selects a file at the path.
    Present,
    /// Observing the path was refused (a contained-read escape) or the view
    /// cannot be inspected: verification must fail closed, never replay an
    /// old absence receipt.
    Unavailable,
    /// The observation could not be completed (an operational I/O failure) or
    /// this project cannot prove anything about the path.
    Unknown,
}

/// The owning-root contained observation behind the live-filesystem
/// implementations of [`Project::probe_selected_path_absence`]. An absolute
/// or escaping `rel_path` is `Unavailable`, a contained refusal is
/// `Unavailable`, genuine absence is `Absent`, and any other I/O failure is
/// `Unknown`, so no old `PathAbsent` receipt can replay after a disk refusal.
fn contained_selected_path_absence(root: &Path, rel_path: &Path) -> SelectedPathAbsence {
    if rel_path.is_absolute()
        || rel_path
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        return SelectedPathAbsence::Unavailable;
    }
    let contained = match crate::contained_read::ContainedRoot::open(root) {
        Ok(contained) => contained,
        Err(_) => return SelectedPathAbsence::Unknown,
    };
    match contained.metadata(rel_path) {
        Ok(metadata) => {
            if metadata.is_file() {
                SelectedPathAbsence::Present
            } else {
                SelectedPathAbsence::Absent
            }
        }
        Err(error) => {
            if crate::contained_read::refusal(&error).is_some() {
                SelectedPathAbsence::Unavailable
            } else {
                match error.kind() {
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory => {
                        SelectedPathAbsence::Absent
                    }
                    _ => SelectedPathAbsence::Unknown,
                }
            }
        }
    }
}

/// Normalize a path component for conservative case-fold collision detection
/// across case-insensitive volumes (mirrors `rust_case_fold_key`).
fn probe_case_fold_key(text: &str) -> String {
    let mut current: String = text
        .chars()
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect();
    for _ in 0..4 {
        let next: String = current
            .chars()
            .flat_map(char::to_uppercase)
            .flat_map(char::to_lowercase)
            .collect();
        if next == current {
            return current;
        }
        current = next;
    }
    current
}

/// Check whether `parent` contains any entry whose name case-folds to `wanted`
/// or is non-UTF-8, or if `parent` cannot be read. Returns `true` (fail-closed)
/// on collision, non-UTF-8 entry, or I/O error.
fn directory_has_case_fold_collision_or_error(parent: &Path, wanted: &str) -> bool {
    let wanted_key = probe_case_fold_key(wanted);
    let Ok(entries) = std::fs::read_dir(parent) else {
        return true;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return true;
        };
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            return true;
        };
        if probe_case_fold_key(name_str) == wanted_key {
            return true;
        }
    }
    false
}

/// Check whether `parent` contains any *distinct* sibling whose name case-folds
/// to `exact_name` or is non-UTF-8, or if `parent` cannot be read. Guards
/// existing ancestor directories on case-sensitive filesystems (e.g. both
/// `src/foo/` and `src/FOO/` present).
fn directory_has_other_case_fold_sibling_or_error(parent: &Path, exact_name: &str) -> bool {
    let wanted_key = probe_case_fold_key(exact_name);
    let Ok(entries) = std::fs::read_dir(parent) else {
        return true;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return true;
        };
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            return true;
        };
        if name_str != exact_name && probe_case_fold_key(name_str) == wanted_key {
            return true;
        }
    }
    false
}

/// The largest ignore file an absence proof reads. Git itself refuses files of
/// 100 MiB or more; this is tighter, and a larger file fails the proof closed.
const MAX_IGNORE_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// All of `reader`, or `Err` when it exceeds [`MAX_IGNORE_FILE_BYTES`], is not
/// UTF-8 or cannot be read. At most one byte past the cap is ever buffered.
fn read_bounded_ignore_text(reader: impl io::Read) -> Result<String, ()> {
    use io::Read as _;
    let mut bytes = Vec::new();
    reader
        .take(MAX_IGNORE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.len() as u64 > MAX_IGNORE_FILE_BYTES {
        return Err(());
    }
    String::from_utf8(bytes).map_err(|_| ())
}

/// The active rules of one Git ignore file, exactly as Git reads them, or `Err`
/// when any active rule is one on which `ignore` and `globset` might disagree
/// with Git.
///
/// `GitignoreBuilder` trims every kind of trailing white space, `globset`
/// reads a `[` class, a `*` run and a backslash with its own rules, and the
/// differences make an exact-path absence proof unsound: `!missing.rs\t` is a
/// rule about a file named `missing.rs<TAB>` for Git but un-ignores
/// `missing.rs` for `ignore` (#15494). The rules accepted here are those whose
/// meaning Git, `ignore` and `globset` share, checked against `git
/// check-ignore` by a differential test.
///
/// Git strips at most one leading byte-order mark, splits lines on `\n`, drops
/// one `\r` before it, skips a line that starts with `#`, and strips trailing
/// ASCII spaces. An accepted rule is printable ASCII without a backslash, so
/// the only trailing white space is the space, which is stripped here.
fn git_ignore_rules(text: &str) -> Result<Vec<&str>, ()> {
    let text = text.strip_prefix(UTF8_BOM).unwrap_or(text);
    let mut rules = Vec::new();
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.starts_with('#') {
            continue;
        }
        let rule = line.trim_end_matches(' ');
        if rule.is_empty() {
            continue;
        }
        check_git_ignore_rule(rule)?;
        rules.push(rule);
    }
    Ok(rules)
}

fn check_git_ignore_rule(rule: &str) -> Result<(), ()> {
    let bytes = rule.as_bytes();
    // A control byte covers NUL, a lone carriage return and the trailing tab,
    // vertical tab and form feed that Git keeps and `ignore` trims. Non-ASCII
    // bytes cover other Unicode white space and case folding of non-ASCII
    // letters. A backslash covers escapes, escaped spaces and `[\]]`. Braces
    // are alternation in `globset` and literal in Git.
    if bytes.iter().any(|&byte| {
        !byte.is_ascii() || byte.is_ascii_control() || matches!(byte, b'\\' | b'{' | b'}')
    }) {
        return Err(());
    }
    let body = bytes.strip_prefix(b"!").unwrap_or(bytes);
    // A bare negation or slash names nothing, and a doubled slash is read
    // differently by `globset` and by Git.
    if body.iter().all(|&byte| byte == b'/') || body.windows(2).any(|pair| pair == b"//") {
        return Err(());
    }
    // `**` is special only as a whole path component, and a longer run is not
    // special at all in Git.
    let mut index = 0;
    while index < body.len() {
        if body[index] != b'*' {
            index += 1;
            continue;
        }
        let run = body[index..]
            .iter()
            .take_while(|&&byte| byte == b'*')
            .count();
        let end = index + run;
        let at_start = index == 0 || body[index - 1] == b'/';
        let at_end = end == body.len() || body[end] == b'/';
        if run > 2 || (run == 2 && !(at_start && at_end)) {
            return Err(());
        }
        index = end;
    }
    // Character classes. Only closed, non-negated classes of ASCII literals
    // and ordered ranges are shared. A negated class matches `/` in
    // `globset` (its regex is `[^...]`), whereas Git's wildmatch does not match
    // a slash with a class when the pattern has one. Git aborts a malformed
    // class, `globset` reads it literally. Ranges that contain `/` or the
    // class delimiters, and POSIX `[:`, `[.` and `[=` forms, differ too.
    let mut index = 0;
    while index < body.len() {
        match body[index] {
            b']' => return Err(()),
            b'[' => {
                let class_start = index + 1;
                let Some(length) = body[class_start..].iter().position(|&byte| byte == b']') else {
                    return Err(());
                };
                check_git_ignore_class(&body[class_start..class_start + length])?;
                index = class_start + length + 1;
            }
            _ => index += 1,
        }
    }
    Ok(())
}

/// The characters between `[` and its closing `]`.
fn check_git_ignore_class(class: &[u8]) -> Result<(), ()> {
    if class.is_empty() || matches!(class[0], b'!' | b'^' | b'[' | b':' | b'.' | b'=') {
        return Err(());
    }
    let literal = |byte: u8| !matches!(byte, b'-' | b'[' | b'/') && !byte.is_ascii_control();
    let mut index = 0;
    while index < class.len() {
        let low = class[index];
        if !literal(low) {
            return Err(());
        }
        if class.get(index + 1) == Some(&b'-') {
            // `low-high`, in order, with both ends literal and the range clear
            // of `/`; a `-` that is first, last or follows a range is not
            // shared.
            let Some(&high) = class.get(index + 2) else {
                return Err(());
            };
            if !literal(high) || low > high || (low <= b'/' && b'/' <= high) {
                return Err(());
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    Ok(())
}

/// Evaluate `.gitignore` rules (workspace/repo hierarchy, `.git/info/exclude`,
/// and global gitignore) for a possibly absent `rel_path` and all of its
/// ancestor directories. Returns `Ok(true)` if ignored, `Ok(false)` if not
/// ignored, or `Err(())` if any ignore rule file could not be read/parsed, is
/// larger than [`MAX_IGNORE_FILE_BYTES`], or holds an active rule outside the
/// subset on which `ignore` and Git agree ([`git_ignore_rules`]). Layers are
/// evaluated in the order `ignore`'s walk uses: the global excludes, the
/// configured `core.excludesfile`, `info/exclude`, then each directory's
/// `.gitignore` from the root down, an ancestor before its children.
fn is_path_gitignored_for_absence_probe(root: &Path, rel_path: &Path) -> Result<bool, ()> {
    let abs_path = root.join(rel_path);
    let repo = crate::gitblob::discover(root);
    let base_root = repo
        .as_ref()
        .and_then(|repo| repo.workdir())
        .filter(|workdir| abs_path.starts_with(workdir))
        .unwrap_or(root);
    let rel_from_base = abs_path.strip_prefix(base_root).map_err(|_| ())?;
    let config = repo
        .as_ref()
        .map(|repo| repo.config())
        .transpose()
        .map_err(|_| ())?;
    let ignore_case = match config
        .as_ref()
        .map(|config| config.get_bool("core.ignorecase"))
        .transpose()
    {
        Ok(value) => value.unwrap_or(false),
        Err(error) if error.code() == git2::ErrorCode::NotFound => false,
        Err(_) => return Err(()),
    };
    // Preserve Git's built-in .git exclusion. The caller has already
    // rejected "." and ".." components.
    if repo.is_some()
        && rel_from_base.components().any(|part| {
            let name = part.as_os_str();
            name == ".git" || (ignore_case && name.as_encoded_bytes().eq_ignore_ascii_case(b".git"))
        })
    {
        return Ok(true);
    }

    let builder_for = |directory: &Path| -> Result<GitignoreBuilder, ()> {
        let mut builder = GitignoreBuilder::new(directory);
        builder.case_insensitive(ignore_case).map_err(|_| ())?;
        Ok(builder)
    };
    // `GitignoreBuilder` treats `{a,b}` as globset brace alternation, whereas
    // Git treats braces literally. Fail closed if the probed path itself
    // contains braces (covering ambient global ignore files) or if any loaded
    // non-comment rule contains braces.
    if rel_from_base
        .as_os_str()
        .as_encoded_bytes()
        .iter()
        .any(|&byte| byte == b'{' || byte == b'}')
    {
        return Err(());
    }
    let add_rules =
        |builder: &mut GitignoreBuilder, source_path: &Path, rules: &str| -> Result<(), ()> {
            for line in git_ignore_rules(rules)? {
                builder
                    .add_line(Some(source_path.to_path_buf()), line)
                    .map_err(|_| ())?;
            }
            Ok(())
        };
    // These exclusions are explicitly supplied by the repository's Git
    // metadata or Git configuration, including paths outside the checkout.
    // Open them with the nonblocking regular-file guard so a FIFO cannot block,
    // and check both the ambient global ignore file (used by `ignore`'s walk)
    // and any repository-configured `core.excludesfile`.
    let read_external_ignore_file = |path: &Path| -> Result<Option<String>, ()> {
        let file = match crate::content_digest::open_regular_file(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(()),
        };
        read_bounded_ignore_text(file).map(Some)
    };
    // `get_path` expands a leading `~/`, so a path that is still relative is
    // relative to the process's working directory, which is not part of the
    // question. Anchor it at the working tree, as Git does when run from
    // there, and fail closed when there is none.
    let anchor_external_path = |path: PathBuf| -> Result<PathBuf, ()> {
        if path.is_relative() {
            repo.as_ref().and_then(|repo| repo.workdir()).ok_or(())?;
            Ok(base_root.join(path))
        } else {
            Ok(path)
        }
    };
    let configured_excludes = match config
        .as_ref()
        .map(|config| config.get_path("core.excludesfile"))
        .transpose()
    {
        Ok(path) => path,
        Err(error) if error.code() == git2::ErrorCode::NotFound => None,
        Err(_) => return Err(()),
    };
    let mut matchers = Vec::new();
    let default_global = match ignore::gitignore::gitconfig_excludes_path() {
        Some(path) if path.is_relative() => {
            // `ignore`'s walk resolves a relative global excludes path against
            // the process working directory, whereas Git anchors relative
            // exclude paths at the repository root. Fail closed whenever those
            // two interpretations could differ, and keep the common path when
            // they agree.
            let cwd = std::env::current_dir().map_err(|_| ())?;
            if cwd != base_root {
                return Err(());
            }
            Some(base_root.join(path))
        }
        other => other,
    };
    let distinct_configured = configured_excludes
        .map(anchor_external_path)
        .transpose()?
        .filter(|path| default_global.as_deref() != Some(path.as_path()));
    for external_path in [default_global.as_deref(), distinct_configured.as_deref()]
        .into_iter()
        .flatten()
    {
        if let Some(rules) = read_external_ignore_file(external_path)? {
            let mut builder = builder_for(base_root)?;
            add_rules(&mut builder, external_path, &rules)?;
            matchers.push(builder.build().map_err(|_| ())?);
        }
    }
    if let Some(repo) = repo.as_ref() {
        let path = repo.commondir().join("info").join("exclude");
        if let Some(rules) = read_external_ignore_file(&path)? {
            let mut builder = builder_for(base_root)?;
            add_rules(&mut builder, &path, &rules)?;
            matchers.push(builder.build().map_err(|_| ())?);
        }
    }

    // libgit2's path-ignore probe opens each ancestor's .gitignore by
    // ambient path. Compile the same per-directory layers from contained
    // reads so a link or a concurrent directory swap cannot redirect them.
    let checkout = crate::contained_read::ContainedRoot::open(base_root).map_err(|_| ())?;
    let mut dir = base_root.to_path_buf();
    let add_gitignore_in = |dir: &Path, matchers: &mut Vec<Gitignore>| -> Result<(), ()> {
        let path = dir.join(".gitignore");
        let rel = path.strip_prefix(base_root).map_err(|_| ())?;
        match checkout.symlink_metadata(rel) {
            Ok(metadata) if metadata.is_file() => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Ok(_) | Err(_) => return Err(()),
        }
        let rules = read_bounded_ignore_text(checkout.open_file(rel).map_err(|_| ())?)?;
        let mut builder = builder_for(dir)?;
        add_rules(&mut builder, &path, &rules)?;
        matchers.push(builder.build().map_err(|_| ())?);
        Ok(())
    };

    add_gitignore_in(&dir, &mut matchers)?;
    if let Some(parent) = rel_from_base.parent() {
        for component in parent.components() {
            dir.push(component);
            let refs: Vec<&Gitignore> = matchers.iter().collect();
            if BifrostIgnoreMatcher::last_match_is_ignored(&refs, &dir, true) {
                return Ok(true);
            }
            add_gitignore_in(&dir, &mut matchers)?;
        }
    }
    let refs: Vec<&Gitignore> = matchers.iter().collect();
    Ok(BifrostIgnoreMatcher::last_match_is_ignored(
        &refs, &abs_path, false,
    ))
}

/// Origin captured together with one immutable project source snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProjectSourceOrigin {
    Disk,
}

/// Immutable raw file bytes, content identity and origin from one read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectFileSnapshot {
    bytes: Vec<u8>,
    oid: Oid,
    origin: ProjectSourceOrigin,
}

impl ProjectFileSnapshot {
    pub fn disk(bytes: Vec<u8>) -> Self {
        Self {
            oid: Oid::hash_object(ObjectType::Blob, &bytes).expect("hashing project file bytes"),
            bytes,
            origin: ProjectSourceOrigin::Disk,
        }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub const fn oid(&self) -> Oid {
        self.oid
    }
    pub const fn origin(&self) -> ProjectSourceOrigin {
        self.origin
    }

    pub fn decode(self) -> io::Result<ProjectSourceSnapshot> {
        Ok(ProjectSourceSnapshot {
            source: decode_source_bytes(self.bytes)?.into(),
            oid: self.oid,
            origin: self.origin,
        })
    }
}

/// Immutable decoded source, original content identity, and origin from one read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectSourceSnapshot {
    source: Arc<str>,
    oid: Oid,
    origin: ProjectSourceOrigin,
}

impl ProjectSourceSnapshot {
    /// Capture text supplied by a custom source reader, identified by its UTF-8 bytes.
    pub fn disk(source: impl Into<Arc<str>>) -> Self {
        let source = source.into();
        Self {
            oid: Oid::hash_object(ObjectType::Blob, source.as_bytes())
                .expect("hashing project source text"),
            source,
            origin: ProjectSourceOrigin::Disk,
        }
    }

    /// Decode disk or revision bytes while retaining their exact blob identity.
    pub fn disk_bytes(bytes: Vec<u8>) -> io::Result<Self> {
        let oid = Oid::hash_object(ObjectType::Blob, &bytes).expect("hashing project source bytes");
        let source = decode_source_bytes(bytes)?.into();
        Ok(Self {
            source,
            oid,
            origin: ProjectSourceOrigin::Disk,
        })
    }

    pub fn disk_bytes_limited(bytes: Vec<u8>, max_bytes: usize) -> io::Result<Option<Self>> {
        if bytes.len() > max_bytes {
            return Ok(None);
        }
        Self::disk_bytes(bytes).map(Some)
    }

    /// The original bytes' blob identity, before any lossy source decoding.
    pub const fn oid(&self) -> Oid {
        self.oid
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    /// Consume the snapshot and retain its immutable source allocation.
    pub fn into_source(self) -> Arc<str> {
        self.source
    }

    pub const fn origin(&self) -> ProjectSourceOrigin {
        self.origin
    }
}

/// How many of a workspace's files a project exposes, for a project that
/// exposes only some of them. Serialized as the `session_subset` marker on a
/// cross-file tool answer so a caller can read "no usages in these N files"
/// rather than "no usages in the workspace" (#2770).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
pub struct SubsetCoverage {
    /// The number of files the session covers.
    pub files: usize,
}

/// Whether a project exposes the whole workspace or an explicitly named subset
/// of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectCoverage {
    Whole,
    Subset(SubsetCoverage),
}

impl ProjectCoverage {
    /// The subset descriptor, or `None` for a whole-workspace project.
    pub const fn subset(self) -> Option<SubsetCoverage> {
        match self {
            Self::Whole => None,
            Self::Subset(coverage) => Some(coverage),
        }
    }
}

/// Membership in an analyzer's selected source image.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectedSourceMembership {
    Selected(git2::Oid),
    Absent,
    Unavailable,
}

/// Object-safe access to the concrete Project view receiving a raw getter.
pub trait AsProject {
    fn as_project(&self) -> &dyn Project;
}
impl<T: Project> AsProject for T {
    fn as_project(&self) -> &dyn Project {
        self
    }
}

/// Process-local proof that only reported point patches changed a listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkspaceMembershipLineage {
    sequence: u64,
    owner: u64,
    walk: u64,
    receipt: u64,
}
impl WorkspaceMembershipLineage {
    pub fn follows_point_changes(self, before: Self, changes: usize) -> bool {
        self.owner == before.owner
            && self.walk == before.walk
            && self.receipt == before.receipt
            && before.sequence.checked_add(changes as u64) == Some(self.sequence)
    }
}

pub struct WorkspaceMembershipPointObservation {
    pub lineage: WorkspaceMembershipLineage,
    pub matcher: Arc<BifrostIgnoreMatcher>,
}

#[derive(Debug, Clone)]
pub enum RetainedIgnoreObservation {
    /// This project defines a fixed selection with no ignore-rule inputs.
    NoIgnoreInputs,
    Unavailable,
    NotListed,
    /// Listing and matcher were acquired, and the ignore-input receipt that
    /// certifies their reuse is unavailable (a racy stat, or inputs that
    /// changed during confirmation). An `update_paths` fence may preflight and
    /// wait once for a typed racy timestamp before its sole update, then refuses any
    /// remaining uncertainty with an error directing the caller to `refresh`. Retained
    /// evidence must not carry across: only `Ok` proves the ignore inputs are
    /// unchanged. The payload
    /// says why the receipt is unavailable: a racy timestamp, a change during
    /// confirmation, or a real I/O failure reading an input.
    InputsUnconfirmed(InputReceiptUnavailable),
    Ok,
    Failed(IgnoreObservationError),
}

impl RetainedIgnoreObservation {
    pub(crate) fn merge(self, observation: Self) -> Self {
        let strength = |observation: &RetainedIgnoreObservation| match observation {
            RetainedIgnoreObservation::Ok | RetainedIgnoreObservation::NoIgnoreInputs => 0,
            RetainedIgnoreObservation::NotListed => 1,
            RetainedIgnoreObservation::InputsUnconfirmed(_) => 2,
            RetainedIgnoreObservation::Unavailable => 3,
            RetainedIgnoreObservation::Failed(_) => 4,
        };
        let stronger_unconfirmed = match (&self, &observation) {
            (Self::InputsUnconfirmed(previous), Self::InputsUnconfirmed(next)) => {
                next.supersedes(previous)
            }
            _ => false,
        };
        if strength(&observation) > strength(&self) || stronger_unconfirmed {
            observation
        } else {
            self
        }
    }
}

/// One listing and its ignore-input observation, acquired by the same owner.
/// The observation describes this listing even after the shared cache changes.
#[derive(Clone)]
pub struct ObservedWorkspaceFileListing {
    pub listing: SharedWorkspaceFileListing,
    pub ignore_observation: RetainedIgnoreObservation,
    /// Whether this exact listing accounts for omitted links and other skips.
    pub configuration_omissions_complete: bool,
    /// Digest cell for this exact certified omission snapshot, if retained.
    #[doc(hidden)]
    pub omission_digest: Option<Arc<OnceLock<[u8; 32]>>>,
    pub selection: CapturedWorkspaceSelection,
}

impl ObservedWorkspaceFileListing {
    fn publish_omissions(&self) {
        publish_omission_evidence(
            self.configuration_omissions_complete,
            Arc::clone(self.listing.omissions()),
            self.omission_digest.clone(),
        );
    }

    /// Preserve the default conservative observation for a caller-owned listing.
    /// A separate retained Ok receipt cannot certify this supplied listing.
    pub fn from_uncertified_listing(
        project: &dyn Project,
        listing: SharedWorkspaceFileListing,
        additional_files: &BTreeSet<ProjectFile>,
    ) -> Self {
        let ignore_observation = match project.retained_ignore_observation() {
            // A late successful observation cannot certify the returned listing.
            RetainedIgnoreObservation::Ok => RetainedIgnoreObservation::Unavailable,
            observation => observation,
        };
        let selection_files = if additional_files.is_subset(listing.files()) {
            Arc::clone(listing.files())
        } else {
            Arc::new(listing.files().union(additional_files).cloned().collect())
        };
        let observation = project.ignore_observation_for_files(&selection_files);
        let selection = CapturedWorkspaceSelection::Observed {
            root: project.root().to_path_buf(),
            files: selection_files,
            observation,
        };
        Self {
            selection,
            listing,
            ignore_observation,
            configuration_omissions_complete: false,
            omission_digest: None,
        }
    }
}

/// Immutable rule data captured by a listing owner. Selection never reopens
/// the project or reads a later cache generation.
#[derive(Clone)]
pub enum CapturedWorkspaceSelection {
    Matcher {
        matcher: Result<Arc<BifrostIgnoreMatcher>, IgnoreObservationError>,
        lineage: Option<WorkspaceMembershipLineage>,
        /// Whether the listing came from Git's index and status rather than a
        /// filesystem walk. Git observes changes to Git-listed files only, so
        /// only a Git-backed listing can be bound to a commit (#15006).
        git_backed: bool,
    },
    Unignored(IgnoreRulesEvidence),
    ExplicitSources(Box<CapturedWorkspaceSelection>),
    Roots {
        root: PathBuf,
        children: Vec<(PathBuf, CapturedWorkspaceSelection)>,
    },
    Observed {
        root: PathBuf,
        files: Arc<BTreeSet<ProjectFile>>,
        observation: Result<IgnoreObservation, IgnoreObservationError>,
    },
}

impl CapturedWorkspaceSelection {
    /// Whether this selection's listing is Git-backed (see
    /// [`CapturedWorkspaceSelection::Matcher`]). Every other shape (a walk,
    /// explicit sources, multiple roots) is not.
    pub fn git_backed(&self) -> bool {
        matches!(
            self,
            Self::Matcher {
                git_backed: true,
                ..
            }
        )
    }

    pub fn point_observation(&self) -> Option<WorkspaceMembershipPointObservation> {
        let Self::Matcher {
            matcher: Ok(matcher),
            lineage: Some(lineage),
            ..
        } = self
        else {
            return None;
        };
        Some(WorkspaceMembershipPointObservation {
            lineage: *lineage,
            matcher: Arc::clone(matcher),
        })
    }

    fn rules_evidence(&self) -> IgnoreRulesEvidence {
        match self {
            Self::Matcher {
                matcher: Ok(matcher),
                ..
            } => IgnoreRulesEvidence::Known(matcher.rules_digest()),
            Self::Matcher {
                matcher: Err(error),
                ..
            } => IgnoreRulesEvidence::Unavailable(error.clone()),
            Self::Unignored(evidence) => evidence.clone(),
            Self::ExplicitSources(ignore) => ignore.rules_evidence(),
            Self::Observed {
                observation: Ok(observation),
                ..
            } => observation.rules_evidence.clone(),
            Self::Observed {
                observation: Err(error),
                ..
            } => IgnoreRulesEvidence::Unavailable(error.clone()),
            Self::Roots { root, children } => {
                let mut hash = crate::analyzer::canonical_hash::CanonicalHasher::new(
                    b"bifrost-multiroot-ignore-rules:v1",
                );
                for (child, selection) in children {
                    hash.field(
                        "root",
                        crate::path_utils::workspace_relative_slash_path(
                            child
                                .strip_prefix(root)
                                .expect("child root belongs to common root"),
                        )
                        .as_bytes(),
                    );
                    match selection.rules_evidence() {
                        IgnoreRulesEvidence::Known(digest) => hash.field("rules", &digest),
                        IgnoreRulesEvidence::Unavailable(error) => {
                            return IgnoreRulesEvidence::Unavailable(error);
                        }
                    }
                }
                IgnoreRulesEvidence::Known(hash.finish())
            }
        }
    }

    pub fn into_observation(
        self,
        files: &BTreeSet<ProjectFile>,
    ) -> Result<IgnoreObservation, IgnoreObservationError> {
        let rules_evidence = self.rules_evidence();
        match self {
            Self::Matcher { matcher, .. } => {
                let matcher = matcher?;
                Ok(observe_file_selection(
                    files,
                    |file| matcher.is_ignored(file),
                    rules_evidence,
                ))
            }
            Self::Unignored(_) => Ok(observe_file_selection(files, |_| false, rules_evidence)),
            Self::ExplicitSources(ignore) => {
                // Explicit sources keep their membership while the frozen live
                // owner still supplies classification and matcher failures.
                let mut observation = ignore.into_observation(files)?;
                observation.selected = files
                    .iter()
                    .filter(|file| file.language() != Language::None)
                    .cloned()
                    .collect();
                Ok(observation)
            }
            Self::Observed {
                root,
                files: captured,
                observation,
            } => {
                if captured.as_ref() == files {
                    return observation;
                }
                if !files.is_subset(&captured) {
                    return Err(IgnoreObservationError::new(
                        &root,
                        IgnoreObservationOperation::Matcher,
                        io::Error::new(
                            io::ErrorKind::Unsupported,
                            "captured custom selection does not cover this listing",
                        ),
                    ));
                }
                let mut observation = observation?;
                observation.ignored = captured
                    .iter()
                    .zip(observation.ignored)
                    .filter(|(file, _)| files.contains(*file))
                    .map(|(_, ignored)| ignored)
                    .collect();
                observation.selected.retain(|file| files.contains(file));
                Ok(observation)
            }
            Self::Roots { root, children } => {
                let mut selected = BTreeSet::new();
                let mut ignored = BTreeSet::new();
                let configured = children
                    .iter()
                    .map(|(path, _)| path.clone())
                    .collect::<Vec<_>>();
                for (child, selection) in children {
                    let child_files = files
                        .iter()
                        .filter_map(|file| {
                            let absolute = file.abs_path();
                            let owner = configured
                                .iter()
                                .filter(|path| absolute.starts_with(path))
                                .max_by_key(|path| path.components().count())?;
                            if *owner != child {
                                return None;
                            }
                            absolute
                                .strip_prefix(&child)
                                .ok()
                                .map(|relative| ProjectFile::new(child.clone(), relative))
                        })
                        .collect::<BTreeSet<_>>();
                    let observation = selection.into_observation(&child_files)?;
                    let common = |file: &ProjectFile| {
                        ProjectFile::new(
                            root.clone(),
                            file.abs_path()
                                .strip_prefix(&root)
                                .expect("child file belongs to common root"),
                        )
                    };
                    for (file, is_ignored) in child_files.iter().zip(&observation.ignored) {
                        if *is_ignored {
                            ignored.insert(common(file));
                        }
                    }
                    selected.extend(observation.selected.iter().map(common));
                }
                if let IgnoreRulesEvidence::Known(digest) = &rules_evidence {
                    publish_ignore_rules(*digest);
                }
                Ok(IgnoreObservation {
                    ignored: files.iter().map(|file| ignored.contains(file)).collect(),
                    selected,
                    rules_evidence,
                })
            }
        }
    }
}

fn observe_file_selection(
    files: &BTreeSet<ProjectFile>,
    is_ignored: impl Fn(&ProjectFile) -> bool,
    rules_evidence: IgnoreRulesEvidence,
) -> IgnoreObservation {
    let ignored = files.iter().map(&is_ignored).collect::<Vec<_>>();
    let selected = files
        .iter()
        .zip(&ignored)
        .filter(|(file, ignored)| file.language() != Language::None && !**ignored)
        .map(|(file, _)| file.clone())
        .collect();
    if let IgnoreRulesEvidence::Known(digest) = &rules_evidence {
        publish_ignore_rules(*digest);
    }
    IgnoreObservation {
        ignored,
        selected,
        rules_evidence,
    }
}

/// The one mapping from a retained matcher and input receipt to an
/// observation, shared by the cached and uncached listing paths. The receipt
/// certifies reuse at the next update; its absence does not mean the listing
/// or matcher failed, but it is not proof of `Ok`.
fn retained_ignore_observation_of(
    matcher: &Result<Arc<BifrostIgnoreMatcher>, IgnoreObservationError>,
    receipt: &ignore_inputs::InputReceipt,
) -> RetainedIgnoreObservation {
    match (matcher, receipt) {
        (Ok(_), Ok(_)) => RetainedIgnoreObservation::Ok,
        (Ok(_), Err(cause)) => RetainedIgnoreObservation::InputsUnconfirmed(cause.clone()),
        (Err(cause), _) => RetainedIgnoreObservation::Failed(cause.clone()),
    }
}

/// The ignore observation of `observed`'s own captured rules over its files,
/// computed once and published as the file set read. No answer mixes one
/// walk's files with another walk's rules.
pub fn observed_selection(
    project: &dyn Project,
    observed: &ObservedWorkspaceFileListing,
) -> io::Result<IgnoreObservation> {
    let _project_read = listing_read(project);
    let observation = observed
        .selection
        .clone()
        .into_observation(observed.listing.files())
        .map_err(io::Error::from)?;
    super::project_reads::publish_observed_file_set(observed.listing.files(), &observation)?;
    Ok(observation)
}

/// The files of one language that `observed`'s own rules select.
pub fn analyzable_files_of(
    project: &dyn Project,
    observed: &ObservedWorkspaceFileListing,
    language: Language,
) -> io::Result<BTreeSet<ProjectFile>> {
    // Only this language's files go through the matcher, as before: selection
    // is per file, so the subset answer equals the full answer's slice.
    let files = observed
        .listing
        .files()
        .iter()
        .filter(|file| file.language() == language)
        .cloned()
        .collect::<BTreeSet<_>>();
    let _project_read = listing_read(project);
    let observation = observed
        .selection
        .clone()
        .into_observation(&files)
        .map_err(io::Error::from)?;
    // The receipt describes the whole captured listing, the set replay
    // reproduces under its key. Nobody consumes it without a capturing recorder, so
    // a plain call pays only the language's share.
    if project
        .project_read_slot()
        .is_some_and(ProjectReadSlot::has_capturing_recorder)
    {
        super::project_reads::publish_captured_file_set(
            observed.listing.files(),
            &observed.selection,
        )?;
    }
    Ok(observation.selected)
}

/// Select the separately approved full build authority for metadata.
pub fn metadata_project<'a>(project: &'a dyn Project, _rel_path: &Path) -> &'a dyn Project {
    match project.build_authority() {
        ProjectBuildAuthority::Full { project: full, .. } => full,
        ProjectBuildAuthority::Current | ProjectBuildAuthority::MissingRevision => project,
    }
}

/// Build inventory available independently of the source-analysis membership.
pub enum ProjectBuildAuthority<'a> {
    Current,
    Full {
        project: &'a dyn Project,
        inventory: Option<&'a BTreeSet<ProjectFile>>,
    },
    /// Historical source bytes have no full revision build authority (#12427).
    MissingRevision,
}

/// Permission to retain the first exact-negative observation within
/// one selected read fence. Each consuming fence owns its own captured reads;
/// this is neither a filesystem snapshot nor permission to share observations
/// between fences. The ordinary exact probe retains the source's normal
/// acquisition semantics.
///
/// A scoped authority expires when its owner drops the guard, even if projects
/// or captured receipts outlive that owner. Immutable revision views instead
/// own a distinct permanent authority for each distinct view.
#[derive(Clone, Debug)]
pub struct ExactAbsenceAuthority(Arc<std::sync::atomic::AtomicBool>);

#[derive(Debug)]
pub struct ExactAbsenceAuthorityGuard(Arc<std::sync::atomic::AtomicBool>);

impl ExactAbsenceAuthority {
    pub fn immutable() -> Self {
        Self(Arc::new(std::sync::atomic::AtomicBool::new(true)))
    }

    pub fn scoped() -> (Self, ExactAbsenceAuthorityGuard) {
        let state = Arc::new(std::sync::atomic::AtomicBool::new(true));
        (Self(Arc::clone(&state)), ExactAbsenceAuthorityGuard(state))
    }

    pub fn is_live(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    pub fn same_window(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Drop for ExactAbsenceAuthorityGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// One naming fill's selected configuration observations.
pub trait SelectedConfigurationView: Send + Sync {
    fn observed_unavailable(&self) -> bool {
        false
    }
    fn lists_path(&self, path: &Path) -> bool;
    fn bytes(&self, path: &Path) -> io::Result<Option<Vec<u8>>>;
}

pub trait Project: AsProject + Send + Sync {
    fn build_authority(&self) -> ProjectBuildAuthority<'_> {
        ProjectBuildAuthority::Current
    }

    /// Authorize a selected-fence consumer to retain its first proved exact
    /// absence, together with all reads that proved it. Each use must check
    /// that the original and current authority match and remain live. This
    /// does not change `probe_exact_path_absence` or allow reuse across
    /// selected fences. For a live filesystem the first acquisition is a
    /// physical probe; later ordinary probes still observe the live disk.
    fn exact_absence_authority(&self) -> Option<ExactAbsenceAuthority> {
        None
    }

    /// Whether this is the live project constructed for an explicit source selection.
    fn is_live_sources_subset(&self) -> bool {
        false
    }

    /// Whether this view answers from a frozen observation rather than from the
    /// live disk it was taken over. A pinned view's selected membership is the
    /// only authority for the moment it captured, so a wider authority that is
    /// merely the current disk cannot certify what the pinned view saw.
    fn is_pinned_view(&self) -> bool {
        false
    }

    fn project_read_slot(&self) -> Option<&ProjectReadSlot> {
        None
    }
    fn install_read_recorder(&self, _capability: ReadCapability) -> bool {
        false
    }

    /// Adopt the capturing analyzer's retention budget. The returned opaque
    /// lease owns any evictable region for as long as that membership is live;
    /// the project itself must not keep the analyzer's budget alive.
    fn adopt_retention_budget(
        &self,
        _budget: &crate::retention_budget::RetentionBudget,
    ) -> Option<Arc<dyn Send + Sync>> {
        None
    }

    /// For callers that must refuse success when the current listing could not
    /// be certified. Reads retained state only; never refreshes or re-stats.
    /// Whether this generation's listing still has the owner's current,
    /// verified ignore-input receipt. This only reads retained owner state;
    /// an unknown or replaced listing conservatively requires reselection.
    fn listing_ignore_inputs_verified(&self, _listing: &SharedWorkspaceFileListing) -> bool {
        false
    }

    /// Capture the listing's own receipt, never a later shared-cache refill.
    /// Owners with mutable ignore inputs override this to acquire both together.
    fn all_files_with_ignore_observation(&self) -> io::Result<ObservedWorkspaceFileListing> {
        self.all_files_with_ignore_observation_for(&BTreeSet::new())
    }

    /// Capture ignore decisions for these additional selection paths in the
    /// same acquisition as the listing. They do not enter file-tool membership.
    fn all_files_with_ignore_observation_for(
        &self,
        additional_files: &BTreeSet<ProjectFile>,
    ) -> io::Result<ObservedWorkspaceFileListing> {
        let mut observed = ObservedWorkspaceFileListing::from_uncertified_listing(
            self.as_project(),
            self.all_files_with_omissions()?,
            additional_files,
        );
        observed.configuration_omissions_complete = self.configuration_listing_omissions_complete();
        observed.omission_digest = None;
        Ok(observed)
    }

    /// Bind a listing a caller holds without its observation to the rules of
    /// the walk that produced it, or refuse it with the typed stale-listing
    /// error. A listing is never paired with rules that did not produce it.
    /// The default REFUSES. An absent or unavailable retained observation is
    /// not evidence that this project produced the pair: only an implementor
    /// that can recognize its own listing (by the identity of a retained
    /// record, or by owning immutable values) may bind, so a new implementor
    /// fails closed instead of pairing a foreign listing with its rules.
    fn bind_listing(
        &self,
        _listing: &SharedWorkspaceFileListing,
    ) -> io::Result<ObservedWorkspaceFileListing> {
        Err(stale_listing_error())
    }

    fn retained_ignore_observation(&self) -> RetainedIgnoreObservation {
        RetainedIgnoreObservation::Unavailable
    }

    /// Paths recorded by the prior listing's available ignore-input receipt.
    /// Reads retained state only, even after disk deletion, so
    /// an update fence can classify former directory prefixes. This is not a
    /// receipt validity check; retained_ignore_observation owns certification.
    fn retained_ignore_input_paths(&self) -> Vec<PathBuf> {
        Vec::new()
    }

    /// Read-only timing preflight for an explicit update. This never certifies
    /// or acquires a listing, and leaves final validation to the update owner.
    fn preflight_ignore_input_timestamps(
        &self,
        _changed: &BTreeSet<ProjectFile>,
        _directory_scopes: &BTreeSet<ProjectFile>,
    ) -> Result<IgnoreInputPreflight, InputReceiptUnavailable> {
        Ok(IgnoreInputPreflight::Unchanged)
    }

    fn ignore_rules_digest(&self) -> io::Result<[u8; 32]> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.ignore_rules(self.as_project()));
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "custom Project must name its effective ignore rules",
        ))
    }

    fn root(&self) -> &Path;

    /// Host-side facts for a tree-backed project whose `root()` is a synthetic
    /// spelling that names no directory. Live-disk projects return None.
    fn host_external_context(
        &self,
    ) -> Option<&crate::analyzer::tree_identity::HostExternalContext> {
        None
    }

    /// Failure counter for the selected configuration store, if any.
    fn selected_failure_counter(
        &self,
    ) -> Option<&crate::analyzer::configuration::SelectedFailureCounter> {
        None
    }

    /// Replay a selected store failure carried across a memo boundary.
    fn replay_selected_store_failure(&self, error: crate::analyzer::store_error::StoreError) {
        crate::analyzer::configuration::observe_selected_store_failure(&error);
    }

    /// A fill-local view prevents repeated failed reads during one ancestor walk.
    fn selected_configuration_view(&self) -> Option<Box<dyn SelectedConfigurationView + '_>> {
        None
    }

    /// Raw projects return None while building the initial file projection.
    /// Published module identity for this project's exact selected revision.
    fn selected_module_name(&self, _file: &ProjectFile) -> io::Result<Option<String>> {
        Ok(None)
    }

    /// Resolve a published module using the caller's existing store read.
    /// Implementations backed by the analyzer store must reuse this connection.
    fn selected_module_name_with_conn(
        &self,
        _conn: &dyn crate::analyzer::pinned_reads::PinnedSelectionReads,
        file: &ProjectFile,
    ) -> io::Result<Option<String>> {
        self.selected_module_name(file)
    }

    /// Whether the selected generation lists a target root.
    fn selected_configuration_lists_path(&self, path: &Path) -> bool {
        self.root().join(path).is_file()
    }

    /// Immutable selected configuration storage charged by the naming owner.
    fn selected_configuration_retained_bytes(&self) -> usize {
        0
    }

    /// Exact bytes of a configuration input. A store-backed project answers
    /// from the configuration its generation selected (the build capture, then
    /// the published store) and never from the live filesystem. A project that
    /// is not store-backed has no generations, so its own files are the
    /// authority.
    fn selected_configuration_bytes(&self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        match self.read_file_snapshot(&ProjectFile::new(self.root(), path)) {
            Ok(snapshot) => Ok(Some(snapshot.bytes().to_vec())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Read optional configuration using an existing store read. Store-backed
    /// projects select retained bytes through this connection, including absence.
    fn configuration_source_with_conn(
        &self,
        _conn: &dyn crate::analyzer::pinned_reads::PinnedSelectionReads,
        relative_path: &Path,
    ) -> io::Result<Option<String>> {
        let Some(file) = self.file_by_rel_path(relative_path) else {
            return Ok(None);
        };
        self.read_source(&file).map(Some)
    }

    /// How much of the workspace under [`Project::root`] this project exposes.
    ///
    /// A project built over an explicitly named set of files answers
    /// [`ProjectCoverage::Subset`]; everything that walks the workspace keeps
    /// the whole-workspace default. Cross-file tool answers publish the subset
    /// descriptor so a caller can tell a scoped answer from a workspace one.
    fn coverage(&self) -> ProjectCoverage {
        ProjectCoverage::Whole
    }
    fn workspace_root_for_file(&self, file: &ProjectFile) -> PathBuf {
        let _ = file;
        self.root().to_path_buf()
    }
    fn analyzer_languages(&self) -> BTreeSet<Language>;
    fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>>;
    /// Visible immediate file and directory entries from this project's authoritative view.
    /// Disk enumeration owners override this to avoid a workspace walk.
    fn directory_entries(&self, parent: &Path) -> io::Result<BTreeSet<ProjectFile>> {
        let mut entries = BTreeSet::new();
        for file in self.authoritative_files()? {
            let mut path = file.rel_path();
            while let Some(ancestor) = path.parent() {
                if ancestor == parent {
                    entries.insert(ProjectFile::new(self.root(), path));
                    break;
                }
                path = ancestor;
            }
        }
        Ok(entries)
    }

    /// Recheck membership against the current project view without using a
    /// cached or constructor-seeded listing.
    fn authoritative_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
        self.all_files()
    }
    /// The same recheck as [`Project::authoritative_files`], with the
    /// omissions from that enumeration. The default keeps the historical
    /// split: a fresh file set, then whatever `all_files_with_omissions`
    /// returns, which may be a cached or request-shared listing.
    fn authoritative_files_with_omissions(&self) -> io::Result<SharedWorkspaceFileListing> {
        Ok(SharedWorkspaceFileListing::new(
            Arc::new(self.authoritative_files()?),
            Arc::clone(self.all_files_with_omissions()?.omissions()),
        ))
    }
    /// Share one immutable whole-workspace listing when the project owns a
    /// listing cache. The default preserves custom project implementations.
    fn all_files_shared(&self) -> io::Result<Arc<BTreeSet<ProjectFile>>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        self.all_files().map(Arc::new)
    }
    /// Read cached omissions without starting a workspace walk. None means
    /// completeness cannot be certified from this project on a point update.
    fn cached_omissions_if_available(&self) -> io::Result<Option<Arc<Vec<WorkspaceFileOmission>>>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        Ok(None)
    }
    fn cached_listing_if_available(&self) -> io::Result<Option<SharedWorkspaceFileListing>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        Ok(None)
    }
    /// Structural Unknown receipts cannot become certified just by waiting.
    fn listing_receipt_structurally_unknown(&self) -> bool {
        false
    }

    /// Whether the entry at `rel_path` is itself a symbolic link, without
    /// following it (an lstat beneath the workspace root). An absent entry is
    /// not a link. An error means this view cannot classify the entry, and a
    /// caller that needs the answer treats the entry as unclassified. The
    /// default cannot classify.
    fn entry_is_symlink(&self, _rel_path: &Path) -> io::Result<bool> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this project view cannot classify a path without following links",
        ))
    }

    /// Whether every observation of this project's workspace listing is a
    /// fresh enumeration of the disk made by the observing call, as opposed
    /// to a read of a listing that file events maintain between calls, a
    /// frozen inventory or a held revision. Only the owner of such a project
    /// can say that the listing it published in an update was enumerated by
    /// that update (the Manual update contract). The default is false: an
    /// unknown project is never trusted to have enumerated its listing.
    fn enumerates_listing_per_observation(&self) -> bool {
        false
    }

    /// Retained proof only; callers first perform outer-update validation.
    /// Custom selections without this proof use full observation.
    fn membership_point_observation(
        &self,
        _listing: &SharedWorkspaceFileListing,
    ) -> Option<WorkspaceMembershipPointObservation> {
        None
    }

    fn cached_analyzable_files_from(
        &self,
        _files: &BTreeSet<ProjectFile>,
        _language: Language,
    ) -> io::Result<Option<BTreeSet<ProjectFile>>> {
        let _project_read = listing_read(self);
        Ok(None)
    }
    fn all_files_with_omissions(&self) -> io::Result<SharedWorkspaceFileListing> {
        let _read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        let files = self.all_files_shared()?;
        let omissions = Arc::new(vec![WorkspaceFileOmission {
            link_target: None,
            path: PathBuf::new(),
            reason: WorkspaceFileOmissionReason::Unknown,
            bounded: None,
        }]);
        let certified = super::project_reads::without_project_reads(|| {
            self.configuration_listing_omissions_complete()
        });
        publish_omission_evidence(certified, Arc::clone(&omissions), None);
        Ok(SharedWorkspaceFileListing::new(files, omissions))
    }
    /// Whether this project's listing accounts for entries it cannot enumerate,
    /// including symbolic links. Unknown producers cannot prove empty scopes.
    fn configuration_listing_omissions_complete(&self) -> bool {
        record_omission_certification(self.as_project(), false);
        false
    }
    /// Whole-workspace file listings this project instance has performed --
    /// the per-instance complexity signal pinned by the issue #1325 regression
    /// tests. Per-instance rather than process-global so a test measures only
    /// its own project's walks: background threads from other analyzers in the
    /// same process (watchers, GC) cannot bleed into the window (the #1099
    /// lesson applied to walk counting).
    fn workspace_file_listing_count(&self) -> usize {
        0
    }
    fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>>;

    /// Filter a caller-owned whole-workspace listing for one language.
    ///
    /// Workspace construction uses this hook to let every language delegate
    /// share one build-scoped listing. Projects with additional membership
    /// rules override it; the default selects files by their recognized
    /// language from the supplied set without enumerating the workspace.
    fn analyzable_files_from(
        &self,
        files: &BTreeSet<ProjectFile>,
        language: Language,
    ) -> io::Result<BTreeSet<ProjectFile>> {
        let _project_read = listing_read(self);
        publish_file_set(self.as_project(), files)?;
        Ok(files_for_language(files, language, ProjectFile::language))
    }
    fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile>;

    /// Observe the selected logical view without recording a dependency.
    fn observe_rel_path(&self, rel_path: &Path) -> PathObservation {
        PathObservation {
            workspace_rel: rel_path.to_owned(),
            observed_root: Some(self.root().to_owned()),
            kind: super::project_reads::workspace_path_kind(self.root(), rel_path),
        }
    }

    fn observe_absolute_path(&self, absolute: &Path) -> io::Result<PathObservation> {
        let rel = absolute
            .strip_prefix(self.root())
            .map_err(|_| contained_read::refuse(absolute))?;
        validate_authority_rel(rel)?;
        Ok(self.observe_rel_path(rel))
    }

    /// Resolve a lexical workspace coordinate for `absolute`. Physical leaf
    /// admission is separate from authority over the coordinate.
    fn workspace_coordinate(&self, absolute: &Path) -> io::Result<PathBuf> {
        let rel = absolute
            .strip_prefix(self.root())
            .map_err(|_| contained_read::refuse(absolute))?;
        validate_authority_rel(rel)?;
        Ok(self.root().join(rel))
    }

    fn path_kind(&self, rel_path: &Path) -> WorkspacePathKind {
        let _read = self
            .project_read_slot()
            .map(|slot| slot.path(self.as_project(), rel_path));
        let observed = self.observe_rel_path(rel_path);
        publish_path_observation(self.root(), &observed, false);
        observed.kind
    }

    fn lookup_literal(&self, rel_path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
        let _read = self
            .project_read_slot()
            .map(|slot| slot.path(self.as_project(), rel_path));
        let Some(rel_path) = crate::analyzer_owned_paths::normalize_relative(rel_path) else {
            return (None, WorkspacePathKind::Refused);
        };
        if !self.admits_source_path(&rel_path) {
            super::project_reads::publish_path_refused(self.root(), &rel_path);
            return (None, WorkspacePathKind::Refused);
        }
        let file = self.file_by_rel_path(&rel_path);
        let mut observed = self.observe_rel_path(&rel_path);
        if file.is_some() {
            observed.kind = WorkspacePathKind::File;
        }
        publish_path_observation(self.root(), &observed, false);
        (file, observed.kind)
    }

    fn observe_directory(&self, rel_path: &Path) -> WorkspacePathKind {
        let _read = self
            .project_read_slot()
            .map(|slot| slot.directory(self.as_project(), rel_path));
        let mut observed = self.observe_rel_path(rel_path);
        if !matches!(
            observed.kind,
            WorkspacePathKind::Directory
                | WorkspacePathKind::Refused
                | WorkspacePathKind::Indeterminate
        ) {
            observed.kind = match self.all_files() {
                Ok(files)
                    if files
                        .iter()
                        .any(|file| strict_descendant(file.rel_path(), rel_path)) =>
                {
                    WorkspacePathKind::Directory
                }
                Ok(_) => observed.kind,
                Err(_) => WorkspacePathKind::Indeterminate,
            };
        }
        publish_path_observation(self.root(), &observed, false);
        publish_directory_kind(observed.kind);
        observed.kind
    }

    /// Whether the workspace could hold a directory at `rel_path` (the empty
    /// path meaning the workspace root itself).
    ///
    /// This exists so callers that only need "is this target a container?" can
    /// ask it without materializing the whole workspace file set. The answer is
    /// allowed to be conservative in one direction only: `false` is
    /// authoritative - no workspace file lives beneath `rel_path` - while
    /// `true` merely means a listing is worth computing. Callers must therefore
    /// still treat an empty listing as "not a directory", exactly as they do
    /// when they filter the file set themselves.
    ///
    /// The typed observation decides first; a kind that is neither a directory
    /// nor a refusal falls back to scanning `all_files()`, the semantics every
    /// caller had before the pre-check existed. Filesystem-backed projects
    /// override `observe_directory` with a single `stat` (#1325).
    fn has_directory(&self, rel_path: &Path) -> bool {
        self.observe_directory(rel_path) == WorkspacePathKind::Directory
    }

    fn file_by_abs_path(&self, abs_path: &Path) -> Option<ProjectFile> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.absolute_path(self.as_project(), abs_path));
        let rel_path = relative_path_under_root(abs_path, self.root())?;
        self.file_by_rel_path(&rel_path)
    }

    fn file_by_abs_path_allow_missing(&self, abs_path: &Path) -> Option<ProjectFile> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.absolute_path(self.as_project(), abs_path));
        let rel_path = relative_path_under_root(abs_path, self.root())?;
        if !self.admits_source_path(&rel_path) {
            return None;
        }
        // The coordinate is accepted even when absent, but what the view says
        // about it is still a read of this project.
        if let Ok(observed) = self.observe_absolute_path(abs_path) {
            publish_path_observation(self.root(), &observed, false);
        }
        Some(ProjectFile::new(self.root().to_path_buf(), rel_path))
    }

    /// Immutable projects use only the lexical namespace, never disk Git state.
    fn analyzer_owned_paths(&self) -> Arc<AnalyzerOwnedPaths> {
        Arc::new(AnalyzerOwnedPaths::lexical_namespace(self.root()))
    }

    /// Why `relative` is not admitted as workspace source, or `None` when it
    /// is. This is the one method every project type overrides; admission is
    /// derived from it. Classification is namespace-only: it never stats or
    /// opens the requested path, so an owned path that does not exist yet is
    /// refused exactly like one that does.
    fn source_path_refusal(&self, relative: &Path) -> Option<SourcePathRefusal> {
        let Some(relative) = crate::analyzer_owned_paths::normalize_relative(relative) else {
            return Some(SourcePathRefusal::Unresolvable);
        };
        self.analyzer_owned_paths()
            .classify(&self.root().join(relative))
            .map(SourcePathRefusal::Owned)
    }

    /// Derived from [`Project::source_path_refusal`]; never overridden.
    fn admits_source_path(&self, relative: &Path) -> bool {
        self.source_path_refusal(relative).is_none()
    }

    /// Enforce source-path admission before reading. An owned path fails with
    /// a typed [`AnalyzerOwnedRefusal`](crate::analyzer_owned_paths::AnalyzerOwnedRefusal);
    /// a live containment refusal (such as a symlink leaving the workspace) is
    /// propagated intact instead of being flattened into an ownership error.
    fn check_source_read_admission(&self, relative: &Path) -> io::Result<()> {
        check_lexical_source_read_admission(self, relative)
    }

    /// Analysis owns configuration parsing; core receives resolved directories.
    fn configure_generated_directories(&self, _directories: &[PathBuf]) {}

    fn persistence_root(&self) -> Option<&Path> {
        Some(self.root())
    }

    fn is_gitignored(&self, _rel_path: &Path) -> bool {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.git_ignore(self.as_project(), _rel_path));
        let observed = self.observe_rel_path(_rel_path);
        publish_path_observation(self.root(), &observed, false);
        publish_git_ignore_presence_only();
        false
    }

    /// Whether `.bifrostignore` excludes this path from code intelligence.
    /// Unlike [`Project::is_gitignored`], this does not describe membership in
    /// [`Project::all_files`]: matching paths remain in the file-tool view.
    fn is_bifrostignored(&self, _rel_path: &Path) -> Result<bool, IgnoreObservationError> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.ignore_rules(self.as_project()));
        publish_ignore_rules(BifrostIgnoreMatcher::empty_rules_digest());
        Ok(false)
    }

    /// Recorded exact-path absence probe for non-indexed targets (e.g. non-`.rs`
    /// `#[path]`/`include!` module candidates). Fails closed to
    /// [`ProjectPathAbsence::PresentOrUnproven`] unless the project can certify
    /// the path is absent, not ignored by `.bifrostignore` or `.gitignore`,
    /// not behind a symlink/omission, and free of case-fold collisions.
    fn probe_exact_path_absence(&self, _rel_path: &Path) -> ProjectPathAbsence {
        ProjectPathAbsence::PresentOrUnproven
    }

    /// Observe exact absence for one selected read fence in an explicitly
    /// owned observation window. Sources without such an observation fall
    /// back to their ordinary physical or revision probe.
    ///
    /// A consumer may retain a request-pinned subreceipt only within its
    /// selected fence, and must mark any enclosing result that consumes it as
    /// execution dependent so request-wide caches cannot carry it into a
    /// different fence. Other read channels remain intact.
    fn probe_exact_path_absence_in_window(&self, rel_path: &Path) -> ProjectPathAbsence {
        self.probe_exact_path_absence(rel_path)
    }

    /// Refusal-aware absence observation for a selected path (Pin D1,
    /// #14723): whether this project's authoritative view selects a file at
    /// `rel_path` right now. A contained-read refusal is
    /// [`SelectedPathAbsence::Unavailable`] and an operational failure is
    /// [`SelectedPathAbsence::Unknown`]; neither may be read as absence, so an
    /// old `PathAbsent` receipt cannot replay after a disk refusal. The
    /// default fails closed to `Unknown`.
    fn probe_selected_path_absence(&self, _rel_path: &Path) -> SelectedPathAbsence {
        SelectedPathAbsence::Unknown
    }

    /// Prove that a containment refusal from a bounded metadata read was
    /// caused by this authority's fixed membership, rather than an unsafe path.
    /// Other project views cannot infer this from selected-path absence alone.
    fn probe_fixed_metadata_nonmember(&self, _rel_path: &Path) -> SelectedPathAbsence {
        SelectedPathAbsence::Unknown
    }

    /// Observe custom selection and per-path overrides without assuming filesystem rules.
    fn ignore_observation_for_files(
        &self,
        files: &BTreeSet<ProjectFile>,
    ) -> Result<IgnoreObservation, IgnoreObservationError> {
        let ignored = files
            .iter()
            .map(|file| self.is_bifrostignored(file.rel_path()))
            .collect::<Result<Vec<_>, _>>()?;
        let mut selected = BTreeSet::new();
        for language in Language::ANALYZABLE {
            selected.extend(
                self.analyzable_files_from(files, language)
                    .map_err(|cause| {
                        IgnoreObservationError::new(
                            self.root(),
                            IgnoreObservationOperation::Listing,
                            cause,
                        )
                    })?,
            );
        }
        // Selection succeeded. A custom owner may still be unable to certify
        // its rules for reuse; that does not make the selected paths unknown.
        let rules_evidence = match self.ignore_rules_digest() {
            Ok(digest) => IgnoreRulesEvidence::Known(digest),
            Err(cause) => IgnoreRulesEvidence::Unavailable(IgnoreObservationError::new(
                self.root(),
                IgnoreObservationOperation::Matcher,
                cause,
            )),
        };
        Ok(IgnoreObservation {
            ignored,
            selected,
            rules_evidence,
        })
    }

    /// Whether a watcher coordinate requires enumeration to retain omission evidence.
    #[cfg(windows)]
    fn watcher_path_requires_listing_refresh(&self, _file: &ProjectFile) -> bool {
        false
    }

    /// Drop any cached whole-workspace file listing so the next `all_files`
    /// reflects the filesystem again. Observers of workspace change (the
    /// session file watcher, explicit refresh paths) call this; projects
    /// without a listing cache ignore it.
    fn invalidate_cached_file_listing(&self) {}

    /// Revision of changes published by the mutable project-view owner.
    /// Observers publish disk changes through invalidation; consumers needing
    /// current disk state validate authoritative inputs at their boundary.
    fn view_stamp(&self) -> Option<ProjectViewStamp> {
        None
    }

    /// The Git blob identity this view pins for `file` when it is an immutable
    /// revision image.
    ///
    /// A mutable live project answers `None`: its source identity comes from
    /// the working tree, and the live path map is the authority. A tree-backed
    /// view answers with its own inventory OID, so a request that clones an
    /// analyzer onto that view reads the tree's bytes rather than the checkout's.
    fn revision_blob_oid(&self, _file: &ProjectFile) -> Option<Oid> {
        None
    }

    /// Byte length of the revision blob selected for `file`, when this
    /// project can answer from its object database without reading the blob
    /// contents. A wrapper may answer from a matching pinned source record;
    /// projects without either authority return `None`.
    fn revision_blob_size_bytes(&self, _file: &ProjectFile) -> io::Result<Option<u64>> {
        Ok(None)
    }

    /// Process-local revisions certifying this getter's file listing and
    /// inventory certificate inputs. Every mutable listing owner participates;
    /// a request may reuse a listing only while the complete vector stays equal.
    /// This covers owner-published changes, including observer invalidations.
    /// Unnotified disk edits require an authoritative input check at the request
    /// boundary. Configuration, source bytes and persisted identity have their
    /// own authority checks.
    /// `None` means uncertified and forbids memo admission. Immutable owners
    /// also need explicit stable view identity; an empty vector provides no
    /// identity evidence and does not permit memo admission.
    fn file_listing_stamp(&self) -> Option<Vec<ProjectViewStamp>> {
        self.view_stamp().map(|stamp| vec![stamp])
    }

    /// Whether the exact reported name exists, including omitted entries.
    fn has_exact_directory_entry(&self, file: &ProjectFile) -> io::Result<bool> {
        Ok(self
            .directory_entries(file.rel_path().parent().expect("file parent"))?
            .contains(file))
    }

    /// Patch an exact member already admitted by the directory view.
    fn update_cached_listing_for_resolved_path(&self, file: &ProjectFile) -> bool {
        self.update_cached_listing_for_path(file.rel_path())
    }

    /// Update a cached whole-workspace listing for one created, removed or
    /// renamed path without walking the workspace. Returns `false` when the
    /// project cannot decide that path alone, and the caller then invalidates
    /// the listing instead. Projects without a listing cache return `false`.
    fn update_cached_listing_for_path(&self, _rel_path: &Path) -> bool {
        false
    }

    /// Remove confirmed missing paths in one cached-listing update. Returns
    /// false when omissions or directory membership require a fresh listing.
    fn update_cached_listing_for_removed_paths(&self, _files: &[ProjectFile]) -> bool {
        false
    }

    /// Drop the cached listing when a cached symlink omission's reason or
    /// target no longer matches. A target can change with no event on the
    /// link, so this rechecks the links that `changed` can affect, and every
    /// link whose target lies outside the workspace or did not resolve.
    /// Projects without a listing cache do nothing.
    fn revalidate_symlink_omissions(&self, _changed: &BTreeSet<ProjectFile>) {}

    fn open_disk_file(&self, file: &ProjectFile) -> io::Result<std::fs::File> {
        open_disk_source(file)
    }

    fn read_disk_bytes(&self, file: &ProjectFile) -> io::Result<Vec<u8>> {
        read_open_file(self.open_disk_file(file)?)
    }

    /// Read the source text of `file`. Default reads from disk and decodes it
    /// with [`decode_source_bytes`].
    fn read_source(&self, file: &ProjectFile) -> io::Result<String> {
        match self.project_read_slot() {
            Some(slot) => slot
                .source(
                    self.as_project(),
                    file,
                    || read_disk_source_snapshot(file),
                    |source| Some(source.oid()),
                )
                .map(|snapshot| snapshot.source().to_owned()),
            None => decode_source_bytes(read_disk_source_bytes(file)?),
        }
    }

    /// Read source only when it fits in `max_bytes`, without allocating the
    /// rest of an oversized on-disk file. `None` means the source exceeded
    /// the caller's limit.
    fn read_source_limited(
        &self,
        file: &ProjectFile,
        max_bytes: usize,
    ) -> io::Result<Option<String>> {
        match self.project_read_slot() {
            Some(slot) => slot
                .source(
                    self.as_project(),
                    file,
                    || read_disk_source_snapshot_limited(file, max_bytes),
                    |source| source.as_ref().map(ProjectSourceSnapshot::oid),
                )
                .map(|snapshot| snapshot.map(|snapshot| snapshot.source().to_owned())),
            None => read_disk_source_bytes_limited(file, max_bytes)?
                .map(decode_source_bytes)
                .transpose(),
        }
    }

    /// Capture raw bytes without source decoding. Custom text readers retain
    /// their supplied UTF-8 identity by default.
    fn read_file_snapshot(&self, file: &ProjectFile) -> io::Result<ProjectFileSnapshot> {
        self.read_source(file)
            .map(|source| ProjectFileSnapshot::disk(source.into_bytes()))
    }

    /// Capture source text and its disk identity in one read.
    ///
    /// The default preserves custom `read_source` implementations and hashes
    /// their supplied UTF-8 text. Disk-backed projects override this to retain
    /// the raw byte identity before decoding.
    fn read_source_snapshot(&self, file: &ProjectFile) -> io::Result<ProjectSourceSnapshot> {
        self.read_file_snapshot(file)?.decode()
    }

    /// Capture one source snapshot only when it fits in `max_bytes`.
    ///
    /// `None` means the exact snapshot exceeded the limit. Implementations
    /// must decide that before returning source text to parser clients.
    fn read_source_snapshot_limited(
        &self,
        file: &ProjectFile,
        max_bytes: usize,
    ) -> io::Result<Option<ProjectSourceSnapshot>> {
        self.read_source_limited(file, max_bytes)
            .map(|source| source.map(ProjectSourceSnapshot::disk))
    }

    /// The byte length of a regular workspace file, proved without reading its
    /// contents. `Ok(None)` when the path is absent. A project that cannot
    /// prove the size without a read returns an `Unsupported` error, and the
    /// bounded caller falls back to its own limited read.
    fn source_len(&self, _file: &ProjectFile) -> io::Result<Option<u64>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this project cannot prove a source size without reading it",
        ))
    }

    /// Monotonic process-local generation for source that can change behind
    /// an analyzer. Every analyzer memo relies on this invariant: content the
    /// analyzer can observe changes only with a new analyzer, a replaced memo
    /// bundle, or an advance of this generation. Immutable/disk projects use
    /// zero because analyzer updates already create a fresh cache owner.
    /// Neither zero nor nonzero is a test of a project's capabilities.
    ///
    /// Inputs that change in place without a new analyzer (a runtime provider
    /// snapshot, a model publication, a withdrawn source) advance the separate
    /// [`analyzer_input_epoch`] instead; memos that read those inputs consult
    /// it (#14817). It is not folded in here, because this generation also
    /// judges whether an in-flight operation's inputs moved, and a publication
    /// in one workspace must not fail another workspace's operations.
    fn analysis_generation(&self) -> u64 {
        0
    }
}

/// Advances whenever an analyzer's inputs change in place, without a new
/// analyzer: a Python runtime provider snapshot installed on the live
/// selection, a semantic-model publication that changes the active models, or
/// a corrupt source publication withdrawn from the store (#14817).
static ANALYZER_INPUT_EPOCH: AtomicU64 = AtomicU64::new(0);

/// The process-wide count of in-place analyzer input changes. Memos that read
/// those inputs key on it or compare it on a hit. It is process-local and must
/// never enter a persisted key.
pub fn analyzer_input_epoch() -> u64 {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(epoch) = TEST_INPUT_EPOCH.with(std::cell::Cell::get) {
        return epoch;
    }
    ANALYZER_INPUT_EPOCH.load(Ordering::Acquire)
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static TEST_INPUT_EPOCH: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Isolate this test thread from unrelated process-wide input changes.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct IsolatedInputEpochForTest {
    _not_send: std::marker::PhantomData<std::rc::Rc<()>>,
}

#[cfg(any(test, feature = "test-support"))]
impl IsolatedInputEpochForTest {
    pub fn new() -> Self {
        TEST_INPUT_EPOCH.with(|epoch| {
            assert!(epoch.get().is_none(), "input epoch already isolated");
            epoch.set(Some(ANALYZER_INPUT_EPOCH.load(Ordering::Acquire)));
        });
        Self {
            _not_send: std::marker::PhantomData,
        }
    }

    pub fn advance(&self) {
        TEST_INPUT_EPOCH.with(|epoch| {
            epoch.set(Some(epoch.get().expect("input epoch is not isolated") + 1));
        });
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Default for IsolatedInputEpochForTest {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for IsolatedInputEpochForTest {
    fn drop(&mut self) {
        TEST_INPUT_EPOCH.with(|epoch| epoch.set(None));
    }
}

/// Record that analyzer inputs changed in place, after the change is visible.
/// Memos keyed by or compared on [`Project::analysis_generation`] retire.
pub fn advance_analyzer_input_epoch() {
    ANALYZER_INPUT_EPOCH.fetch_add(1, Ordering::AcqRel);
}

fn disk_has_exact_directory_entry(file: &ProjectFile) -> io::Result<bool> {
    for entry in std::fs::read_dir(file.abs_path().parent().expect("file parent"))? {
        if entry?.file_name() == file.rel_path().file_name().expect("file name") {
            return Ok(true);
        }
    }
    Ok(false)
}

// Git repositories are enumerated by native Git. A directory walk is rooted
// at the explicitly selected workspace, including the all-hidden Git fallback.
// Keep this boundary shared by inventory and directory-entry observations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WorkspaceEnumeration {
    Git,
    Walk,
}

fn workspace_walk_builder(root: &Path) -> WalkBuilder {
    let mut builder = WalkBuilder::new(root);
    builder
        .hidden(false)
        .ignore(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .parents(false)
        .require_git(false);
    builder
}

fn disk_directory_entries(
    project: &dyn Project,
    parent: &Path,
) -> io::Result<BTreeSet<ProjectFile>> {
    let snapshot = directory_git_snapshot(project.root())?;
    disk_directory_entries_with_snapshot(project, parent, snapshot.as_ref())
}

struct DirectoryGitSnapshot {
    repo: git2::Repository,
    membership: crate::gitblob::WorkingTreeMembership,
}

impl std::fmt::Debug for DirectoryGitSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectoryGitSnapshot")
            .field("repo_path", &self.repo.path())
            .field("workdir", &self.repo.workdir())
            .field("membership", &"snapshot held")
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
fn directory_snapshot_counts() -> &'static Mutex<std::collections::HashMap<PathBuf, usize>> {
    static COUNTS: std::sync::OnceLock<Mutex<std::collections::HashMap<PathBuf, usize>>> =
        std::sync::OnceLock::new();
    COUNTS.get_or_init(Default::default)
}

/// Count Git membership initializations for a particular construction root.
#[cfg(any(test, feature = "test-support"))]
pub fn measure_directory_git_snapshots<T>(root: &Path, run: impl FnOnce() -> T) -> (T, usize) {
    struct Remove<'a>(&'a Path);
    impl Drop for Remove<'_> {
        fn drop(&mut self) {
            directory_snapshot_counts().lock().unwrap().remove(self.0);
        }
    }
    assert!(
        directory_snapshot_counts()
            .lock()
            .unwrap()
            .insert(root.to_path_buf(), 0)
            .is_none()
    );
    let guard = Remove(root);
    let result = run();
    let count = directory_snapshot_counts().lock().unwrap()[root];
    drop(guard);
    (result, count)
}

fn directory_git_snapshot(root: &Path) -> io::Result<Option<DirectoryGitSnapshot>> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(count) = directory_snapshot_counts().lock().unwrap().get_mut(root) {
        *count += 1;
    }
    crate::gitblob::discover(root)
        .map(|repo| {
            let membership =
                crate::gitblob::WorkingTreeMembership::new(&repo).map_err(io::Error::other)?;
            Ok(DirectoryGitSnapshot { repo, membership })
        })
        .transpose()
}

fn disk_directory_entries_with_snapshot(
    project: &dyn Project,
    parent: &Path,
    snapshot: Option<&DirectoryGitSnapshot>,
) -> io::Result<BTreeSet<ProjectFile>> {
    let root = project.root();
    let owned = project.analyzer_owned_paths();
    let repo = snapshot.map(|snapshot| &snapshot.repo);
    let mut files = BTreeSet::new();
    let directory = root.join(parent);
    let scope = directory.clone();
    // Start at the workspace so nested reads inherit its ignore layers. Prune
    // sibling subtrees rather than enabling above-root parent ignore files.
    for entry in workspace_walk_builder(root)
        .max_depth(Some(parent.components().count() + 1))
        .git_ignore(repo.is_none())
        .git_global(repo.is_none())
        .git_exclude(repo.is_none())
        .filter_entry(move |entry| {
            scope.starts_with(entry.path()) || entry.path().parent() == Some(scope.as_path())
        })
        .build()
    {
        let entry = entry.map_err(io::Error::other)?;
        if entry.path().parent() != Some(directory.as_path()) {
            continue;
        }
        let path = entry.path();
        if !entry
            .file_type()
            .is_some_and(|kind| kind.is_file() || kind.is_dir())
            || owned.contains(path)
        {
            continue;
        }
        let relative = path
            .strip_prefix(root)
            .expect("directory entry belongs to project");
        if relative.to_str().is_none() {
            continue;
        }
        // Git point membership accepts files, not directory containers.
        // Keep containers traversable; the final file probe still enforces
        // ignored paths and nested-repository membership.
        if let Some(repo) = repo
            && entry.file_type().is_some_and(|kind| kind.is_file())
        {
            let workdir = repo
                .workdir()
                .ok_or_else(|| io::Error::other("repository has no working directory"))?;
            let workdir_relative = path.strip_prefix(workdir).map_err(io::Error::other)?;
            if !snapshot
                .expect("repository membership")
                .membership
                .contains(workdir_relative)
                .map_err(io::Error::other)?
            {
                continue;
            }
        }
        files.insert(ProjectFile::new(root, relative));
    }
    Ok(files)
}

/// Resolve reported updates, retrying against fresh membership when needed.
///
/// `explicitly_read` names analyzer-owned inputs that a reader opens by path
/// even when the project's ignore rules omit them from enumeration, such as a
/// build file a language captures as configuration. An omitted entry named by
/// `explicitly_read` is admitted under its exact spelling without refreshing
/// the listing: it is an input, not a workspace member.
pub fn resolve_update_paths_with_refresh(
    project: &dyn Project,
    changed: &BTreeSet<ProjectFile>,
    listing: &mut SharedWorkspaceFileListing,
    explicitly_read: &dyn Fn(&ProjectFile) -> bool,
) -> io::Result<BTreeSet<ProjectFile>> {
    let previous = listing.clone();
    resolve_update_paths_with_listing_refresh(
        project,
        changed,
        &previous,
        listing,
        explicitly_read,
        || project.all_files_with_omissions(),
    )
}

/// Keep the refreshed listing and its own ignore observation together.
pub fn resolve_observed_update_paths_with_refresh(
    project: &dyn Project,
    changed: &BTreeSet<ProjectFile>,
    previous: &SharedWorkspaceFileListing,
    observed: &mut ObservedWorkspaceFileListing,
    explicitly_read: &dyn Fn(&ProjectFile) -> bool,
) -> io::Result<BTreeSet<ProjectFile>> {
    observed.omission_digest = None;
    resolve_update_paths_with_listing_refresh(
        project,
        changed,
        previous,
        &mut observed.listing,
        explicitly_read,
        || {
            // The owner's refresh always publishes, even if a reader refilled
            // the slot the invalidation emptied.
            let refreshed =
                publishing_workspace_listing(|| project.all_files_with_ignore_observation())?;
            observed.ignore_observation = refreshed.ignore_observation;
            observed.selection = refreshed.selection;
            Ok(refreshed.listing)
        },
    )
}

fn listed_descendants<'a>(
    listing: &'a BTreeSet<ProjectFile>,
    root: &'a Path,
    prefix: &'a Path,
) -> impl Iterator<Item = &'a ProjectFile> {
    let valid = !prefix.as_os_str().is_empty()
        && prefix
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)));
    listing
        .range(ProjectFile::new(root, if valid { prefix } else { Path::new("") })..)
        .take_while(move |file| valid && file.root() == root && file.rel_path().starts_with(prefix))
        .filter(move |file| file.rel_path() != prefix)
}

fn resolve_update_paths_with_listing_refresh(
    project: &dyn Project,
    changed: &BTreeSet<ProjectFile>,
    previous: &SharedWorkspaceFileListing,
    listing: &mut SharedWorkspaceFileListing,
    explicitly_read: &dyn Fn(&ProjectFile) -> bool,
    mut refresh_listing: impl FnMut() -> io::Result<SharedWorkspaceFileListing>,
) -> io::Result<BTreeSet<ProjectFile>> {
    let (resolved, mut refresh, explicit_inputs) = resolve_update_paths_with_explicit_inputs(
        project,
        changed,
        listing.files(),
        explicitly_read,
    )?;
    let mut aliases = BTreeSet::new();
    if !changed.is_empty() {
        // New aliases in the fresh listing are already reported as changed.
        // Only the old listing can identify aliases whose stale facts survive
        // a deletion or retarget before this update.
        aliases.extend(previous.aliases().always.iter().cloned());
        for path in resolved.iter().chain(changed) {
            if let Some(found) = previous.aliases().by_path.get(&path.abs_path()) {
                aliases.extend(found.iter().cloned());
            }
        }
    }
    #[cfg(windows)]
    {
        refresh |= changed
            .iter()
            .any(|file| project.watcher_path_requires_listing_refresh(file));
    }
    // Patch watcher deletions before capture so removed configuration inputs
    // leave cached membership without walking the workspace again.
    let mut patched = false;
    let mut removed = Vec::new();
    for file in &resolved {
        if !listing.files().contains(file) {
            continue;
        }
        // Inspect the entry itself, not its target. Only a regular file stays
        // listed; symlinks and every other non-regular entry need a walk.
        match file.abs_path().symlink_metadata() {
            Ok(metadata) if !metadata.file_type().is_file() => refresh = true,
            Ok(_) => {}
            // A former child of a directory that became a file is gone too.
            Err(error) if crate::path_utils::is_removed_path_error(&error) => {
                removed.push(file.clone())
            }
            Err(error) => return Err(error),
        }
    }
    if !removed.is_empty() {
        if project.update_cached_listing_for_removed_paths(&removed) {
            patched = true;
        } else {
            refresh = true;
        }
    }
    let removed_paths = removed
        .iter()
        .map(|file| file.rel_path())
        .collect::<BTreeSet<_>>();
    for file in resolved
        .iter()
        .filter(|file| !listing.files().contains(*file) && !explicit_inputs.contains(*file))
    {
        // A directory deletion or replacement may name only the directory.
        // Its former children are not in `resolved`, so re-list unless the
        // batch already accounts for every child. Omissions have no batch
        // removal and always need enumeration.
        if listed_descendants(listing.files(), file.root(), file.rel_path())
            .any(|listed| !removed_paths.contains(listed.rel_path()))
            || listing
                .omissions()
                .iter()
                .any(|omission| omission.path.starts_with(file.rel_path()))
        {
            refresh = true;
        }
    }
    for file in resolved.iter().filter(|file| {
        !listing.files().contains(*file)
            && matches!(
                project.observe_rel_path(file.rel_path()).kind,
                super::project_reads::WorkspacePathKind::File
                    | super::project_reads::WorkspacePathKind::Directory
                    | super::project_reads::WorkspacePathKind::Other
            )
            && !explicit_inputs.contains(*file)
    }) {
        // The directory view established the exact spelling. The project point
        // update reuses that admission and applies the cache's omission checks.
        if project.update_cached_listing_for_resolved_path(file) {
            patched = true;
        } else {
            // No cache, or membership/omission status cannot be certified alone.
            refresh = true;
        }
    }
    let (mut resolved, explicit_inputs) = if !refresh {
        if patched {
            *listing = refresh_listing()?;
        }
        (resolved, explicit_inputs)
    } else {
        project.invalidate_cached_file_listing();
        *listing = refresh_listing()?;
        let (resolved, _, explicit_inputs) = resolve_update_paths_with_explicit_inputs(
            project,
            changed,
            listing.files(),
            explicitly_read,
        )?;
        (resolved, explicit_inputs)
    };
    // `resolved` sorts an ancestor before its descendants, so a scope nested in
    // the last scanned one is already covered and is skipped.
    let mut scopes: Vec<&ProjectFile> = Vec::new();
    for file in resolved
        .iter()
        .filter(|file| !listing.files().contains(*file) && !explicit_inputs.contains(*file))
    {
        if scopes.last().is_some_and(|scope| {
            scope.root() == file.root() && file.rel_path().starts_with(scope.rel_path())
        }) {
            continue;
        }
        scopes.push(file);
    }
    let mut descendants = BTreeSet::new();
    for scope in scopes {
        descendants.extend(
            listed_descendants(previous.files(), scope.root(), scope.rel_path())
                .chain(listed_descendants(
                    listing.files(),
                    scope.root(),
                    scope.rel_path(),
                ))
                .cloned(),
        );
    }
    resolved.extend(descendants);
    resolved.extend(aliases);
    Ok(resolved)
}

/// Resolve watcher spellings before any update consumer publishes paths.
/// An unresolved existing name invalidates membership evidence; it is never admitted.
pub fn resolve_update_paths(
    project: &dyn Project,
    changed: &BTreeSet<ProjectFile>,
    listed: &BTreeSet<ProjectFile>,
) -> io::Result<(BTreeSet<ProjectFile>, bool)> {
    let (resolved, refresh, _) =
        resolve_update_paths_with_explicit_inputs(project, changed, listed, &|_| false)?;
    Ok((resolved, refresh))
}

/// Resolve update paths and report the inputs admitted despite enumeration
/// omitting them. The third set holds those paths so a caller can keep them
/// out of any listing patch.
fn resolve_update_paths_with_explicit_inputs(
    project: &dyn Project,
    changed: &BTreeSet<ProjectFile>,
    listed: &BTreeSet<ProjectFile>,
    explicitly_read: &dyn Fn(&ProjectFile) -> bool,
) -> io::Result<(BTreeSet<ProjectFile>, bool, BTreeSet<ProjectFile>)> {
    let mut resolved = BTreeSet::new();
    let mut refresh_listing = false;
    let mut explicit_inputs = BTreeSet::new();
    let mut directories = HashMap::new();
    for file in changed {
        if listed.contains(file)
            || !matches!(
                project.observe_rel_path(file.rel_path()).kind,
                super::project_reads::WorkspacePathKind::File
                    | super::project_reads::WorkspacePathKind::Directory
                    | super::project_reads::WorkspacePathKind::Other
            )
        {
            resolved.insert(file.clone());
            continue;
        }
        let result = (|| -> io::Result<_> {
            let mut path_resolved = BTreeSet::new();
            let mut canonical_parent = PathBuf::new();
            let mut missing_parent = false;
            for component in file
                .rel_path()
                .parent()
                .expect("project file has a parent")
                .components()
            {
                let candidate = ProjectFile::new(project.root(), canonical_parent.join(component));
                let entries = match directories.entry(canonical_parent.clone()) {
                    std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(project.directory_entries(&canonical_parent)?)
                    }
                };
                if entries.contains(&candidate) {
                    canonical_parent.push(component);
                    continue;
                }
                let mut matching = None;
                for entry in entries.iter() {
                    if same_file::is_same_file(candidate.abs_path(), entry.abs_path())? {
                        matching = Some(entry.rel_path().to_path_buf());
                        break;
                    }
                }
                match matching {
                    Some(parent) => canonical_parent = parent,
                    None => {
                        // Enumeration can omit an ignored directory and
                        // everything under it. An input the analyzer reads by
                        // path still reaches its exact spelling; it is not
                        // admitted as a listing member.
                        let reported =
                            ProjectFile::new(project.root(), file.rel_path().to_path_buf());
                        if explicitly_read(&reported)
                            && project.has_exact_directory_entry(&reported)?
                        {
                            explicit_inputs.insert(reported.clone());
                            path_resolved.insert(reported);
                            return Ok((path_resolved, false));
                        }
                        missing_parent = true;
                        break;
                    }
                }
            }
            if missing_parent {
                return Ok((path_resolved, true));
            }
            let canonical_file = ProjectFile::new(
                project.root(),
                canonical_parent.join(
                    file.rel_path()
                        .file_name()
                        .expect("project file has a name"),
                ),
            );
            let parent = canonical_parent.as_path();
            let entries = match directories.entry(parent.to_path_buf()) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(project.directory_entries(parent)?)
                }
            };
            if entries.contains(&canonical_file) {
                path_resolved.insert(canonical_file);
                return Ok((path_resolved, false));
            }
            // An omitted real entry is membership evidence, never a spelling
            // alias. Enumeration must retain its omission evidence. An input
            // the analyzer reads by path is the exception: ignore rules are
            // what hide it from enumeration, and its edit must still reach the
            // reader. It stays out of the listing.
            if project.has_exact_directory_entry(&canonical_file)? {
                if explicitly_read(&canonical_file) {
                    explicit_inputs.insert(canonical_file.clone());
                    path_resolved.insert(canonical_file);
                    return Ok((path_resolved, false));
                }
                return Ok((path_resolved, true));
            }
            // A directory is never listed itself; one holding listed files is a
            // directory-update scope whose spelling must resolve too.
            let mut matched = false;
            for entry in entries.iter() {
                if (listed.contains(entry)
                    || listed_descendants(listed, entry.root(), entry.rel_path())
                        .next()
                        .is_some())
                    && same_file::is_same_file(file.abs_path(), entry.abs_path())?
                {
                    path_resolved.insert(entry.clone());
                    matched = true;
                }
            }
            Ok((path_resolved, !matched))
        })();
        let (paths, refresh) = result?;
        resolved.extend(paths);
        refresh_listing |= refresh;
    }
    Ok((resolved, refresh_listing, explicit_inputs))
}

#[cfg(windows)]
fn same_windows_path_namespace(left: &Path, right: &Path) -> bool {
    use std::path::{Component, Prefix};

    fn namespace(path: &Path) -> Option<Prefix<'_>> {
        match path.components().next()? {
            Component::Prefix(prefix) => Some(prefix.kind()),
            _ => None,
        }
    }
    match (namespace(left), namespace(right)) {
        (
            Some(Prefix::Disk(left) | Prefix::VerbatimDisk(left)),
            Some(Prefix::Disk(right) | Prefix::VerbatimDisk(right)),
        ) => left.eq_ignore_ascii_case(&right),
        (
            Some(
                Prefix::UNC(left_server, left_share) | Prefix::VerbatimUNC(left_server, left_share),
            ),
            Some(
                Prefix::UNC(right_server, right_share)
                | Prefix::VerbatimUNC(right_server, right_share),
            ),
        ) => {
            let same_name = |left: &std::ffi::OsStr, right: &std::ffi::OsStr| {
                left.as_encoded_bytes()
                    .eq_ignore_ascii_case(right.as_encoded_bytes())
            };
            same_name(left_server, right_server) && same_name(left_share, right_share)
        }
        _ => false,
    }
}

fn is_nofollow_link_error(error: &io::Error) -> bool {
    #[cfg(unix)]
    return error.raw_os_error() == Some(libc::ELOOP);
    #[cfg(not(unix))]
    {
        let _ = error;
        false
    }
}

fn strict_descendant(path: &Path, parent: &Path) -> bool {
    path.strip_prefix(parent)
        .is_ok_and(|suffix| !suffix.as_os_str().is_empty())
}

fn validate_authority_rel(path: &Path) -> io::Result<()> {
    if !path
        .components()
        .all(|part| matches!(part, std::path::Component::Normal(_)))
        || path.as_os_str().as_encoded_bytes().contains(&0)
        || cfg!(windows) && path.as_os_str().as_encoded_bytes().contains(&b':')
    {
        return Err(contained_read::refuse(path));
    }
    Ok(())
}

fn read_open_file(mut file: std::fs::File) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn snapshot_from_open(opened: std::fs::File) -> io::Result<ProjectFileSnapshot> {
    #[cfg(any(test, feature = "test-support"))]
    super::project_reads::count_project_io(super::project_reads::ProjectIo::Source);
    read_open_file(opened).map(ProjectFileSnapshot::disk)
}

fn snapshot_from_open_limited(
    opened: std::fs::File,
    max_bytes: usize,
) -> io::Result<Option<ProjectSourceSnapshot>> {
    read_open_file_limited(opened, max_bytes)?
        .map(|bytes| ProjectSourceSnapshot::disk_bytes_limited(bytes, max_bytes))
        .transpose()
        .map(Option::flatten)
}

fn open_disk_source(file: &ProjectFile) -> io::Result<std::fs::File> {
    map_source_open(crate::contained_read::open_file(
        file.root(),
        file.rel_path(),
    ))
}

fn map_source_open(result: io::Result<std::fs::File>) -> io::Result<std::fs::File> {
    use crate::contained_read::NonRegularFile;
    result.map_err(|error| {
        if NonRegularFile::is(&error) {
            io::Error::new(io::ErrorKind::Unsupported, NonRegularFile)
        } else {
            error
        }
    })
}

fn read_disk_source_bytes(file: &ProjectFile) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_disk_source(file)?.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn read_disk_file_snapshot(file: &ProjectFile) -> io::Result<ProjectFileSnapshot> {
    #[cfg(any(test, feature = "test-support"))]
    super::project_reads::count_project_io(super::project_reads::ProjectIo::Source);
    read_disk_source_bytes(file).map(ProjectFileSnapshot::disk)
}

fn read_disk_source_snapshot(file: &ProjectFile) -> io::Result<ProjectSourceSnapshot> {
    read_disk_file_snapshot(file)?.decode()
}

fn read_disk_source_snapshot_limited(
    file: &ProjectFile,
    max_bytes: usize,
) -> io::Result<Option<ProjectSourceSnapshot>> {
    match read_disk_source_bytes_limited(file, max_bytes)? {
        Some(bytes) => ProjectSourceSnapshot::disk_bytes_limited(bytes, max_bytes),
        None => Ok(None),
    }
}

fn read_disk_source_bytes_limited(
    file: &ProjectFile,
    max_bytes: usize,
) -> io::Result<Option<Vec<u8>>> {
    read_open_file_limited(open_disk_source(file)?, max_bytes)
}

fn read_open_file_limited(opened: std::fs::File, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
    #[cfg(any(test, feature = "test-support"))]
    super::project_reads::count_project_io(super::project_reads::ProjectIo::Source);
    let mut source = Vec::new();
    let max = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    // An oversized file is refused from its opened handle's size, unread; the
    // bounded read below still catches one that grows after the open.
    if opened.metadata()?.len() > max {
        return Ok(None);
    }
    opened
        .take(max.saturating_add(1))
        .read_to_end(&mut source)?;
    Ok((source.len() <= max_bytes).then_some(source))
}

/// A source decoder rejected binary content, rather than failing to read it.
#[derive(Debug)]
pub struct BinarySourceRejection;

impl std::fmt::Display for BinarySourceRejection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("source contains NUL bytes")
    }
}

impl std::error::Error for BinarySourceRejection {}

/// Decode source bytes the way every disk-backed [`Project`] does: legacy
/// non-UTF-8 text is admitted lossily, and UTF-8 text is kept exactly,
/// including any raw NUL byte. Whether a NUL-bearing file may be analyzed is
/// the analyzer's source-admission decision, which needs the exact bytes to
/// prove from the grammar that every NUL is string, comment or text payload.
/// NUL-bearing bytes that are not UTF-8 are rejected as binary: their lossy
/// decoding no longer addresses the original blob, so no proof could hold.
///
/// Public because a project can obtain a file's bytes from somewhere other than
/// the filesystem -- an immutable revision image reads them out of the Git
/// object database -- and the two readings of one file must not decode
/// differently.
pub fn decode_source_bytes(bytes: Vec<u8>) -> io::Result<String> {
    match String::from_utf8(bytes) {
        Ok(text) => Ok(text),
        Err(error) if error.as_bytes().contains(&0) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            BinarySourceRejection,
        )),
        Err(error) => Ok(String::from_utf8_lossy(error.as_bytes()).into_owned()),
    }
}

#[derive(Debug, Clone)]
pub struct TestProject {
    owned_paths: Arc<AnalyzerOwnedPathsState>,
    project_reads: ProjectReadSlot,
    listing_view_id: u64,
    listing_epoch: Arc<AtomicU64>,
    root: PathBuf,
    languages: BTreeSet<Language>,
    listing_count: Arc<AtomicUsize>,
}

impl TestProject {
    pub fn new(root: impl Into<PathBuf>, language: Language) -> Self {
        Self::with_languages(root, BTreeSet::from([language]))
    }

    pub fn with_languages(root: impl Into<PathBuf>, languages: BTreeSet<Language>) -> Self {
        let root = validated_test_project_root(root);
        assert!(
            !languages.is_empty(),
            "test project must contain at least one analyzer language"
        );

        Self::with_validated_root_and_languages(root, languages)
    }

    pub fn from_root_with_inferred_languages(root: impl Into<PathBuf>) -> io::Result<Self> {
        let root = validated_test_project_root(root);

        let languages = detect_languages(&root)?;
        if languages.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "test project root contains no supported analyzer files: {}",
                    root.display()
                ),
            ));
        }

        Ok(Self::with_validated_root_and_languages(root, languages))
    }

    fn with_validated_root_and_languages(root: PathBuf, languages: BTreeSet<Language>) -> Self {
        Self {
            project_reads: ProjectReadSlot::default(),
            owned_paths: Arc::new(AnalyzerOwnedPathsState::new(&root)),
            listing_view_id: next_project_view_id(),
            listing_epoch: Arc::new(AtomicU64::new(0)),
            root,
            languages,
            listing_count: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn root_path(&self) -> &Path {
        &self.root
    }
}

fn validated_test_project_root(root: impl Into<PathBuf>) -> PathBuf {
    let root = root.into().normalize();
    assert!(root.is_absolute(), "test project root must be absolute");
    assert!(root.is_dir(), "test project root must exist");
    root
}

fn filesystem_has_directory(root: &Path, rel_path: &Path) -> bool {
    root.join(rel_path).is_dir()
}

/// The lexical default of [`Project::check_source_read_admission`], shared by
/// project types that override it only to delegate to a live project.
fn check_lexical_source_read_admission<P: Project + ?Sized>(
    project: &P,
    relative: &Path,
) -> io::Result<()> {
    match project.source_path_refusal(relative) {
        None => Ok(()),
        Some(SourcePathRefusal::Owned(class)) => {
            super::project_reads::publish_path_refused(project.root(), relative);
            Err(crate::analyzer_owned_paths::AnalyzerOwnedRefusal::error(
                relative, class,
            ))
        }
        Some(SourcePathRefusal::Unresolvable) => {
            super::project_reads::publish_path_refused(project.root(), relative);
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "invalid workspace-relative path",
            ))
        }
    }
}

fn live_source_path_refusal(
    class: io::Result<Option<crate::analyzer_owned_paths::AnalyzerOwnedPathClass>>,
) -> Option<SourcePathRefusal> {
    match class {
        Ok(None) => None,
        Ok(Some(class)) => Some(SourcePathRefusal::Owned(class)),
        Err(_) => Some(SourcePathRefusal::Unresolvable),
    }
}

fn check_live_source_read_admission(
    root: &Path,
    class: io::Result<Option<crate::analyzer_owned_paths::AnalyzerOwnedPathClass>>,
    relative: &Path,
) -> io::Result<()> {
    match class {
        Ok(None) => Ok(()),
        Ok(Some(class)) => {
            super::project_reads::publish_path_refused(root, relative);
            Err(crate::analyzer_owned_paths::AnalyzerOwnedRefusal::error(
                relative, class,
            ))
        }
        Err(error) => {
            super::project_reads::publish_path_refused(root, relative);
            Err(error)
        }
    }
}

impl Project for TestProject {
    fn source_path_refusal(&self, relative: &Path) -> Option<SourcePathRefusal> {
        live_source_path_refusal(self.owned_paths.snapshot().live_path_class(relative))
    }

    fn check_source_read_admission(&self, relative: &Path) -> io::Result<()> {
        check_live_source_read_admission(
            self.root(),
            self.owned_paths.snapshot().live_path_class(relative),
            relative,
        )
    }

    fn analyzer_owned_paths(&self) -> Arc<AnalyzerOwnedPaths> {
        self.owned_paths.snapshot()
    }
    fn configure_generated_directories(&self, directories: &[PathBuf]) {
        if self.owned_paths.configure(directories) {
            self.invalidate_cached_file_listing();
        }
    }

    fn file_listing_stamp(&self) -> Option<Vec<ProjectViewStamp>> {
        // Like the live filesystem owner, fixtures publish explicit listing
        // invalidations. Raw disk edits need a fresh request or invalidation.
        Some(vec![ProjectViewStamp::own(
            self.listing_view_id,
            self.listing_epoch.load(Ordering::Acquire),
        )])
    }

    fn invalidate_cached_file_listing(&self) {
        self.listing_epoch.fetch_add(1, Ordering::Release);
    }

    fn retained_ignore_observation(&self) -> RetainedIgnoreObservation {
        // Enumeration applies Git rules, but this test owner retains no
        // ignore snapshot between its fresh filesystem listings.
        RetainedIgnoreObservation::NotListed
    }
    fn has_exact_directory_entry(&self, file: &ProjectFile) -> io::Result<bool> {
        disk_has_exact_directory_entry(file)
    }

    fn directory_entries(&self, parent: &Path) -> io::Result<BTreeSet<ProjectFile>> {
        disk_directory_entries(self, parent)
    }

    fn ignore_rules_digest(&self) -> io::Result<[u8; 32]> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.ignore_rules(self.as_project()));
        let digest = BifrostIgnoreMatcher::empty_rules_digest();
        publish_ignore_rules(digest);
        Ok(digest)
    }
    fn project_read_slot(&self) -> Option<&ProjectReadSlot> {
        Some(&self.project_reads)
    }
    fn install_read_recorder(&self, capability: ReadCapability) -> bool {
        self.project_reads.install(capability);
        true
    }
    fn read_file_snapshot(&self, file: &ProjectFile) -> io::Result<ProjectFileSnapshot> {
        self.project_reads.source(
            self.as_project(),
            file,
            || read_disk_file_snapshot(file),
            |snapshot| Some(snapshot.oid()),
        )
    }

    fn read_source_snapshot(&self, file: &ProjectFile) -> io::Result<ProjectSourceSnapshot> {
        self.read_file_snapshot(file)?.decode()
    }

    fn read_source_snapshot_limited(
        &self,
        file: &ProjectFile,
        max_bytes: usize,
    ) -> io::Result<Option<ProjectSourceSnapshot>> {
        self.project_reads.source(
            self.as_project(),
            file,
            || read_disk_source_snapshot_limited(file, max_bytes),
            |source| source.as_ref().map(ProjectSourceSnapshot::oid),
        )
    }

    fn source_len(&self, file: &ProjectFile) -> io::Result<Option<u64>> {
        match open_disk_source(file) {
            Ok(opened) => opened.metadata().map(|metadata| Some(metadata.len())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn root(&self) -> &Path {
        self.root_path()
    }

    fn analyzer_languages(&self) -> BTreeSet<Language> {
        self.project_reads
            .languages(self.as_project(), || self.languages.clone())
    }

    fn workspace_file_listing_count(&self) -> usize {
        self.listing_count.load(Ordering::Relaxed)
    }

    /// A test fixture reads the live disk with no ignore rules of its own, so
    /// there is no retained walk a listing could be stale against: a pair
    /// that lists what a fresh acquisition lists is this project's own view.
    /// Any other pair is refused.
    fn bind_listing(
        &self,
        listing: &SharedWorkspaceFileListing,
    ) -> io::Result<ObservedWorkspaceFileListing> {
        let observed = self.all_files_with_ignore_observation()?;
        if observed.listing == *listing {
            Ok(observed)
        } else {
            Err(stale_listing_error())
        }
    }

    fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
        let _project_read = self.project_reads.inventory(self.as_project());
        self.listing_count.fetch_add(1, Ordering::Relaxed);
        let listing = collect_workspace_files_with_retained_matcher(
            &self.root,
            None,
            &self.owned_paths.snapshot(),
        )?;
        publish_file_set(self, &listing.files)?;
        Ok(listing.files)
    }

    fn all_files_with_omissions(&self) -> io::Result<SharedWorkspaceFileListing> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        self.listing_count.fetch_add(1, Ordering::Relaxed);
        let listing = collect_workspace_files_with_retained_matcher(
            &self.root,
            None,
            &self.owned_paths.snapshot(),
        )?;
        publish_file_set(self, &listing.files)?;
        let omissions = Arc::new(listing.omissions);
        publish_omission_evidence(false, Arc::clone(&omissions), None);
        Ok(SharedWorkspaceFileListing::from_parts(
            Arc::new(listing.files),
            omissions,
            Arc::new(listing.alias_dependencies),
        ))
    }

    fn has_directory(&self, rel_path: &Path) -> bool {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.directory(self.as_project(), rel_path));
        let exists = filesystem_has_directory(&self.root, rel_path);
        publish_directory(exists);
        exists
    }

    fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
        let _project_read = listing_read(self);
        let extensions = language.extensions();
        if extensions.is_empty() {
            self.all_files_shared()?;
            return Ok(BTreeSet::new());
        }

        let files = self.all_files()?;
        Ok(files
            .into_iter()
            .filter(|file| file.language() == language)
            .collect())
    }

    fn analyzable_files_from(
        &self,
        files: &BTreeSet<ProjectFile>,
        language: Language,
    ) -> io::Result<BTreeSet<ProjectFile>> {
        let _project_read = listing_read(self);
        publish_file_set(self, files)?;
        Ok(files_for_language(files, language, ProjectFile::language))
    }

    fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.path(self.as_project(), rel_path));
        let rel_path = crate::analyzer_owned_paths::normalize_relative(rel_path)?;
        if !self.admits_source_path(&rel_path) {
            super::project_reads::publish_path_refused(self.root(), &rel_path);
            return None;
        }
        let file = ProjectFile::new(self.root.clone(), rel_path);
        (super::project_reads::observed_path_kind(file.root(), file.rel_path())
            == super::project_reads::WorkspacePathKind::File)
            .then_some(file)
    }

    fn probe_selected_path_absence(&self, rel_path: &Path) -> SelectedPathAbsence {
        contained_selected_path_absence(&self.root, rel_path)
    }
}

/// Watcher-invalidated cache for the whole-workspace file listing produced by
/// [`collect_workspace_files`] (issue #1401). One instance is shared between a
/// session's [`FilesystemProject`] (serving every `all_files` consumer) and any
/// caller that must answer from the listing without touching session state,
/// such as the `find_filenames` fast path from #1388.
///
/// The cache owns only its own mutex, held for at most one walk's duration, so
/// readers never block behind session write locks held during watcher-delta
/// re-analysis, and a cold cache fills without waiting for the analyzer index
/// build. `invalidate` serializes with refills and path updates. Refills go
/// through [`collect_workspace_files`], so the git-index union is recomputed
/// together with the ignore-aware walk: tracked files shadowed by broad ignore
/// patterns stay listed after invalidation.
#[derive(Debug)]
pub struct WorkspaceFileListingCache {
    owned_paths: Arc<AnalyzerOwnedPathsState>,
    project_reads: ProjectReadSlot,
    root: PathBuf,
    view_id: u64,
    generation: AtomicU64,
    // Sampled and advanced only while holding `cached`, like the listing it
    // certifies. Atomic storage keeps this inline owner counter with the
    // existing counters; the cached mutex supplies the synchronization.
    listing_certification_revision: AtomicU64,
    walks: AtomicUsize,
    walk_lineage: AtomicU64,
    // The last outer update's verdict survives an invalidation and refill.
    // A newly captured receipt cannot certify the preceding generation.
    ignore_inputs_verified: AtomicBool,
    cached: Mutex<Option<CachedFileListing>>,
    failed_listing: Mutex<Option<(u64, IgnoreObservationError)>>,
}

#[derive(Debug, Clone)]
struct CachedFileListing {
    generation: u64,
    /// The exact outer handle this owner hands out. Authority checks compare
    /// it, so every change of members, omissions or aliases that an old handle
    /// must not survive replaces it with a new outer allocation.
    listing: SharedWorkspaceFileListing,
    omission_digest: Arc<OnceLock<[u8; 32]>>,
    /// The resolved target of each symlink in `omissions`, for
    /// [`WorkspaceFileListingCache::revalidate_symlink_omissions`].
    symlinks: Arc<SymlinkTargets>,
    matcher: Result<Arc<BifrostIgnoreMatcher>, IgnoreObservationError>,
    receipt: ProjectReadReceipt,
    enumeration: WorkspaceEnumeration,
    ignore_inputs: ignore_inputs::InputReceipt,
    // The slot certifies a listing state, independent of refreshed stat observations.
    input_slot: u64,
    revalidation_pending: bool,
}

impl CachedFileListing {
    fn point_update_witness(&self) -> Option<[u8; 32]> {
        // Both point paths retain the matcher, enumeration and ignore-input
        // receipt; their rebuilt ProjectReadReceipt only tracks listed files.
        // Ignore-file changes, directory changes and enumeration switches
        // instead require a re-list. A changed Git environment fails closed.
        self.ignore_inputs
            .as_ref()
            .ok()
            .filter(|inputs| inputs.witness_environment_is_current())
            .and(self.listing.witness())
    }
}

impl WorkspaceFileListingCache {
    /// Observe only retained listing storage. A cold cache stays cold.
    #[cfg(feature = "test-support")]
    pub fn retention_census_for_test(
        self: &Arc<Self>,
        census: &mut crate::retention_census::RetentionCensus,
    ) {
        use crate::retention_census::{
            AllocationAccounting, FamilyLifetime, ResidentWeightUnit, UnknownKind,
        };
        let family = "cached_workspace_file_listing";
        let lifetime = FamilyLifetime::Persistent;
        let accounting = AllocationAccounting::OutsideBudget;
        let cached = self
            .cached
            .lock()
            .expect("workspace file listing cache poisoned")
            .clone();
        census.record_arc_allocation(
            Arc::clone(self),
            family,
            lifetime,
            "workspace_file_listing_cache_container",
            (std::mem::size_of::<Self>()
                + self.root.capacity()
                + cached
                    .as_ref()
                    .and_then(|cached| cached.ignore_inputs.as_ref().err())
                    .map_or(0, |error| error.path.capacity())) as u64,
            accounting,
        );
        census.record_resident_reading(
            family,
            lifetime,
            cached
                .as_ref()
                .map_or(0, |cached| cached.listing.files().len()) as u64,
            cached
                .as_ref()
                .map_or(0, |cached| cached.listing.files().len()) as u64,
            ResidentWeightUnit::Entries,
        );
        census.record_unknown(
            family,
            lifetime,
            UnknownKind::Coverage,
            "allocator_and_arc_control_bytes_not_estimated",
        );
        let Some(cached) = cached else {
            return;
        };
        // Every captured payload is immutable; the mutable cache lock is gone.
        // BTreeSet exposes its entry count, not allocated node capacities.
        // The outer value is one small allocation of its own; the inner
        // allocations below keep their separate, single charges.
        census.record_arc_allocation(
            Arc::clone(cached.listing.outer()),
            family,
            lifetime,
            "workspace_listing_outer_value",
            std::mem::size_of::<ListingValue>() as u64,
            accounting,
        );
        census.record_arc_allocation(
            Arc::clone(cached.listing.files()),
            family,
            lifetime,
            "workspace_listing_file_set_header",
            std::mem::size_of_val(cached.listing.files().as_ref()) as u64,
            accounting,
        );
        census.record_unknown(
            family,
            lifetime,
            UnknownKind::Coverage,
            "btree_node_capacity_and_shared_project_file_backing_unavailable",
        );
        let omissions = std::mem::size_of_val(cached.listing.omissions().as_ref())
            + cached.listing.omissions().capacity() * std::mem::size_of::<WorkspaceFileOmission>()
            + cached
                .listing
                .omissions()
                .iter()
                .map(|omission| {
                    omission.path.capacity()
                        + omission
                            .bounded
                            .as_ref()
                            .map_or(0, |bounded| bounded.retained_bytes())
                })
                .sum::<usize>();
        census.record_arc_allocation(
            Arc::clone(cached.listing.omissions()),
            family,
            lifetime,
            "workspace_listing_omissions",
            omissions as u64,
            accounting,
        );
        if let Ok(inputs) = &cached.ignore_inputs {
            census.record_arc_allocation(
                Arc::clone(inputs),
                family,
                lifetime,
                "workspace_listing_ignore_inputs",
                inputs.bytes() as u64,
                accounting,
            );
        }
        if let Err(error) = &cached.ignore_inputs {
            census.record_arc_allocation(
                Arc::clone(&error.cause),
                family,
                lifetime,
                "workspace_listing_ignore_input_failure",
                std::mem::size_of::<io::Error>() as u64,
                accounting,
            );
            census.record_unknown(
                family,
                lifetime,
                UnknownKind::Coverage,
                "ignore_input_failure_io_error_payload_capacity_unavailable",
            );
        }
        census.record_arc_allocation(
            Arc::clone(cached.listing.aliases()),
            family,
            lifetime,
            "workspace_listing_alias_dependencies",
            cached.listing.aliases().retained_bytes() as u64,
            accounting,
        );
        let symlinks = cached.symlinks.as_ref();
        let bytes = std::mem::size_of_val(symlinks)
            + symlinks.canonical_root.capacity()
            + symlinks.links.capacity() * std::mem::size_of::<SymlinkRecord>()
            + symlinks
                .links
                .iter()
                .map(|link| {
                    link.path.capacity()
                        + match &link.target {
                            SymlinkTarget::Inside(path) => path.capacity(),
                            _ => 0,
                        }
                })
                .sum::<usize>()
            + symlinks.by_path.capacity() * std::mem::size_of::<(PathBuf, Vec<usize>)>()
            + symlinks
                .by_path
                .iter()
                .map(|(path, indices)| {
                    path.capacity() + indices.capacity() * std::mem::size_of::<usize>()
                })
                .sum::<usize>()
            + symlinks.always.capacity() * std::mem::size_of::<usize>();
        census.record_arc_allocation(
            Arc::clone(&cached.symlinks),
            family,
            lifetime,
            "workspace_listing_symlink_targets",
            bytes as u64,
            accounting,
        );
        if let Ok(matcher_arc) = &cached.matcher {
            let matcher = matcher_arc.as_ref();
            let bytes = std::mem::size_of_val(matcher)
                + matcher.root.capacity()
                + matcher.by_directory.capacity() * std::mem::size_of::<(PathBuf, Gitignore)>()
                + matcher
                    .by_directory
                    .keys()
                    .map(PathBuf::capacity)
                    .sum::<usize>();
            census.record_arc_allocation(
                Arc::clone(matcher_arc),
                family,
                lifetime,
                "workspace_listing_ignore_matcher_partial_capacity",
                bytes as u64,
                accounting,
            );
            census.record_unknown(
                family,
                lifetime,
                UnknownKind::Coverage,
                "compiled_ignore_rules_receipts_and_hash_control_storage_not_walked",
            );
        }
        census.record_unknown(
            family,
            lifetime,
            UnknownKind::ActivePins,
            "external_listing_bundle_leases_are_not_enumerable",
        );
    }

    pub fn new(root: PathBuf) -> Self {
        assert!(
            root.is_absolute(),
            "workspace file listing cache root must be absolute: {}",
            root.display()
        );
        Self {
            project_reads: ProjectReadSlot::default(),
            owned_paths: Arc::new(AnalyzerOwnedPathsState::new(&root)),
            // `FilesystemProject::with_cached_listing` normalizes its root, so
            // the cache stores the same spelling: on Windows a canonicalized
            // root is verbatim (`\\?\C:\...`) until `normalize` collapses it.
            root: root.normalize(),
            view_id: next_project_view_id(),
            generation: AtomicU64::new(0),
            listing_certification_revision: AtomicU64::new(0),
            walks: AtomicUsize::new(0),
            walk_lineage: AtomicU64::new(0),
            ignore_inputs_verified: AtomicBool::new(false),
            cached: Mutex::new(None),
            failed_listing: Mutex::new(None),
        }
    }

    /// Set source ownership before the first listing or selection is captured.
    pub fn configure_generated_directories(&self, directories: &[PathBuf]) {
        if self.owned_paths.configure(directories) {
            self.invalidate();
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Drop the cached listing. The next `files` call re-walks the root and
    /// re-unions the git index. Serialization with fills and path updates
    /// ensures the listing epoch advances with the mutation.
    pub fn invalidate(&self) {
        let mut slot = self
            .cached
            .lock()
            .expect("workspace file listing cache poisoned");
        self.ignore_inputs_verified.store(false, Ordering::Release);
        *slot = None;
        *self
            .failed_listing
            .lock()
            .expect("listing failure lock poisoned") = None;
        self.generation.fetch_add(1, Ordering::Release);
        self.walk_lineage.fetch_add(1, Ordering::Release);
    }

    fn view_stamp(&self) -> ProjectViewStamp {
        let _slot = self
            .cached
            .lock()
            .expect("workspace file listing cache poisoned");
        ProjectViewStamp::own(self.view_id, self.generation.load(Ordering::Acquire))
    }

    fn file_listing_stamp(&self) -> ProjectViewStamp {
        let _slot = self
            .cached
            .lock()
            .expect("workspace file listing cache poisoned");
        ProjectViewStamp::own(self.view_id, self.generation.load(Ordering::Acquire)).over(
            ProjectViewStamp::own(
                self.view_id,
                self.listing_certification_revision.load(Ordering::Relaxed),
            ),
        )
    }

    /// The current listing, walking the root only when no fresh listing is
    /// cached. Concurrent callers serialize on the internal mutex, so a cold
    /// cache is filled by exactly one walk. Invalidation serializes with that
    /// fill and clears it if the invalidation follows the walk.
    pub fn files(&self) -> io::Result<Arc<BTreeSet<ProjectFile>>> {
        self.listing().map(|listing| Arc::clone(listing.files()))
    }

    fn cached_analyzable_files_from(
        &self,
        files: &BTreeSet<ProjectFile>,
        language: Language,
    ) -> Option<BTreeSet<ProjectFile>> {
        let slot = self
            .cached
            .lock()
            .expect("workspace file listing cache poisoned");
        let cached = slot.as_ref()?;
        if cached.revalidation_pending
            || cached.generation != self.generation.load(Ordering::Acquire)
        {
            return None;
        }
        let matcher = cached.matcher.as_ref().ok()?;
        Some(
            files_for_language(files, language, ProjectFile::language)
                .into_iter()
                .filter(|file| !matcher.is_ignored(file))
                .collect(),
        )
    }
    pub fn cached_listing(&self) -> Option<SharedWorkspaceFileListing> {
        let slot = self
            .cached
            .lock()
            .expect("workspace file listing cache poisoned");
        let cached = slot.as_ref()?;
        (!cached.revalidation_pending
            && cached.generation == self.generation.load(Ordering::Acquire))
        .then(|| cached.listing.clone())
    }

    fn receipt_structurally_unknown(&self) -> bool {
        self.cached
            .lock()
            .expect("workspace file listing cache poisoned")
            .as_ref()
            .is_some_and(|cached| {
                cached
                    .ignore_inputs
                    .as_ref()
                    .is_err_and(|error| error.kind == ignore_inputs::InputReceiptCause::Structural)
            })
    }

    fn membership_point_observation(
        &self,
        listing: &SharedWorkspaceFileListing,
    ) -> Option<WorkspaceMembershipPointObservation> {
        let slot = self
            .cached
            .lock()
            .expect("workspace file listing cache poisoned");
        let cached = slot.as_ref()?;
        if !cached.listing.ptr_eq(listing) {
            return None;
        }
        Some(WorkspaceMembershipPointObservation {
            lineage: self.point_lineage_of(cached)?,
            matcher: Arc::clone(cached.matcher.as_ref().ok()?),
        })
    }

    fn point_lineage_of(&self, cached: &CachedFileListing) -> Option<WorkspaceMembershipLineage> {
        if cached.revalidation_pending
            || cached.generation != self.generation.load(Ordering::Acquire)
        {
            return None;
        }
        cached.matcher.as_ref().ok()?;
        cached.ignore_inputs.as_ref().ok()?;
        Some(WorkspaceMembershipLineage {
            sequence: cached.generation,
            owner: self.view_id,
            walk: self.walk_lineage.load(Ordering::Acquire),
            receipt: cached.input_slot,
        })
    }

    fn captured_selection_of(&self, cached: &CachedFileListing) -> CapturedWorkspaceSelection {
        CapturedWorkspaceSelection::Matcher {
            matcher: cached.matcher.clone(),
            lineage: self.point_lineage_of(cached),
            git_backed: cached.enumeration == WorkspaceEnumeration::Git,
        }
    }

    pub fn listing(&self) -> io::Result<SharedWorkspaceFileListing> {
        self.project_reads
            .cached_inventory(&self.root, || {
                self.listing_with_ignore_observation()
                    .map(|observed| (observed.listing, ()))
            })
            .map(|(listing, ())| listing)
    }

    /// The current generation's listing with its captured selection, or
    /// `None` when none is cached or a revalidation is pending. Never walks.
    fn current_observed(&self) -> Option<ObservedWorkspaceFileListing> {
        let slot = self
            .cached
            .lock()
            .expect("workspace file listing cache poisoned");
        let cached = slot.as_ref()?;
        (!cached.revalidation_pending
            && cached.generation == self.generation.load(Ordering::Acquire))
        .then(|| ObservedWorkspaceFileListing {
            configuration_omissions_complete: true,
            omission_digest: Some(Arc::clone(&cached.omission_digest)),
            listing: cached.listing.clone(),
            ignore_observation: retained_ignore_observation_of(
                &cached.matcher,
                &cached.ignore_inputs,
            ),
            selection: self.captured_selection_of(cached),
        })
    }

    fn listing_with_ignore_observation(&self) -> io::Result<ObservedWorkspaceFileListing> {
        self.project_reads
            .cached_inventory(&self.root, || {
                let mut slot = self
                    .cached
                    .lock()
                    .expect("workspace file listing cache poisoned");
                let generation = self.generation.load(Ordering::Acquire);
                if let Some(cached) = slot.as_ref()
                    && !cached.revalidation_pending
                    && cached.generation == generation
                {
                    publish_receipt(cached.receipt.clone());
                    return Ok((
                        cached.listing.clone(),
                        (
                            retained_ignore_observation_of(&cached.matcher, &cached.ignore_inputs),
                            self.captured_selection_of(cached),
                            Arc::clone(&cached.omission_digest),
                        ),
                    ));
                }
                let mut failure = self
                    .failed_listing
                    .lock()
                    .expect("listing failure lock poisoned");
                if let Some((failed_generation, error)) = &*failure
                    && *failed_generation == generation
                {
                    return Err(io::Error::from(error.clone()));
                }
                self.walks.fetch_add(1, Ordering::Relaxed);
                let mut listing = match collect_workspace_files_with_retained_matcher(
                    &self.root,
                    None,
                    &self.owned_paths.snapshot(),
                ) {
                    Ok(listing) => {
                        *failure = None;
                        listing
                    }
                    Err(cause) => {
                        let error = IgnoreObservationError::new(
                            &self.root,
                            IgnoreObservationOperation::Listing,
                            cause,
                        );
                        eprintln!("workspace ignore observation incomplete: {error}");
                        *failure = Some((generation, error.clone()));
                        return Err(error.into());
                    }
                };
                listing.omissions.sort_by(|left, right| {
                    left.path
                        .cmp(&right.path)
                        .then_with(|| (left.reason as u8).cmp(&(right.reason as u8)))
                });
                // A receipt can become stale without changing either membership
                // or analyzable selection. Keep the published listing's lineage
                // and storage in that case; only its input observations moved.
                if let Some(cached) = slot.as_mut()
                    && cached.generation == generation
                    && **cached.listing.files() == listing.files
                    && **cached.listing.omissions() == listing.omissions
                    && let (Ok(old), Some(Ok(new))) = (&cached.matcher, &listing.matcher)
                    && cached
                        .listing
                        .files()
                        .iter()
                        .all(|file| old.is_ignored(file) == new.is_ignored(file))
                {
                    // A rule change that leaves every listed decision equal still
                    // replaces the matcher and receipt. The pair's identity is what
                    // binds a caller's old listing, so it must not survive that
                    // replacement: the old handle gets a refusal, not newer rules.
                    let rules_changed = old.rules_digest() != new.rules_digest();
                    // The fresh walk's own evidence decides the witness.
                    let witness = listing_witness(
                        listing
                            .matcher
                            .as_ref()
                            .expect("listing captured its matcher"),
                        &listing.ignore_inputs,
                        listing.enumeration,
                    );
                    cached.listing = revalidated_listing(
                        &cached.listing,
                        listing.alias_dependencies,
                        rules_changed,
                        witness,
                    );
                    // Equal membership can still switch Git/Walk ownership.
                    // Future point updates must use this capture's mode.
                    cached.enumeration = listing.enumeration;
                    cached.symlinks = Arc::new(listing.symlinks);
                    cached.matcher = listing.matcher.expect("listing captured its matcher");
                    cached.receipt =
                        ignore_matcher_receipt(&cached.matcher, cached.listing.files());
                    cached.ignore_inputs = listing.ignore_inputs;
                    cached.revalidation_pending = false;
                    publish_receipt(cached.receipt.clone());
                    return Ok((
                        cached.listing.clone(),
                        (
                            retained_ignore_observation_of(&cached.matcher, &cached.ignore_inputs),
                            self.captured_selection_of(cached),
                            Arc::clone(&cached.omission_digest),
                        ),
                    ));
                }
                self.walk_lineage.fetch_add(1, Ordering::Release);
                let matcher = listing.matcher.expect("listing captured its matcher");
                let shared = SharedWorkspaceFileListing::from_parts_witnessed(
                    Arc::new(listing.files),
                    Arc::new(listing.omissions),
                    Arc::new(listing.alias_dependencies),
                    listing_witness(&matcher, &listing.ignore_inputs, listing.enumeration),
                );
                let symlinks = Arc::new(listing.symlinks);
                let receipt = ignore_matcher_receipt(&matcher, shared.files());
                // A non-equal replacement changes a published view. Initial or
                // invalidated empty-slot warming alone does not change its epoch.
                let generation = if slot.is_some() {
                    self.generation.fetch_add(1, Ordering::Release) + 1
                } else {
                    generation
                };
                let ignore_observation =
                    retained_ignore_observation_of(&matcher, &listing.ignore_inputs);
                *slot = Some(CachedFileListing {
                    generation,
                    listing: shared.clone(),
                    omission_digest: Arc::new(OnceLock::new()),
                    symlinks,
                    matcher,
                    receipt: receipt.clone(),
                    enumeration: listing.enumeration,
                    ignore_inputs: listing.ignore_inputs,
                    input_slot: next_project_view_id(),
                    revalidation_pending: false,
                });
                let cached = slot.as_ref().expect("published listing");
                let selection = self.captured_selection_of(cached);
                let digest = Arc::clone(&cached.omission_digest);
                publish_receipt(receipt);
                Ok((shared, (ignore_observation, selection, digest)))
            })
            .map(|(listing, (ignore_observation, selection, digest))| {
                ObservedWorkspaceFileListing {
                    configuration_omissions_complete: true,
                    omission_digest: Some(digest),
                    selection,
                    listing,
                    ignore_observation,
                }
            })
    }

    fn listing_ignore_inputs_verified(&self, listing: &SharedWorkspaceFileListing) -> bool {
        let slot = self
            .cached
            .lock()
            .expect("workspace file listing cache poisoned");
        self.ignore_inputs_verified.load(Ordering::Acquire)
            && slot.as_ref().is_some_and(|cached| {
                cached.generation == self.generation.load(Ordering::Acquire)
                    && cached.ignore_inputs.is_ok()
                    && cached.listing.ptr_eq(listing)
            })
    }

    fn matcher(&self) -> io::Result<Arc<BifrostIgnoreMatcher>> {
        #[cfg(test)]
        MATCHER_ACQUISITIONS.with(|count| count.set(count.get() + 1));
        // Recheck the generation while holding the same lock as the listing.
        loop {
            self.files()?;
            let slot = self
                .cached
                .lock()
                .expect("workspace file listing cache poisoned");
            if let Some(cached) = slot.as_ref()
                && !cached.revalidation_pending
                && cached.generation == self.generation.load(Ordering::Acquire)
            {
                return cached.matcher.clone().map_err(io::Error::from);
            }
        }
    }

    /// Validate the listing's stat-only ignore inputs, then recheck symlink omissions.
    ///
    /// A target can change with no event on the link, so a link is rechecked
    /// when a path in `changed` equals its target or one of the ancestors of
    /// its target or of itself; an index built with the listing finds those
    /// links from the changed paths. A link whose target lies outside the
    /// workspace, or did not resolve, has no workspace event to wait for and is
    /// rechecked on every update (two `stat` calls and a `canonicalize`). Every
    /// other link costs nothing. A link that is itself a changed
    /// path invalidates through [`Self::update_path`]. The symlink check holds
    /// no cache lock. A target outside the workspace that changes with no update at all
    /// is seen at the next update, like any other unwatched input.
    pub fn revalidate_symlink_omissions(&self, changed: &BTreeSet<ProjectFile>) {
        let mut slot = self
            .cached
            .lock()
            .expect("workspace file listing cache poisoned");
        if self
            .failed_listing
            .lock()
            .expect("listing failure lock poisoned")
            .take()
            .is_some()
        {
            self.generation.fetch_add(1, Ordering::Release);
            self.walk_lineage.fetch_add(1, Ordering::Release);
        }
        // One outer update owns validation. Nested consumers receive its listing.
        let verified = slot
            .as_mut()
            .is_some_and(|cached| match &cached.ignore_inputs {
                Ok(inputs) if !inputs.names_changed_input(changed) => match inputs.valid() {
                    Ok(valid) => valid,
                    Err(cause) => {
                        eprintln!("workspace ignore input validation incomplete: {cause}");
                        cached.ignore_inputs = Err(ignore_inputs::InputReceiptUnavailable::new(
                            &self.root, cause,
                        ));
                        false
                    }
                },
                Ok(_) | Err(_) => false,
            });
        self.ignore_inputs_verified
            .store(verified, Ordering::Release);
        if slot.is_some() && !verified {
            // A new unverified event invalidates listing receipts even when
            // the eventual membership and its Arc/lineage stay unchanged.
            // Retain this revision after pending clears: old keys cannot revive.
            let next = self
                .listing_certification_revision
                .load(Ordering::Relaxed)
                .checked_add(1)
                .expect("listing certification revision exhausted");
            self.listing_certification_revision
                .store(next, Ordering::Relaxed);
            slot.as_mut()
                .expect("unverified cached listing")
                .revalidation_pending = true;
            return;
        }
        drop(slot);
        let (omissions, symlinks) = {
            let slot = self
                .cached
                .lock()
                .expect("workspace file listing cache poisoned");
            let Some(cached) = slot.as_ref() else {
                return;
            };
            (
                Arc::clone(cached.listing.omissions()),
                Arc::clone(&cached.symlinks),
            )
        };
        let changed = symlinks.affected_by(changed).any(|link| {
            #[cfg(any(test, feature = "test-support"))]
            super::project_reads::count_project_io(super::project_reads::ProjectIo::SymlinkRecheck);
            let absolute = self.root.join(&link.path);
            !absolute
                .symlink_metadata()
                .is_ok_and(|metadata| metadata.is_symlink())
                || {
                    let now = classify_symlink_with_owned(
                        &symlinks.canonical_root,
                        &absolute,
                        link.path.clone(),
                        &self.owned_paths.snapshot(),
                    );
                    now.reason != link.reason
                        || now.target != link.target
                        || now.link_target != link.link_target
                        || now.admitted != link.admitted
                }
        });
        if !changed {
            return;
        }
        let mut slot = self
            .cached
            .lock()
            .expect("workspace file listing cache poisoned");
        // A walk meanwhile gives fresh omissions; a point patch keeps the
        // checked ones, which are stale.
        if slot
            .as_ref()
            .is_some_and(|cached| Arc::ptr_eq(cached.listing.omissions(), &omissions))
        {
            self.ignore_inputs_verified.store(false, Ordering::Release);
            *slot = None;
            self.generation.fetch_add(1, Ordering::Release);
            self.walk_lineage.fetch_add(1, Ordering::Release);
        }
    }

    /// Record one path's membership in the cached listing without walking.
    ///
    /// Returns `false` when the caller must invalidate instead: the listing
    /// holds files under a path that is being removed (a directory went away,
    /// and this path alone cannot say which of its files remain). When no
    /// fresh listing is cached there is nothing to update: the next
    /// [`Self::files`] walks anyway, so that also succeeds.
    pub fn update_path(&self, file: &ProjectFile, listed: bool) -> bool {
        self.update_path_in(&TestProject::new(file.root(), Language::None), file, listed)
    }

    /// Patch membership using the owning project's visible directory view.
    pub fn update_path_in(&self, project: &dyn Project, file: &ProjectFile, listed: bool) -> bool {
        #[cfg(windows)]
        if first_reserved_prefix(file.rel_path()).is_some() {
            self.invalidate();
            return true;
        }
        if listed
            && !self
                .owned_paths
                .snapshot()
                .admits_live_path(file.rel_path())
        {
            return true;
        }
        if listed {
            let files = {
                let slot = self
                    .cached
                    .lock()
                    .expect("workspace file listing cache poisoned");
                slot.as_ref()
                    .map(|cached| Arc::clone(cached.listing.files()))
            };
            if let Some(files) = files {
                let Ok((paths, refresh)) =
                    resolve_update_paths(project, &BTreeSet::from([file.clone()]), &files)
                else {
                    return false;
                };
                if refresh {
                    return false;
                }
                if !paths.contains(file) {
                    return true;
                }
            }
        }
        self.update_resolved_path(file, listed)
    }

    fn removal_requires_relisting(
        cached: &CachedFileListing,
        files: &BTreeSet<ProjectFile>,
        removed: &[ProjectFile],
    ) -> bool {
        // Git's empty inventory selects the explicit-root walk fallback.
        // A point removal cannot discover the files that fallback admits.
        if cached.enumeration == WorkspaceEnumeration::Git && files.is_empty() {
            return true;
        }
        let Ok(matcher) = &cached.matcher else {
            return true;
        };
        // Emptying a rule-bearing directory changes the rules a fresh listing
        // compiles. Both batch removals and single watcher paths must re-list.
        removed.iter().any(|file| {
            let mut directory = file.rel_path().parent();
            while let Some(dir) = directory.filter(|dir| !dir.as_os_str().is_empty()) {
                if matcher.has_rules_directory(&file.root().join(dir))
                    && !files
                        .range(file.with_rel_path(dir)..)
                        .next()
                        .is_some_and(|next| next.rel_path().starts_with(dir))
                {
                    return true;
                }
                directory = dir.parent();
            }
            false
        })
    }

    /// Remove confirmed missing files with one set copy and one receipt rebuild.
    fn remove_paths(&self, removed: &[ProjectFile]) -> bool {
        #[cfg(windows)]
        if removed
            .iter()
            .any(|file| first_reserved_prefix(file.rel_path()).is_some())
        {
            self.invalidate();
            return true;
        }
        // Removing an ignore file can admit paths it used to exclude, which a
        // removal cannot add, so the caller re-lists instead.
        if removed.iter().any(|file| {
            file.rel_path().to_str().is_none()
                || file
                    .rel_path()
                    .file_name()
                    .is_some_and(|name| name == BIFROST_IGNORE_FILE_NAME || name == ".gitignore")
        }) {
            return false;
        }
        let mut slot = self
            .cached
            .lock()
            .expect("workspace file listing cache poisoned");
        let generation = self.generation.load(Ordering::Acquire);
        let Some(cached) = slot
            .as_mut()
            .filter(|cached| !cached.revalidation_pending && cached.generation == generation)
        else {
            return true;
        };
        for file in removed {
            // A listed file cannot also be a directory. Only unlisted paths
            // need the prefix check that refuses directory removals.
            if !cached.listing.files().contains(file)
                && cached
                    .listing
                    .files()
                    .iter()
                    .any(|listed| listed.rel_path().starts_with(file.rel_path()))
            {
                return false;
            }
        }
        let mut files = (**cached.listing.files()).clone();
        for file in removed {
            files.remove(file);
        }
        if Self::removal_requires_relisting(cached, &files, removed) {
            return false;
        }
        let Ok(matcher) = &cached.matcher else {
            return false;
        };
        let files = Arc::new(files);
        cached.receipt = matcher.receipt_for(&files);
        // A point update is a different listing: the old handle is refused.
        // Its ignore evidence is this entry's unchanged receipt.
        cached.listing = cached
            .listing
            .with_files_witnessed(files, cached.point_update_witness());
        cached.generation = self.generation.fetch_add(1, Ordering::Release) + 1;
        true
    }

    fn update_resolved_path(&self, file: &ProjectFile, listed: bool) -> bool {
        #[cfg(windows)]
        if first_reserved_prefix(file.rel_path()).is_some() {
            self.invalidate();
            return true;
        }
        if listed
            && !self
                .owned_paths
                .snapshot()
                .admits_live_path(file.rel_path())
        {
            return true;
        }
        // A point update cannot certify an omission's cause. Re-list when a
        // watcher sees a path whose metadata may be skipped by enumeration.
        if file.rel_path().to_str().is_none()
            || file
                .abs_path()
                .symlink_metadata()
                .is_ok_and(|metadata| metadata.is_symlink())
            || listed
                && !file
                    .abs_path()
                    .symlink_metadata()
                    .is_ok_and(|metadata| metadata.file_type().is_file())
        {
            return false;
        }
        let mut slot = self
            .cached
            .lock()
            .expect("workspace file listing cache poisoned");
        if file
            .rel_path()
            .file_name()
            .is_some_and(|name| name == BIFROST_IGNORE_FILE_NAME)
        {
            return false;
        }
        let generation = self.generation.load(Ordering::Acquire);
        let Some(cached) = slot
            .as_mut()
            .filter(|cached| !cached.revalidation_pending && cached.generation == generation)
        else {
            return true;
        };
        if cached.listing.files().contains(file) == listed {
            return true;
        }
        // An empty Git listing falls back to Walk. A new entry can switch
        // back to Git and retire files exposed by that fallback. Use the same
        // repository discovery as fresh enumeration; it owns subtree selection.
        if listed
            && cached.enumeration == WorkspaceEnumeration::Walk
            && crate::gitblob::discover(&self.root).is_some()
        {
            return false;
        }
        if !listed
            && cached
                .listing
                .files()
                .iter()
                .any(|listed| listed.rel_path().starts_with(file.rel_path()) && listed != file)
        {
            return false;
        }
        let mut files = (**cached.listing.files()).clone();
        if listed {
            files.insert(file.clone());
        } else {
            files.remove(file);
        }
        let Ok(matcher) = &cached.matcher else {
            return false;
        };
        if !listed && Self::removal_requires_relisting(cached, &files, std::slice::from_ref(file)) {
            return false;
        }
        if listed
            && !cached
                .listing
                .files()
                .iter()
                .any(|existing| existing.rel_path().parent() == file.rel_path().parent())
        {
            return false;
        }
        let files = Arc::new(files);
        let receipt = matcher.receipt_for(&files);
        // A point update is a different listing: the old handle is refused.
        // Its ignore evidence is this entry's unchanged receipt.
        cached.listing = cached
            .listing
            .with_files_witnessed(files, cached.point_update_witness());
        cached.receipt = receipt;
        let next = self.generation.fetch_add(1, Ordering::Release) + 1;
        cached.generation = next;
        true
    }

    /// Number of filesystem walks this cache has performed. The observable
    /// complexity signal for regression tests: calls minus walks is the cache's
    /// hit count.
    pub fn walk_count(&self) -> usize {
        self.walks.load(Ordering::Relaxed)
    }
}

/// The listing an equal-membership revalidation hands out, given the fresh
/// walk's alias dependencies and witness.
///
/// The outer handle is the identity an old caller binds to, and its witness is
/// fixed at construction. A rules change, different alias dependencies, or a
/// witness that changed or became None therefore replaces it, so the old handle
/// is refused and can never carry the new witness; the equal file set is
/// shared. The omissions allocation is the staleness token of the unlocked
/// symlink recheck, so a rules change also gives it a fresh allocation.
/// Otherwise the existing handle is kept.
fn revalidated_listing(
    current: &SharedWorkspaceFileListing,
    aliases: AliasDependencies,
    rules_changed: bool,
    witness: Option<[u8; 32]>,
) -> SharedWorkspaceFileListing {
    let aliases_changed = **current.aliases() != aliases;
    if !rules_changed && !aliases_changed && witness == current.witness() {
        return current.clone();
    }
    let omissions = if rules_changed {
        Arc::new((**current.omissions()).clone())
    } else {
        Arc::clone(current.omissions())
    };
    let aliases = if aliases_changed {
        Arc::new(aliases)
    } else {
        Arc::clone(current.aliases())
    };
    SharedWorkspaceFileListing::from_parts_witnessed(
        Arc::clone(current.files()),
        omissions,
        aliases,
        witness,
    )
}

fn stale_listing_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::Interrupted,
        "live workspace inventory changed since this file set was selected",
    )
}

thread_local! {
    /// Set while the rule owner publishes the listing a generation is built
    /// from; a reader's listing never replaces the retained rules.
    static LISTING_PUBLICATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static SHARE_OWNER_LISTING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Let the request reuse the owner's captured listing for this operation.
/// Explicit freshness walks still publish or revalidate independently.
#[doc(hidden)]
pub fn sharing_workspace_listing<T>(capture: impl FnOnce() -> T) -> T {
    struct Guard(bool);
    impl Drop for Guard {
        fn drop(&mut self) {
            SHARE_OWNER_LISTING.with(|active| active.set(self.0));
        }
    }
    let _guard = Guard(SHARE_OWNER_LISTING.with(|active| active.replace(true)));
    capture()
}

/// Run `publish` as the owner's publication of the workspace listing: the
/// only scope in which an uncached listing replaces the retained matcher
/// snapshot, moving its walk generation. The scope is thread-local and is
/// entered by the publication call sites themselves, never by a reader.
pub fn publishing_workspace_listing<T>(publish: impl FnOnce() -> T) -> T {
    let _publication = ListingPublication::enter();
    publish()
}

/// The scope of [`publishing_workspace_listing`] as a guard, for an owner
/// whose whole body is publication.
pub struct ListingPublication(bool);

impl ListingPublication {
    pub fn enter() -> Self {
        Self(LISTING_PUBLICATION.with(|active| active.replace(true)))
    }
}

impl Drop for ListingPublication {
    fn drop(&mut self) {
        LISTING_PUBLICATION.with(|active| active.set(self.0));
    }
}

struct WalkedListing {
    selection: CapturedWorkspaceSelection,
    ignore_observation: RetainedIgnoreObservation,
    listing: SharedWorkspaceFileListing,
    matcher: Result<Arc<BifrostIgnoreMatcher>, IgnoreObservationError>,
    receipt: ProjectReadReceipt,
    published_generation: Option<u64>,
}

#[derive(Debug, Clone)]
struct IgnoreRulesSnapshot {
    /// The exact outer listing of the walk that produced this snapshot, held
    /// weakly: a listing is bound to these rules only while it is that walk's
    /// own handle, so another acquisition's listing never rides on them.
    listing: Option<WeakWorkspaceFileListing>,
    enumeration: WorkspaceEnumeration,
    ignore_inputs: ignore_inputs::InputReceipt,
    matcher: Result<Arc<BifrostIgnoreMatcher>, IgnoreObservationError>,
    receipt: ProjectReadReceipt,
}

#[derive(Debug)]
struct IgnoreRulesSlot {
    generation: u64,
    snapshot: Option<IgnoreRulesSnapshot>,
}

impl IgnoreRulesSlot {
    fn replace(&mut self, snapshot: Option<IgnoreRulesSnapshot>) {
        self.generation = self
            .generation
            .checked_add(1)
            .expect("ignore generation exhausted");
        self.snapshot = snapshot;
    }
}

#[derive(Debug, Clone)]
pub struct FilesystemProject {
    owned_paths: Arc<AnalyzerOwnedPathsState>,
    project_reads: ProjectReadSlot,
    exact_absence_authority: Option<ExactAbsenceAuthority>,
    view_id: u64,
    root: PathBuf,
    contained_root: Option<Arc<ContainedRoot>>,
    held_listing: bool,
    nested_checkouts: Arc<HashSet<DirectoryIdentity>>,
    languages: BTreeSet<Language>,
    listing_count: Arc<AtomicUsize>,
    cached_listing: Option<Arc<WorkspaceFileListingCache>>,
    construction_listing: Arc<Mutex<Option<ConstructionListing>>>,
    /// The constructor's discovery walk is a useful build seed, but only for
    /// the first consumer. Manual sessions deliberately return to fresh walks
    /// after that one use rather than retaining a stale cache.
    initial_listing: Arc<Mutex<InitialListing>>,
    bifrost_ignore: Arc<Mutex<IgnoreRulesSlot>>,
}

#[derive(Debug)]
struct InitialListing {
    /// The seed, until its one use or an invalidation. The retained snapshot
    /// holds this exact handle weakly.
    listing: Option<SharedWorkspaceFileListing>,
    epoch: u64,
}

/// Clears a scoped construction's listing even when construction fails.
#[derive(Debug)]
struct ConstructionListing {
    listing: SharedWorkspaceFileListing,
    matcher: Result<Arc<BifrostIgnoreMatcher>, IgnoreObservationError>,
    receipt: ProjectReadReceipt,
    directory_git: Option<Option<DirectoryGitSnapshot>>,
}

pub struct ConstructionListingGuard(Arc<Mutex<Option<ConstructionListing>>>);

impl Drop for ConstructionListingGuard {
    fn drop(&mut self) {
        *self.0.lock().expect("construction listing lock") = None;
    }
}

/// The receipt's race window: an input stamped within this long of an
/// observation can hide a later rewrite in the same timestamp tick.
const RACY_WINDOW: std::time::Duration = std::time::Duration::from_secs(2);

impl IgnoreRulesSnapshot {
    /// Whether a reader may keep answering from this matcher. A racy receipt
    /// proves neither change nor sameness, and is reusable only while it is
    /// still racy now; once the window has closed a reader takes the request's
    /// private observation of the live rules. An unavailable receipt of any
    /// other kind, or a failed stat, cannot prove reuse safe.
    fn reader_may_reuse(&self) -> bool {
        Self::receipt_allows_reuse(&self.ignore_inputs)
    }

    fn receipt_allows_reuse(receipt: &ignore_inputs::InputReceipt) -> bool {
        match receipt {
            Ok(inputs) => inputs.valid().unwrap_or(false),
            // Reuse only while still racy now AND no recorded input is proven
            // changed: a size or identity difference is not a race.
            Err(unavailable) => {
                unavailable.racy_timestamp().is_some_and(|stamp| {
                    SystemTime::now()
                        .duration_since(stamp)
                        .is_ok_and(|age| age <= RACY_WINDOW)
                }) && unavailable.racy_inputs_unchanged()
            }
        }
    }

    fn inputs_valid(&self) -> bool {
        // An unavailable receipt or a failed stat cannot prove reuse safe.
        // Recompile through the listing collector in either case.
        self.ignore_inputs
            .as_ref()
            .is_ok_and(|inputs| inputs.valid().unwrap_or(false))
    }
}

impl FilesystemProject {
    pub(super) fn from_listing(root: &Path, files: Arc<BTreeSet<ProjectFile>>) -> Self {
        // Used only as the attribution source for an already completed cache call.
        Self::from_listing_and_matcher(
            root,
            files,
            Arc::new(
                BifrostIgnoreMatcher::build_with(root, &BTreeSet::new(), |_| Ok(None))
                    .expect("empty rules"),
            ),
        )
    }

    fn from_listing_and_matcher(
        root: &Path,
        files: Arc<BTreeSet<ProjectFile>>,
        matcher: Arc<BifrostIgnoreMatcher>,
    ) -> Self {
        let receipt = matcher.receipt_for(&files);
        let seed = SharedWorkspaceFileListing::new(Arc::clone(&files), Arc::new(Vec::new()));
        let witness = seed.downgrade();
        Self {
            project_reads: ProjectReadSlot::default(),
            exact_absence_authority: None,
            view_id: next_project_view_id(),
            owned_paths: Arc::new(AnalyzerOwnedPathsState::lexical_namespace(root)),
            root: root.to_path_buf(),
            contained_root: None,
            held_listing: false,
            nested_checkouts: Arc::default(),
            languages: detect_languages_in_files(&files),
            listing_count: Arc::new(AtomicUsize::new(0)),
            cached_listing: None,
            construction_listing: Arc::new(Mutex::new(None)),
            initial_listing: Arc::new(Mutex::new(InitialListing {
                listing: Some(seed),
                epoch: 0,
            })),
            bifrost_ignore: Arc::new(Mutex::new(IgnoreRulesSlot {
                generation: 0,
                snapshot: Some(IgnoreRulesSnapshot {
                    listing: Some(witness),
                    matcher: Ok(matcher),
                    receipt,
                    enumeration: WorkspaceEnumeration::Walk,
                    ignore_inputs: Err(ignore_inputs::unavailable(
                        root,
                        "no listing input receipt",
                    )),
                }),
            })),
        }
    }

    pub fn new(root: impl Into<PathBuf>) -> io::Result<Self> {
        let root = root.into().canonicalize()?.normalize();
        if !root.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("project root is not a directory: {}", root.display()),
            ));
        }

        let held = Arc::new(ContainedRoot::open(&root)?);
        Self::new_from_capability(held, false, Arc::default())
    }

    /// Capture a listing and its receipt for this construction only.
    pub fn capture_construction_listing(
        &self,
    ) -> io::Result<(ObservedWorkspaceFileListing, ConstructionListingGuard)> {
        assert!(self.cached_listing.is_none());
        let _project_read = self.project_reads.inventory(self.as_project());
        self.listing_count.fetch_add(1, Ordering::Relaxed);
        let (observed, receipt) = self.uncached_listing_with_receipt()?;
        publish_receipt(receipt.clone());
        let CapturedWorkspaceSelection::Matcher { matcher, .. } = &observed.selection else {
            panic!("filesystem listing must carry its matcher");
        };
        let mut slot = self
            .construction_listing
            .lock()
            .expect("construction listing lock");
        assert!(slot.is_none());
        *slot = Some(ConstructionListing {
            listing: observed.listing.clone(),
            matcher: matcher.clone(),
            receipt,
            directory_git: None,
        });
        Ok((
            observed,
            ConstructionListingGuard(Arc::clone(&self.construction_listing)),
        ))
    }

    /// Opt this project into a fresh, explicitly owned observation window.
    /// The caller keeps the guard only for the one evaluation that owns it.
    pub fn with_exact_absence_window(mut self) -> (Self, ExactAbsenceAuthorityGuard) {
        let (authority, guard) = ExactAbsenceAuthority::scoped();
        self.exact_absence_authority = Some(authority);
        (self, guard)
    }

    pub fn new_with_contained_root(held: Arc<ContainedRoot>) -> io::Result<Self> {
        Self::new_from_capability(held, true, Arc::default())
    }

    fn new_from_capability(
        held: Arc<ContainedRoot>,
        held_listing: bool,
        nested_checkouts: Arc<HashSet<DirectoryIdentity>>,
    ) -> io::Result<Self> {
        let root = held.root();
        let listing = if held_listing {
            collect_held_listing(
                &held,
                &nested_checkouts,
                &AnalyzerOwnedPaths::for_held_root(root),
            )?
        } else {
            collect_workspace_files_with_omissions(root)?
        };
        let files = Arc::new(listing.files);
        // Reuse the listing's decision, including its unreadable symlink paths.
        // A second compile reads every .bifrostignore again (#13313).
        let matcher = listing
            .matcher
            .expect("workspace listing captured its ignore matcher")
            .map_err(io::Error::from)?;
        let mut project = Self::from_listing_and_matcher(root, Arc::clone(&files), matcher);
        project.held_listing = held_listing;
        project.nested_checkouts = nested_checkouts;
        project.owned_paths = Arc::new(AnalyzerOwnedPathsState::new(root));
        project.contained_root = Some(held);
        let mut slot = project
            .bifrost_ignore
            .lock()
            .expect("Bifrost ignore matcher lock poisoned");
        let snapshot = slot
            .snapshot
            .as_mut()
            .expect("constructor captured matcher");
        snapshot.enumeration = listing.enumeration;
        // The seed is built from this construction's own fresh evidence.
        let witness = listing_witness(
            &snapshot.matcher,
            &listing.ignore_inputs,
            listing.enumeration,
        );
        snapshot.ignore_inputs = listing.ignore_inputs;
        drop(slot);
        project.set_initial_listing(
            Arc::new(listing.omissions),
            Arc::new(listing.alias_dependencies),
            witness,
        );
        Ok(project)
    }

    /// Construct a project whose `all_files` listing is served from `listing`
    /// instead of a fresh walk per call. The caller owns invalidation: wire
    /// the same cache handle to whatever observes workspace changes (the
    /// session file watcher) via [`Project::invalidate_cached_file_listing`].
    pub fn with_cached_listing(
        root: impl Into<PathBuf>,
        listing: Arc<WorkspaceFileListingCache>,
    ) -> io::Result<Self> {
        let root = root.into().canonicalize()?.normalize();
        if !root.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("project root is not a directory: {}", root.display()),
            ));
        }
        assert_eq!(
            root,
            listing.root(),
            "cached listing root must match the canonical project root"
        );
        let cached = listing.listing()?;
        let matcher = listing.matcher()?;
        let mut project =
            Self::from_listing_and_matcher(&root, Arc::clone(cached.files()), matcher);
        // The seed's snapshot has no input receipt, so no witness.
        project.set_initial_listing(Arc::clone(cached.omissions()), Arc::default(), None);
        project.owned_paths = Arc::clone(&listing.owned_paths);
        project.contained_root = Some(Arc::new(ContainedRoot::open(&root)?));
        project.cached_listing = Some(listing);
        Ok(project)
    }

    /// The construction seed's real omissions and aliases, replacing the
    /// placeholders the constructor started with. The seed is one new outer
    /// listing, and the retained walk's weak handle follows it, so the seed
    /// binds as a whole.
    fn set_initial_listing(
        &self,
        omissions: Arc<Vec<WorkspaceFileOmission>>,
        aliases: Arc<AliasDependencies>,
        witness: Option<[u8; 32]>,
    ) {
        let mut initial = self.initial_listing.lock().expect("initial listing lock");
        let placeholder = initial
            .listing
            .take()
            .expect("the constructor's seed is present");
        let seed = SharedWorkspaceFileListing::from_parts_witnessed(
            Arc::clone(placeholder.files()),
            omissions,
            aliases,
            witness,
        );
        let weak = seed.downgrade();
        initial.listing = Some(seed);
        if let Some(slot_listing) = self
            .bifrost_ignore
            .lock()
            .expect("Bifrost ignore matcher lock poisoned")
            .snapshot
            .as_mut()
            .and_then(|snapshot| snapshot.listing.as_mut())
        {
            *slot_listing = weak;
        }
    }

    fn held_root(&self) -> io::Result<&ContainedRoot> {
        self.contained_root.as_deref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "listing attribution has no disk authority",
            )
        })
    }

    fn held_exact_absence(&self, path: &Path) -> io::Result<ProjectPathAbsence> {
        use ProjectPathAbsence::*;
        validate_authority_rel(path)?;
        if self.is_bifrostignored(path).map_err(io::Error::from)? {
            return Ok(PresentOrUnproven);
        }

        let observed = self.observe_rel_path(path);
        {
            let _read = self.project_reads.git_ignore(self, path);
            publish_path_observation(&self.root, &observed, false);
            // The proof probes rules for absent names as well. Publish a
            // listing observation with the inventory input used for rules.
            self.all_files_with_omissions()?;
        }
        let _read = self.project_reads.path(self, path);
        publish_path_observation(&self.root, &observed, false);
        if observed.kind != WorkspacePathKind::Absent {
            return Ok(PresentOrUnproven);
        }
        let mut parent = self.held_root()?.open_sub_dir(Path::new(""))?;
        let target = self.root.join(path);
        let mut rules = Vec::new();
        if let Some(git) = held_git_dir(&parent)? {
            rules.push(read_held_gitignore(
                git.exclude_dir(),
                Path::new("info/exclude"),
                parent.root(),
            )?);
        }
        let mut parts = path.components().peekable();
        while let Some(part) = parts.next() {
            let name = part.as_os_str();
            let Some(name_text) = name.to_str() else {
                return Ok(PresentOrUnproven);
            };
            rules.push(held_gitignore(&parent, Path::new(".gitignore"))?);
            let absolute = parent.root().join(name);
            if held_ignore_matches(&rules, &target, false)
                || (parts.peek().is_some() && held_ignore_matches(&rules, &absolute, true))
            {
                return Ok(PresentOrUnproven);
            }
            let result = parent.probe_child_component(name);
            let missing = matches!(result, ChildComponentProbe::Absent);
            let key = probe_case_fold_key(name_text);
            for sibling in parent.read_dir_held()? {
                let sibling = sibling?.file_name();
                let Some(sibling) = sibling.to_str() else {
                    return Ok(PresentOrUnproven);
                };
                if (missing || sibling != name_text) && probe_case_fold_key(sibling) == key {
                    return Ok(PresentOrUnproven);
                }
            }
            match result {
                ChildComponentProbe::Directory(child) if parts.peek().is_some() => parent = child,
                ChildComponentProbe::Absent => return Ok(ProvenAbsent),
                _ => return Ok(PresentOrUnproven),
            }
        }
        Ok(PresentOrUnproven)
    }

    fn disk_coordinate<'a>(&self, file: &'a ProjectFile) -> io::Result<&'a Path> {
        if file.root() != self.root {
            return Err(contained_read::refuse(file.rel_path()));
        }
        validate_authority_rel(file.rel_path())?;
        Ok(file.rel_path())
    }

    pub fn root_path(&self) -> &Path {
        &self.root
    }

    /// The matcher of the private observation this request already made for
    /// the current walk generation, if any. A lookup agrees with the listing it
    /// follows even when the retained rules are still inside their racy window
    /// and an edit landed within it. The owner's publication never uses it.
    fn held_request_matcher(&self) -> Option<io::Result<Arc<BifrostIgnoreMatcher>>> {
        if LISTING_PUBLICATION.with(std::cell::Cell::get) {
            return None;
        }
        let generation = self
            .bifrost_ignore
            .lock()
            .expect("Bifrost ignore matcher lock poisoned")
            .generation;
        let ObservedWorkspaceFileListing {
            selection:
                CapturedWorkspaceSelection::Matcher {
                    matcher: held_matcher,
                    ..
                },
            ..
        } = super::carried_context::request_held_listing((self.view_id, generation))?
        else {
            return None;
        };
        Some(held_matcher.map_err(io::Error::from).inspect(|matcher| {
            publish_ignore_rules(matcher.rules_digest());
        }))
    }

    /// The whole-workspace matcher: cached listing, retained snapshot, or the
    /// matcher of a fresh walk. Never a matcher compiled for a subset, so the
    /// digest it publishes is the same on a cold and on a warm project (#13425).
    fn bifrost_ignore_matcher(&self) -> io::Result<Arc<BifrostIgnoreMatcher>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.ignore_rules(self.as_project()));
        if let Some(held) = self
            .construction_listing
            .lock()
            .expect("construction listing lock")
            .as_ref()
        {
            publish_receipt(held.receipt.clone());
            let matcher = held.matcher.clone().map_err(io::Error::from)?;
            publish_ignore_rules(matcher.rules_digest());
            return Ok(matcher);
        }
        if let Some(cache) = &self.cached_listing {
            let matcher = cache.matcher()?;
            publish_ignore_rules(matcher.rules_digest());
            return Ok(matcher);
        }
        if let Some(held) = self.held_request_matcher() {
            return held;
        }
        let retained = self
            .retained_for_reader()
            .map(|(matcher, _, reusable)| (matcher, reusable));
        // A retained matcher answers only while its input receipt holds. A
        // reader's listing no longer refreshes the slot, so a changed rule
        // input is met with a private observation of the current rules. An
        // empty slot (never walked, or explicitly invalidated) is filled by
        // the rule owner's walk.
        let publishing = LISTING_PUBLICATION.with(std::cell::Cell::get);
        let matcher = match retained {
            Some((matcher, true)) => matcher,
            // The owner's own listing just published this matcher; a second
            // publishing walk here would move the stamp under its keys.
            Some((matcher, false)) if publishing => matcher,
            Some((_, false)) => match self.private_observation()?.0.selection {
                CapturedWorkspaceSelection::Matcher { matcher, .. } => matcher,
                _ => unreachable!("a private observation carries its own walk's rules"),
            },
            // Another request emptied the slot after this request answered from
            // it: the request keeps its rules, so the private observation's
            // basis check applies instead of the publishing walk.
            None if self.request_reused_the_retained_matcher() => {
                match self.private_observation()?.0.selection {
                    CapturedWorkspaceSelection::Matcher { matcher, .. } => matcher,
                    _ => unreachable!("a private observation carries its own walk's rules"),
                }
            }
            None => self.walk_listing_and_matcher()?.matcher,
        }
        .map_err(io::Error::from)?;
        publish_ignore_rules(matcher.rules_digest());
        Ok(matcher)
    }

    /// The single owner of an uncached walk: it lists the workspace, captures
    /// the matcher of that same listing and publishes both as the retained
    /// snapshot. Every consumer of whole-workspace rules takes its matcher from
    /// here, so no digest is ever compiled for another file set than the
    /// listing's own (#13425).
    fn walk_listing_and_matcher(&self) -> io::Result<WalkedListing> {
        let (generation, listing, shared, matcher, receipt) = self.observe_listing()?;
        let ignore_observation = retained_ignore_observation_of(&matcher, &listing.ignore_inputs);
        #[cfg(test)]
        BEFORE_IGNORE_MATCHER_PUBLICATION.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
        let mut slot = self
            .bifrost_ignore
            .lock()
            .expect("Bifrost ignore matcher lock poisoned");
        // Competing captures cannot establish which retained rules belong to
        // this caller's listing. On conflict, force the next consumer (even a
        // prior winning walk) through matcher rebuilding, never old publication.
        let published_generation = if slot.generation == generation {
            slot.replace(Some(IgnoreRulesSnapshot {
                listing: Some(shared.downgrade()),
                matcher: matcher.clone(),
                receipt: receipt.clone(),
                enumeration: listing.enumeration,
                ignore_inputs: listing.ignore_inputs,
            }));
            Some(slot.generation)
        } else {
            slot.replace(None);
            None
        };
        drop(slot);
        let selection = CapturedWorkspaceSelection::Matcher {
            matcher: matcher.clone(),
            lineage: None,
            git_backed: listing.enumeration == WorkspaceEnumeration::Git,
        };
        Ok(WalkedListing {
            selection,
            ignore_observation,
            listing: shared,
            matcher,
            receipt,
            published_generation,
        })
    }

    /// One private observation: list the workspace, capture the matcher of
    /// that same listing, and build the receipt, reading the retained
    /// snapshot but never changing the slot or its walk generation.
    #[allow(clippy::type_complexity)]
    fn observe_listing(
        &self,
    ) -> io::Result<(
        u64,
        WorkspaceFileListing,
        SharedWorkspaceFileListing,
        Result<Arc<BifrostIgnoreMatcher>, IgnoreObservationError>,
        ProjectReadReceipt,
    )> {
        let slot = self
            .bifrost_ignore
            .lock()
            .expect("Bifrost ignore matcher lock poisoned");
        let retained = slot.snapshot.clone();
        let generation = slot.generation;
        drop(slot);
        // Both discovery and rule reuse follow the listing's input receipt.
        // Explicit invalidation clears the slot; unreported rule edits fail
        // its stat identities. An uncertified receipt cannot authorize reuse.
        let mut listing = if self.held_listing {
            collect_held_listing(
                self.held_root()?,
                &self.nested_checkouts,
                &self.analyzer_owned_paths(),
            )?
        } else {
            collect_workspace_files_with_retained_matcher(
                &self.root,
                retained.as_ref(),
                &self.analyzer_owned_paths(),
            )?
        };
        let matcher = listing.matcher.take().expect("listing matcher captured");
        // Every walk, private or the owner's, builds its own value with the
        // witness of its own evidence.
        let shared = SharedWorkspaceFileListing::from_parts_witnessed(
            Arc::new(std::mem::take(&mut listing.files)),
            Arc::new(std::mem::take(&mut listing.omissions)),
            Arc::new(std::mem::take(&mut listing.alias_dependencies)),
            listing_witness(&matcher, &listing.ignore_inputs, listing.enumeration),
        );
        let receipt = ignore_matcher_receipt(&matcher, shared.files());
        Ok((generation, listing, shared, matcher, receipt))
    }

    /// One private observation, shared by every consumer of the current
    /// request: a project that cannot prove its retained rules reusable would
    /// otherwise walk the workspace (and, with a submodule, scan the whole
    /// repository) once per lookup. Outside any request scope each call
    /// observes for itself. Never retained past the request.
    fn private_observation(
        &self,
    ) -> io::Result<(ObservedWorkspaceFileListing, ProjectReadReceipt)> {
        // A point lookup of this request that reused the retained matcher
        // fixed the request's rules. A listing may not answer the same
        // request under different rules: a stale basis is refused, and
        // nothing of the refused observation is kept for the request. The
        // verdict arrives under the request's lock (holder before slot).
        let observe = |basis: Option<[u8; 32]>| {
            let (observed_generation, listing, shared, matcher, receipt) =
                self.observe_listing()?;
            if let Some(basis) = basis
                && !matches!(&matcher, Ok(matcher) if matcher.rules_digest() == basis)
            {
                return Err(stale_listing_error());
            }
            // A fresh walk that finds rules the retained matcher does not know
            // (a new directory with its own ignore file) proves the retained
            // matcher stale. A reader never publishes, but it must not leave a
            // matcher in place that it just contradicted, or a point lookup
            // would answer under rules this listing already left behind.
            // Conversely, when the retained snapshot only held a racy receipt
            // and this walk non-racily re-verified the exact same ruleset,
            // enumeration, file-set receipt, and live listing at the same
            // generation, refresh only `ignore_inputs` so `receipt_allows_reuse`
            // does not stay false forever.
            if let Ok(new_matcher) = &matcher {
                let mut slot = self
                    .bifrost_ignore
                    .lock()
                    .expect("Bifrost ignore matcher lock poisoned");
                let retained_digest = slot
                    .snapshot
                    .as_ref()
                    .and_then(|snapshot| snapshot.matcher.as_ref().ok())
                    .map(|old_matcher| old_matcher.rules_digest());
                if retained_digest.is_some_and(|retained| retained != new_matcher.rules_digest()) {
                    // The generation stays: the request's captured listing is keyed
                    // by it, and the request must keep reading that one observation.
                    slot.snapshot = None;
                } else if slot.generation == observed_generation
                    && let Some(snapshot) = slot.snapshot.as_mut()
                    && snapshot
                        .ignore_inputs
                        .as_ref()
                        .is_err_and(|unavailable| unavailable.racy_timestamp().is_some())
                    && snapshot
                        .matcher
                        .as_ref()
                        .is_ok_and(|old| old.rules_digest() == new_matcher.rules_digest())
                    && let Ok(new_inputs) = &listing.ignore_inputs
                    && snapshot.enumeration == listing.enumeration
                    && snapshot.receipt.incomplete.is_none()
                    && receipt.incomplete.is_none()
                    && snapshot.receipt.listing == receipt.listing
                    && snapshot.receipt.inventory == receipt.inventory
                    && snapshot.receipt.ignore_rules == receipt.ignore_rules
                    && snapshot
                        .listing
                        .as_ref()
                        .and_then(WeakWorkspaceFileListing::upgrade)
                        .is_none_or(|old| {
                            old.files() == shared.files() && old.omissions() == shared.omissions()
                        })
                {
                    snapshot.ignore_inputs = Ok(new_inputs.clone());
                }
            }
            #[cfg(test)]
            {
                // Taken before it runs, so a hook can arm the next one.
                let hook = BEFORE_IGNORE_MATCHER_PUBLICATION.with(|hook| hook.borrow_mut().take());
                if let Some(hook) = hook {
                    hook();
                }
            }
            let ignore_observation =
                retained_ignore_observation_of(&matcher, &listing.ignore_inputs);
            Ok((
                ObservedWorkspaceFileListing {
                    configuration_omissions_complete: true,
                    omission_digest: None,
                    selection: CapturedWorkspaceSelection::Matcher {
                        matcher,
                        lineage: None,
                        git_backed: listing.enumeration == WorkspaceEnumeration::Git,
                    },
                    listing: shared,
                    ignore_observation,
                },
                receipt,
            ))
        };
        // The view is the project and its walk generation: an invalidation
        // moves the generation, so a listing observed before it is not served
        // after it.
        let generation = self
            .bifrost_ignore
            .lock()
            .expect("Bifrost ignore matcher lock poisoned")
            .generation;
        match super::carried_context::request_private_listing((self.view_id, generation), observe) {
            Some(shared) => shared,
            None => observe(None),
        }
    }

    /// Whether this request already answered a point lookup from the retained
    /// matcher, whose rules it must keep: another request may have emptied the
    /// slot since, but the listing still goes through the basis check.
    fn request_reused_the_retained_matcher(&self) -> bool {
        let generation = self
            .bifrost_ignore
            .lock()
            .expect("Bifrost ignore matcher lock poisoned")
            .generation;
        super::carried_context::request_reuse_basis((self.view_id, generation)).is_some()
    }

    /// Whether the current request already holds a private observation of this
    /// project's current view.
    fn request_holds_listing(&self) -> bool {
        let generation = self
            .bifrost_ignore
            .lock()
            .expect("Bifrost ignore matcher lock poisoned")
            .generation;
        super::carried_context::request_held_listing((self.view_id, generation)).is_some()
    }

    /// The retained matcher and receipt, and whether a reader may answer from
    /// them now; `None` when the slot is empty. Within a request the verdict is
    /// computed once per view and generation, so a stable workspace pays one
    /// check of its ignore inputs per request rather than one per lookup.
    fn retained_for_reader(
        &self,
    ) -> Option<(
        Result<Arc<BifrostIgnoreMatcher>, IgnoreObservationError>,
        ProjectReadReceipt,
        bool,
    )> {
        use super::carried_context::request_reuse_verdict;
        loop {
            let (generation, matcher, receipt) = {
                let slot = self
                    .bifrost_ignore
                    .lock()
                    .expect("Bifrost ignore matcher lock poisoned");
                let snapshot = slot.snapshot.as_ref()?;
                (
                    slot.generation,
                    snapshot.matcher.clone(),
                    snapshot.receipt.clone(),
                )
            };
            let view = (self.view_id, generation);
            // The check stats every recorded input, so inside a request it
            // runs once for all workers (the holder serializes them) and
            // outside a request under the slot lock instead of cloning the
            // receipt.
            let reusable = match request_reuse_verdict(view, || {
                let slot = self
                    .bifrost_ignore
                    .lock()
                    .expect("Bifrost ignore matcher lock poisoned");
                if slot.generation != generation {
                    return None;
                }
                let snapshot = slot.snapshot.as_ref()?;
                let inputs = snapshot.ignore_inputs.clone();
                // The rules this request answers under from now on.
                let basis = snapshot
                    .matcher
                    .as_ref()
                    .ok()
                    .map(|matcher| matcher.rules_digest());
                drop(slot);
                Some((IgnoreRulesSnapshot::receipt_allows_reuse(&inputs), basis))
            }) {
                Some(Some(verdict)) => verdict,
                // The view moved or emptied while checking: take a new snapshot.
                Some(None) => continue,
                None => {
                    let slot = self
                        .bifrost_ignore
                        .lock()
                        .expect("Bifrost ignore matcher lock poisoned");
                    if slot.generation != generation {
                        continue;
                    }
                    slot.snapshot.as_ref()?.reader_may_reuse()
                }
            };
            return Some((matcher, receipt, reusable));
        }
    }

    fn retained_slot_is_empty(&self) -> bool {
        self.bifrost_ignore
            .lock()
            .expect("Bifrost ignore matcher lock poisoned")
            .snapshot
            .is_none()
    }

    /// The matcher this project has already built, if it has built one.
    ///
    /// A retained matcher answers path queries from its own rules. Uncached
    /// walks verify its ignore-input receipt independently. Producing a listing
    /// to hand to an already-built matcher
    /// is therefore pure waste, and on this project it is expensive waste -- a
    /// directory walk plus a whole-repository `git status` subprocess. That
    /// cost landed on `is_bifrostignored`, which answers one path per call and
    /// is called once per path in loops over a whole revision, so a warm
    /// `--diff-base` policy run spawned one repository-wide `git status` per
    /// committed blob (#2769).
    fn cached_bifrost_ignore_matcher(&self) -> io::Result<Option<Arc<BifrostIgnoreMatcher>>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.ignore_rules(self.as_project()));
        if let Some(held) = self
            .construction_listing
            .lock()
            .expect("construction listing lock")
            .as_ref()
        {
            publish_receipt(held.receipt.clone());
            let matcher = held.matcher.clone().map_err(io::Error::from)?;
            publish_ignore_rules(matcher.rules_digest());
            return Ok(Some(matcher));
        }
        if let Some(cache) = &self.cached_listing {
            let matcher = cache.matcher()?;
            publish_ignore_rules(matcher.rules_digest());
            return Ok(Some(matcher));
        }
        if let Some(held) = self.held_request_matcher() {
            return held.map(Some);
        }
        let Some((matcher, receipt, reusable)) = self.retained_for_reader() else {
            return Ok(None);
        };
        // A reader answers from the retained rules only while its receipt
        // still holds. Otherwise the caller takes a private observation of the
        // live rules, so a point lookup agrees with a listing made after an
        // unreported edit. The owner's own scope keeps the retained rules.
        if !reusable && !LISTING_PUBLICATION.with(std::cell::Cell::get) {
            return Ok(None);
        }
        publish_receipt(receipt);
        let matcher = matcher.map_err(io::Error::from)?;
        publish_ignore_rules(matcher.rules_digest());
        Ok(Some(matcher))
    }

    fn uncached_listing_with_receipt(
        &self,
    ) -> io::Result<(ObservedWorkspaceFileListing, ProjectReadReceipt)> {
        if let Some((mut observed, mut receipt, generation)) = self.take_initial_listing() {
            if SHARE_OWNER_LISTING.with(std::cell::Cell::get) {
                (observed, receipt) = super::carried_context::bind_request_listing(
                    (self.view_id, generation),
                    observed,
                    receipt,
                )?;
            }
            return Ok((observed, receipt));
        }
        // Only the owner's publication (see `publishing_workspace_listing`)
        // replaces the slot, so only it moves the walk generation. Any other
        // reader, such as the JVM catalog's background selection, is not a new
        // view: it observes privately and registers what it saw through its
        // receipt, so a generation's accounting never depends on who read last.
        //
        // An explicitly invalidated slot is empty: no keys can bind to it, so
        // the first listing refills it, as the matcher path does.
        // An emptied slot is refilled by the next owner walk, unless this request
        // already holds its own observation, which it must keep reading.
        if LISTING_PUBLICATION.with(std::cell::Cell::get)
            || (self.retained_slot_is_empty()
                && !self.request_holds_listing()
                && !self.request_reused_the_retained_matcher())
        {
            let walked = self.walk_listing_and_matcher()?;
            let mut observed = ObservedWorkspaceFileListing {
                configuration_omissions_complete: true,
                omission_digest: None,
                selection: walked.selection,
                listing: walked.listing,
                ignore_observation: walked.ignore_observation,
            };
            let mut receipt = walked.receipt;
            if SHARE_OWNER_LISTING.with(std::cell::Cell::get)
                && let Some(generation) = walked.published_generation
            {
                (observed, receipt) = super::carried_context::bind_request_listing(
                    (self.view_id, generation),
                    observed,
                    receipt,
                )?;
            }
            Ok((observed, receipt))
        } else {
            self.private_observation()
        }
    }

    /// Consume the seed once, consistent as of construction. Every later
    /// uncached walk guards matcher reuse with the ignore-input receipt.
    fn take_initial_listing(
        &self,
    ) -> Option<(ObservedWorkspaceFileListing, ProjectReadReceipt, u64)> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        let mut initial = self
            .initial_listing
            .lock()
            .expect("initial workspace listing mutex poisoned");
        let seed = initial.listing.take()?;
        // Invalidation takes these locks in the same order. Capture the seed's
        // own receipt before another consumer can begin an uncached walk.
        let slot = self
            .bifrost_ignore
            .lock()
            .expect("Bifrost ignore matcher lock poisoned");
        // Only the constructor's untouched slot belongs to this seed. A
        // competing uncached capture replaced its receipt; acquire a fresh
        // listing rather than pairing the seed with that later observation.
        if slot.generation != 0 {
            return None;
        }
        // A reader's private walk that contradicts the retained rules clears
        // the matcher without moving the generation, so the matcher can be
        // gone before this first read. The seed then has no rules to pair
        // with, and the caller acquires a fresh listing.
        let snapshot = slot.snapshot.as_ref()?;
        let receipt = snapshot.receipt.clone();
        Some((
            ObservedWorkspaceFileListing {
                configuration_omissions_complete: true,
                omission_digest: None,
                selection: CapturedWorkspaceSelection::Matcher {
                    matcher: snapshot.matcher.clone(),
                    lineage: None,
                    git_backed: snapshot.enumeration == WorkspaceEnumeration::Git,
                },
                listing: seed,
                ignore_observation: retained_ignore_observation_of(
                    &snapshot.matcher,
                    &snapshot.ignore_inputs,
                ),
            },
            receipt,
            slot.generation,
        ))
    }
}

impl FilesystemProject {
    /// The live class of `relative`, resolved through the held root while the
    /// root path still names it. Opening the root is a directory-identity and
    /// mount query, so one open per source path made every path-admission
    /// check cost more than the check; a root that was replaced, moved or
    /// removed falls back to opening the path afresh, which is what every
    /// call did before.
    fn live_path_class(
        &self,
        relative: &Path,
    ) -> io::Result<Option<crate::analyzer_owned_paths::AnalyzerOwnedPathClass>> {
        let owned = self.owned_paths.snapshot();
        // Known owned paths are refused lexically before anything touches the
        // filesystem, as `live_path_class` orders it.
        if let Some(class) = crate::analyzer_owned_paths::normalize_relative(relative)
            .and_then(|relative| owned.classify(&self.root.join(relative)))
        {
            return Ok(Some(class));
        }
        match self.contained_root.as_deref() {
            Some(held) if held.names_held_directory() => {
                owned.live_path_class_in_root(held, relative)
            }
            _ => owned.live_path_class(relative),
        }
    }
}

impl FilesystemProject {
    fn probe_exact_path_absence_impl(
        &self,
        rel_path: &Path,
        window: Option<ExactAbsenceAuthority>,
    ) -> ProjectPathAbsence {
        if self.held_listing {
            return self
                .held_exact_absence(rel_path)
                .unwrap_or(ProjectPathAbsence::PresentOrUnproven);
        }
        // 1. Reject empty, absolute, `..`, or non-Normal components.
        let mut components = Vec::new();
        for component in rel_path.components() {
            match component {
                std::path::Component::Normal(part) => {
                    let Some(s) = part.to_str() else {
                        return ProjectPathAbsence::PresentOrUnproven;
                    };
                    components.push((part, s));
                }
                _ => return ProjectPathAbsence::PresentOrUnproven,
            }
        }
        if components.is_empty() {
            return ProjectPathAbsence::PresentOrUnproven;
        }

        // 2. Check `.bifrostignore` (records `slot.ignore_rules(self)` and
        // checks all ancestor directories as well as the leaf).
        match self.is_bifrostignored(rel_path) {
            Ok(false) => {}
            Ok(true) | Err(_) => return ProjectPathAbsence::PresentOrUnproven,
        }

        // 3. Check `.gitignore` hierarchy even when absent (recording
        // `slot.git_ignore(self, rel_path)`).
        let _git_ignore_read = self
            .project_read_slot()
            .map(|slot| slot.git_ignore(self.as_project(), rel_path));
        match is_path_gitignored_for_absence_probe(&self.root, rel_path) {
            Ok(false) => {}
            Ok(true) | Err(_) => return ProjectPathAbsence::PresentOrUnproven,
        }

        // 4. Record exact-path read and walk each component prefix with
        // `symlink_metadata`, checking for case-fold collisions on `NotFound`.
        let _path_read = self
            .project_read_slot()
            .map(|slot| slot.path(self.as_project(), rel_path));
        let mut current = self.root.clone();
        let last_idx = components.len() - 1;
        for (idx, (part, part_str)) in components.iter().enumerate() {
            let parent = current.clone();
            current.push(part);
            match std::fs::symlink_metadata(&current) {
                Ok(meta) if idx < last_idx && meta.file_type().is_dir() => {
                    if directory_has_other_case_fold_sibling_or_error(&parent, part_str) {
                        return ProjectPathAbsence::PresentOrUnproven;
                    }
                    continue;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if directory_has_case_fold_collision_or_error(&parent, part_str) {
                        return ProjectPathAbsence::PresentOrUnproven;
                    }
                    if _git_ignore_read
                        .as_ref()
                        .is_some_and(|read| read.is_outermost())
                        && let Some(authority) = window.filter(ExactAbsenceAuthority::is_live)
                    {
                        super::project_reads::publish_exact_absence(
                            _git_ignore_read.as_ref().expect("outermost getter"),
                            &self.root,
                            rel_path,
                            authority,
                        );
                    }
                    return ProjectPathAbsence::ProvenAbsent;
                }
                // File, dir at leaf, valid/dangling symlink, symlink-to-dir,
                // FIFO, or any non-NotFound I/O error: fail closed.
                Ok(_) | Err(_) => return ProjectPathAbsence::PresentOrUnproven,
            }
        }
        ProjectPathAbsence::PresentOrUnproven
    }
}

impl Project for FilesystemProject {
    fn configuration_listing_omissions_complete(&self) -> bool {
        record_omission_certification(self.as_project(), true);
        true
    }
    fn exact_absence_authority(&self) -> Option<ExactAbsenceAuthority> {
        self.exact_absence_authority
            .as_ref()
            .filter(|authority| authority.is_live())
            .cloned()
    }

    #[cfg(windows)]
    fn watcher_path_requires_listing_refresh(&self, file: &ProjectFile) -> bool {
        first_reserved_prefix(file.rel_path()).is_some()
    }

    fn source_path_refusal(&self, relative: &Path) -> Option<SourcePathRefusal> {
        live_source_path_refusal(self.live_path_class(relative))
    }

    fn check_source_read_admission(&self, relative: &Path) -> io::Result<()> {
        check_live_source_read_admission(self.root(), self.live_path_class(relative), relative)
    }

    fn analyzer_owned_paths(&self) -> Arc<AnalyzerOwnedPaths> {
        self.owned_paths.snapshot()
    }
    fn configure_generated_directories(&self, directories: &[PathBuf]) {
        if self.owned_paths.configure(directories) {
            self.invalidate_cached_file_listing();
        }
    }

    fn preflight_ignore_input_timestamps(
        &self,
        changed: &BTreeSet<ProjectFile>,
        directory_scopes: &BTreeSet<ProjectFile>,
    ) -> Result<IgnoreInputPreflight, InputReceiptUnavailable> {
        if self.held_listing {
            return Ok(IgnoreInputPreflight::NeedsAcquisition);
        }
        let retained = if let Some(cache) = &self.cached_listing {
            cache
                .cached
                .lock()
                .expect("workspace listing mutex poisoned")
                .as_ref()
                .map(|listing| (listing.enumeration, listing.ignore_inputs.clone()))
        } else {
            self.bifrost_ignore
                .lock()
                .expect("Bifrost ignore matcher lock poisoned")
                .snapshot
                .as_ref()
                .map(|snapshot| (snapshot.enumeration, snapshot.ignore_inputs.clone()))
        };
        // With nothing retained (watcher registration clears the cache) the
        // acquisition this fence leads to enumerates through Git whenever the
        // root has a worktree index, so the preflight must check that index too.
        let enumeration = retained.as_ref().map(|(mode, _)| *mode).unwrap_or_else(|| {
            if matches!(crate::gitblob::worktree_index_path(&self.root), Ok(Some(_))) {
                WorkspaceEnumeration::Git
            } else {
                WorkspaceEnumeration::Walk
            }
        });
        let receipt = retained.as_ref().map(|(_, receipt)| receipt);
        ignore_inputs::preflight(
            &self.root,
            &self.analyzer_owned_paths(),
            enumeration,
            receipt,
            changed,
            directory_scopes,
        )
    }

    fn retained_ignore_input_paths(&self) -> Vec<PathBuf> {
        if let Some(cache) = &self.cached_listing {
            let retained = cache
                .cached
                .lock()
                .expect("workspace listing mutex poisoned");
            return retained.as_ref().map_or_else(Vec::new, |listing| {
                listing.ignore_inputs.as_ref().map_or_else(
                    |_| Vec::new(),
                    |inputs| inputs.paths().map(Path::to_path_buf).collect(),
                )
            });
        }
        let retained = self
            .bifrost_ignore
            .lock()
            .expect("Bifrost ignore matcher lock poisoned");
        retained
            .snapshot
            .as_ref()
            .map_or_else(Vec::new, |snapshot| {
                snapshot.ignore_inputs.as_ref().map_or_else(
                    |_| Vec::new(),
                    |inputs| inputs.paths().map(Path::to_path_buf).collect(),
                )
            })
    }

    fn listing_receipt_structurally_unknown(&self) -> bool {
        self.cached_listing
            .as_ref()
            .is_some_and(|cache| cache.receipt_structurally_unknown())
    }

    fn entry_is_symlink(&self, rel_path: &Path) -> io::Result<bool> {
        validate_authority_rel(rel_path)?;
        match self.held_root()?.symlink_metadata(rel_path) {
            Ok(metadata) => Ok(metadata.is_symlink()),
            Err(error) if crate::path_utils::is_removed_path_error(&error) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn enumerates_listing_per_observation(&self) -> bool {
        // A cached listing is maintained by events between observations, and
        // a held listing is a revision's frozen root.
        self.cached_listing.is_none() && !self.held_listing
    }

    fn membership_point_observation(
        &self,
        listing: &SharedWorkspaceFileListing,
    ) -> Option<WorkspaceMembershipPointObservation> {
        self.cached_listing
            .as_ref()?
            .membership_point_observation(listing)
    }

    fn listing_ignore_inputs_verified(&self, listing: &SharedWorkspaceFileListing) -> bool {
        // Uncached walks currently discard InputReceipt (#13313). They already
        // enumerate on each update, so conservative reselection adds no new
        // asymptotic cost. Do not independently retain their receipt here.
        self.cached_listing
            .as_ref()
            .is_some_and(|cache| cache.listing_ignore_inputs_verified(listing))
    }

    fn retained_ignore_observation(&self) -> RetainedIgnoreObservation {
        let Some(cache) = &self.cached_listing else {
            let retained = self
                .bifrost_ignore
                .lock()
                .expect("Bifrost ignore matcher lock poisoned");
            return match retained.snapshot.as_ref() {
                None => RetainedIgnoreObservation::NotListed,
                Some(snapshot) => {
                    retained_ignore_observation_of(&snapshot.matcher, &snapshot.ignore_inputs)
                }
            };
        };
        let retained = cache
            .cached
            .lock()
            .expect("workspace listing mutex poisoned");
        let Some(listing) = retained.as_ref().filter(|listing| {
            !listing.revalidation_pending
                && listing.generation == cache.generation.load(Ordering::Acquire)
        }) else {
            return RetainedIgnoreObservation::NotListed;
        };
        retained_ignore_observation_of(&listing.matcher, &listing.ignore_inputs)
    }
    fn has_exact_directory_entry(&self, file: &ProjectFile) -> io::Result<bool> {
        let rel = self.disk_coordinate(file)?;
        let Some((parent, name)) = rel.parent().zip(rel.file_name()) else {
            return Ok(false);
        };
        let dir = match self.held_root()?.open_sub_dir(parent) {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        for entry in dir.read_dir_held()? {
            if entry?.file_name() == name {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn directory_entries(&self, parent: &Path) -> io::Result<BTreeSet<ProjectFile>> {
        if !self.held_listing {
            // Hold the lock across the walk: the shared repository is Send but not Sync.
            let mut listing = self
                .construction_listing
                .lock()
                .expect("construction listing lock");
            if let Some(listing) = listing.as_mut() {
                if listing.directory_git.is_none() {
                    listing.directory_git = Some(directory_git_snapshot(self.root())?);
                }
                return disk_directory_entries_with_snapshot(
                    self,
                    parent,
                    listing
                        .directory_git
                        .as_ref()
                        .expect("initialized")
                        .as_ref(),
                );
            }
            return disk_directory_entries(self, parent);
        }
        let root = self.held_root()?;
        let (tracked, mut rules) = held_git_inputs(root)?;
        let mut dir = root.open_sub_dir(Path::new(""))?;
        let mut excluded = false;
        rules.push(held_gitignore(&dir, Path::new(".gitignore"))?);
        for part in parent.components() {
            let name = part.as_os_str();
            excluded |= held_ignore_matches(&rules, &dir.root().join(name), true);
            dir = dir.open_child_dir(name)?;
            rules.push(held_gitignore(&dir, Path::new(".gitignore"))?);
        }
        let owned_paths = self.analyzer_owned_paths();
        let mut files = BTreeSet::new();
        for entry in dir.read_dir_held()? {
            let entry = entry?;
            let name = entry.file_name();
            let relative = parent.join(&name);
            let absolute = root.root().join(&relative);
            if name == ".git" || relative.to_str().is_none() || owned_paths.contains(&absolute) {
                continue;
            }
            let kind = entry.file_type()?;
            if kind.is_dir()
                || kind.is_file()
                    && (tracked.contains(&relative)
                        || !excluded && !held_ignore_matches(&rules, &absolute, false))
            {
                files.insert(ProjectFile::new(self.root.clone(), relative));
            }
        }
        Ok(files)
    }

    fn view_stamp(&self) -> Option<ProjectViewStamp> {
        let initial = self
            .initial_listing
            .lock()
            .expect("initial workspace listing mutex poisoned");
        let own = ProjectViewStamp::own(self.view_id, initial.epoch);
        Some(match &self.cached_listing {
            Some(cache) => own.over(cache.view_stamp()),
            None => own,
        })
    }
    fn file_listing_stamp(&self) -> Option<Vec<ProjectViewStamp>> {
        let initial = self
            .initial_listing
            .lock()
            .expect("initial workspace listing mutex poisoned");
        let own = ProjectViewStamp::own(self.view_id, initial.epoch);
        Some(vec![match &self.cached_listing {
            Some(cache) => own.over(cache.file_listing_stamp()),
            None => own,
        }])
    }

    fn ignore_rules_digest(&self) -> io::Result<[u8; 32]> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.ignore_rules(self.as_project()));
        if let Some(matcher) = self.cached_bifrost_ignore_matcher()? {
            return Ok(matcher.rules_digest());
        }
        Ok(self.bifrost_ignore_matcher()?.rules_digest())
    }
    fn project_read_slot(&self) -> Option<&ProjectReadSlot> {
        Some(&self.project_reads)
    }
    fn install_read_recorder(&self, capability: ReadCapability) -> bool {
        if let Some(cache) = &self.cached_listing {
            cache.project_reads.install(capability.clone());
        }
        self.project_reads.install(capability);
        true
    }
    fn open_disk_file(&self, file: &ProjectFile) -> io::Result<std::fs::File> {
        map_source_open(self.held_root()?.open_file(self.disk_coordinate(file)?))
    }

    fn observe_rel_path(&self, rel_path: &Path) -> PathObservation {
        let kind = match validate_authority_rel(rel_path).and_then(|()| self.held_root()) {
            Ok(held) => workspace_path_kind_for_root(held, rel_path),
            Err(error) => path_kind_for_error(&error),
        };
        PathObservation {
            workspace_rel: rel_path.to_owned(),
            observed_root: Some(self.root.clone()),
            kind,
        }
    }

    fn read_source(&self, file: &ProjectFile) -> io::Result<String> {
        self.read_source_snapshot(file)
            .map(|snapshot| snapshot.source().to_owned())
    }

    fn read_source_limited(
        &self,
        file: &ProjectFile,
        max_bytes: usize,
    ) -> io::Result<Option<String>> {
        self.read_source_snapshot_limited(file, max_bytes)
            .map(|snapshot| snapshot.map(|snapshot| snapshot.source().to_owned()))
    }

    fn read_file_snapshot(&self, file: &ProjectFile) -> io::Result<ProjectFileSnapshot> {
        self.check_source_read_admission(file.rel_path())?;
        self.project_reads.source(
            self.as_project(),
            file,
            || snapshot_from_open(self.open_disk_file(file)?),
            |snapshot| Some(snapshot.oid()),
        )
    }

    fn read_source_snapshot(&self, file: &ProjectFile) -> io::Result<ProjectSourceSnapshot> {
        self.read_file_snapshot(file)?.decode()
    }

    fn read_source_snapshot_limited(
        &self,
        file: &ProjectFile,
        max_bytes: usize,
    ) -> io::Result<Option<ProjectSourceSnapshot>> {
        self.check_source_read_admission(file.rel_path())?;
        self.project_reads.source(
            self.as_project(),
            file,
            || snapshot_from_open_limited(self.open_disk_file(file)?, max_bytes),
            |source| source.as_ref().map(ProjectSourceSnapshot::oid),
        )
    }

    fn source_len(&self, file: &ProjectFile) -> io::Result<Option<u64>> {
        self.check_source_read_admission(file.rel_path())?;
        match self.open_disk_file(file) {
            Ok(opened) => opened.metadata().map(|metadata| Some(metadata.len())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn root(&self) -> &Path {
        self.root_path()
    }

    fn analyzer_languages(&self) -> BTreeSet<Language> {
        self.project_reads
            .languages(self.as_project(), || self.languages.clone())
    }

    fn workspace_file_listing_count(&self) -> usize {
        self.listing_count.load(Ordering::Relaxed)
    }

    fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        self.all_files_shared().map(|files| (*files).clone())
    }

    fn authoritative_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
        if let Some(held) = self
            .construction_listing
            .lock()
            .expect("construction listing lock")
            .as_ref()
        {
            return Ok(held.listing.files().as_ref().clone());
        }
        collect_workspace_files_with_retained_matcher(
            &self.root,
            None,
            &self.analyzer_owned_paths(),
        )
        .map(|listing| listing.files)
    }

    fn authoritative_files_with_omissions(&self) -> io::Result<SharedWorkspaceFileListing> {
        if let Some(held) = self
            .construction_listing
            .lock()
            .expect("construction listing lock")
            .as_ref()
        {
            return Ok(held.listing.clone());
        }
        collect_workspace_files_with_retained_matcher(
            &self.root,
            None,
            &self.analyzer_owned_paths(),
        )
        .map(|listing| {
            SharedWorkspaceFileListing::from_parts(
                Arc::new(listing.files),
                Arc::new(listing.omissions),
                Arc::new(listing.alias_dependencies),
            )
        })
    }

    fn all_files_shared(&self) -> io::Result<Arc<BTreeSet<ProjectFile>>> {
        self.all_files_with_ignore_observation()
            .map(|observed| Arc::clone(observed.listing.files()))
    }

    fn cached_omissions_if_available(&self) -> io::Result<Option<Arc<Vec<WorkspaceFileOmission>>>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        Ok(self.cached_listing.as_ref().and_then(|cache| {
            cache
                .cached_listing()
                .map(|listing| Arc::clone(listing.omissions()))
        }))
    }
    fn cached_listing_if_available(&self) -> io::Result<Option<SharedWorkspaceFileListing>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        Ok(self
            .cached_listing
            .as_ref()
            .and_then(|cache| cache.cached_listing()))
    }
    fn cached_analyzable_files_from(
        &self,
        files: &BTreeSet<ProjectFile>,
        language: Language,
    ) -> io::Result<Option<BTreeSet<ProjectFile>>> {
        let _project_read = listing_read(self);
        Ok(self
            .cached_listing
            .as_ref()
            .and_then(|cache| cache.cached_analyzable_files_from(files, language)))
    }
    fn all_files_with_omissions(&self) -> io::Result<SharedWorkspaceFileListing> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        let observed = self.all_files_with_ignore_observation()?;
        observed.publish_omissions();
        Ok(observed.listing)
    }

    fn all_files_with_ignore_observation_for(
        &self,
        _additional_files: &BTreeSet<ProjectFile>,
    ) -> io::Result<ObservedWorkspaceFileListing> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        self.listing_count.fetch_add(1, Ordering::Relaxed);
        if let Some(cache) = &self.cached_listing {
            return cache.listing_with_ignore_observation();
        }
        let (observed, receipt) = self.uncached_listing_with_receipt()?;
        publish_receipt(receipt);
        Ok(observed)
    }

    fn bind_listing(
        &self,
        listing: &SharedWorkspaceFileListing,
    ) -> io::Result<ObservedWorkspaceFileListing> {
        if let Some(cache) = &self.cached_listing {
            // The cached owner has one rule set for its generation, so the
            // pair binds only while it is that generation's current entry. A
            // revalidation or invalidation in between leaves it unbound, and
            // the caller reacquires the listing and its rules together.
            return cache
                .current_observed()
                .filter(|observed| observed.listing.ptr_eq(listing))
                .ok_or_else(stale_listing_error);
        }
        let slot = self
            .bifrost_ignore
            .lock()
            .expect("Bifrost ignore matcher lock poisoned");
        let walk = slot.snapshot.as_ref().and_then(|snapshot| {
            snapshot.listing.as_ref()?.is_listing(listing).then(|| {
                (
                    snapshot.matcher.clone(),
                    retained_ignore_observation_of(&snapshot.matcher, &snapshot.ignore_inputs),
                    snapshot.enumeration,
                )
            })
        });
        drop(slot);
        walk.map(
            |(matcher, ignore_observation, enumeration)| ObservedWorkspaceFileListing {
                configuration_omissions_complete: true,
                omission_digest: None,
                listing: listing.clone(),
                ignore_observation,
                selection: CapturedWorkspaceSelection::Matcher {
                    matcher,
                    lineage: None,
                    git_backed: enumeration == WorkspaceEnumeration::Git,
                },
            },
        )
        .ok_or_else(stale_listing_error)
    }

    fn revalidate_symlink_omissions(&self, changed: &BTreeSet<ProjectFile>) {
        if let Some(cache) = &self.cached_listing {
            cache.revalidate_symlink_omissions(changed);
        }
    }

    fn update_cached_listing_for_resolved_path(&self, file: &ProjectFile) -> bool {
        #[cfg(windows)]
        if first_reserved_prefix(file.rel_path()).is_some() {
            self.invalidate_cached_file_listing();
            return true;
        }
        self.cached_listing
            .as_ref()
            .is_some_and(|cache| cache.update_resolved_path(file, true))
    }

    fn update_cached_listing_for_removed_paths(&self, files: &[ProjectFile]) -> bool {
        #[cfg(windows)]
        if files
            .iter()
            .any(|file| first_reserved_prefix(file.rel_path()).is_some())
        {
            self.invalidate_cached_file_listing();
            return true;
        }
        self.cached_listing
            .as_ref()
            .is_some_and(|cache| cache.remove_paths(files))
    }

    fn update_cached_listing_for_path(&self, rel_path: &Path) -> bool {
        #[cfg(windows)]
        if first_reserved_prefix(rel_path).is_some() {
            self.invalidate_cached_file_listing();
            return true;
        }
        let Some(cache) = &self.cached_listing else {
            return false;
        };
        let absolute = self.root.join(rel_path);
        if absolute.is_dir() {
            return false;
        }
        let Some(repo) = crate::gitblob::discover(&self.root) else {
            return false;
        };
        let Some(workdir) = repo
            .workdir()
            .and_then(|workdir| workdir.canonicalize().ok())
            .map(|workdir| workdir.normalize())
        else {
            return false;
        };
        let Ok(workdir_rel) = absolute.strip_prefix(&workdir) else {
            return false;
        };
        let Ok(listed) = crate::gitblob::working_tree_path_is_listed(&repo, workdir_rel) else {
            return false;
        };
        cache.update_path_in(
            self,
            &ProjectFile::new(self.root.clone(), rel_path.to_path_buf()),
            listed,
        )
    }

    fn invalidate_cached_file_listing(&self) {
        let mut initial = self
            .initial_listing
            .lock()
            .expect("initial workspace listing mutex poisoned");
        initial.listing = None;
        initial.epoch = initial
            .epoch
            .checked_add(1)
            .expect("listing epoch exhausted");
        if let Some(cache) = &self.cached_listing {
            cache.invalidate();
        }
        self.bifrost_ignore
            .lock()
            .expect("Bifrost ignore matcher lock poisoned")
            .replace(None);
    }

    /// A `stat` instead of a whole-tree walk. Every file this project reports
    /// comes from walking the real tree under `root`, so "no directory on disk"
    /// implies "no workspace file beneath it"; the reverse over-approximates
    /// only for directories whose contents are entirely ignored, which the
    /// caller's listing then filters out exactly as before.
    fn observe_directory(&self, rel_path: &Path) -> WorkspacePathKind {
        let _read = self.project_reads.directory(self, rel_path);
        let observed = self.observe_rel_path(rel_path);
        publish_path_observation(&self.root, &observed, false);
        publish_directory_kind(observed.kind);
        observed.kind
    }

    fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
        let _project_read = listing_read(self);
        let extensions = language.extensions();
        if extensions.is_empty() {
            self.all_files_shared()?;
            return Ok(BTreeSet::new());
        }

        // One acquisition: the listing and the rules that select from it come
        // from the same walk, so no later matcher lookup can pair them with
        // rules the listing was not made under.
        let observed = self.all_files_with_ignore_observation()?;
        analyzable_files_of(self.as_project(), &observed, language)
    }

    fn analyzable_files_from(
        &self,
        files: &BTreeSet<ProjectFile>,
        language: Language,
    ) -> io::Result<BTreeSet<ProjectFile>> {
        let _project_read = listing_read(self);
        let bifrost_ignore = self.bifrost_ignore_matcher()?;
        publish_file_set(self, files)?;
        Ok(files_for_language(files, language, ProjectFile::language)
            .into_iter()
            .filter(|file| !bifrost_ignore.is_ignored(file))
            .collect())
    }

    fn ignore_observation_for_files(
        &self,
        files: &BTreeSet<ProjectFile>,
    ) -> Result<IgnoreObservation, IgnoreObservationError> {
        let matcher = self.bifrost_ignore_matcher().map_err(|cause| {
            IgnoreObservationError::new(&self.root, IgnoreObservationOperation::Matcher, cause)
        })?;
        Ok(observe_file_selection(
            files,
            |file| matcher.is_ignored(file),
            IgnoreRulesEvidence::Known(matcher.rules_digest()),
        ))
    }

    fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
        self.lookup_literal(rel_path).0
    }

    fn lookup_literal(&self, rel_path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
        let _read = self.project_reads.path(self, rel_path);
        let Some(rel_path) = crate::analyzer_owned_paths::normalize_relative(rel_path) else {
            return (None, WorkspacePathKind::Refused);
        };
        if !self.admits_source_path(&rel_path) {
            super::project_reads::publish_path_refused(&self.root, &rel_path);
            return (None, WorkspacePathKind::Refused);
        }
        let observed = self.observe_rel_path(&rel_path);
        publish_path_observation(&self.root, &observed, false);
        (
            (observed.kind == WorkspacePathKind::File)
                .then(|| ProjectFile::new(self.root.clone(), rel_path)),
            observed.kind,
        )
    }

    fn file_by_abs_path_allow_missing(&self, abs_path: &Path) -> Option<ProjectFile> {
        let _read = self.project_reads.absolute_path(self, abs_path);
        let observed = self.observe_absolute_path(abs_path).ok()?;
        if !self.admits_source_path(&observed.workspace_rel) {
            return None;
        }
        publish_path_observation(&self.root, &observed, false);
        matches!(
            observed.kind,
            WorkspacePathKind::File | WorkspacePathKind::Absent
        )
        .then(|| ProjectFile::new(self.root.clone(), observed.workspace_rel))
    }

    fn is_gitignored(&self, rel_path: &Path) -> bool {
        let _read = self.project_reads.git_ignore(self, rel_path);
        let observed = self.observe_rel_path(rel_path);
        publish_path_observation(&self.root, &observed, false);
        if observed.kind == WorkspacePathKind::Absent {
            publish_git_ignore_presence_only();
            return false;
        }
        if observed.kind == WorkspacePathKind::Indeterminate {
            return false;
        }
        let file = ProjectFile::new(self.root.clone(), rel_path);
        self.all_files_shared()
            .is_ok_and(|files| !files.contains(&file))
    }

    fn is_bifrostignored(&self, rel_path: &Path) -> Result<bool, IgnoreObservationError> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.ignore_rules(self.as_project()));
        // The listing is taken only to build the matcher, so ask for it only
        // when there is no matcher yet. `invalidate_cached_file_listing` clears
        // the matcher and the listing together, so reading the matcher first
        // can never answer from rules older than the listing would have been.
        let matcher = self
            .cached_bifrost_ignore_matcher()
            .and_then(|cached| match cached {
                Some(matcher) => Ok(matcher),
                None => self.bifrost_ignore_matcher(),
            });
        matcher
            .map(|matcher| matcher.is_ignored_path(rel_path))
            .map_err(|cause| {
                IgnoreObservationError::new(
                    self.root.join(rel_path),
                    IgnoreObservationOperation::Matcher,
                    cause,
                )
            })
    }

    fn probe_exact_path_absence(&self, rel_path: &Path) -> ProjectPathAbsence {
        self.probe_exact_path_absence_impl(rel_path, None)
    }

    fn probe_exact_path_absence_in_window(&self, rel_path: &Path) -> ProjectPathAbsence {
        self.probe_exact_path_absence_impl(rel_path, self.exact_absence_authority())
    }

    fn probe_selected_path_absence(&self, rel_path: &Path) -> SelectedPathAbsence {
        contained_selected_path_absence(&self.root, rel_path)
    }
}

/// A [`Project`] backed by an explicit, fixed set of files rather than a
/// directory walk. One-shot CLI paths can use this to parse only requested
/// files instead of indexing the whole workspace: building a
/// `WorkspaceAnalyzer` over it analyzes exactly
/// these files and nothing else.
#[derive(Debug, Clone)]
pub struct FileSetProject {
    owned_paths: Arc<AnalyzerOwnedPathsState>,
    view_id: u64,
    membership_digest: [u8; 32],
    view_content_digest: [u8; 32],
    missing_revision_build_authority: bool,
    live_sources_subset: bool,
    configuration_omissions_complete: bool,
    live_delegate: Option<Arc<FilesystemProject>>,
    live_inventory: Option<Arc<BTreeSet<ProjectFile>>>,
    project_reads: ProjectReadSlot,
    root: PathBuf,
    files: BTreeSet<ProjectFile>,
    omissions: Arc<Vec<WorkspaceFileOmission>>,
    receipt: ProjectReadReceipt,
    languages: BTreeSet<Language>,
}

impl FileSetProject {
    /// Warm live membership already certifies admitted paths. Explicit paths
    /// absent from that listing can still override ignore rules, so resolve
    /// only those paths through one shared root for this pass.
    fn ownership_filtered_files(
        &self,
        files: &BTreeSet<ProjectFile>,
    ) -> io::Result<BTreeSet<ProjectFile>> {
        let owned = self.analyzer_owned_paths();
        let warm = self
            .live_delegate
            .as_ref()
            .and_then(|delegate| delegate.cached_listing.as_ref())
            .and_then(|cache| cache.cached_listing());
        let mut contained = None;
        let mut result = BTreeSet::new();
        for file in files {
            if owned.contains(&file.abs_path()) {
                continue;
            }
            if self.live_delegate.is_some()
                && !warm
                    .as_ref()
                    .is_some_and(|listing| listing.files().contains(file))
            {
                if contained.is_none() {
                    contained = Some(crate::contained_read::ContainedRoot::open(self.root())?);
                }
                if owned.contains_live_path_in_root(
                    contained.as_ref().expect("opened root"),
                    file.rel_path(),
                )? {
                    continue;
                }
            }
            result.insert(file.clone());
        }
        Ok(result)
    }

    fn receipt_for_files(&self, files: &BTreeSet<ProjectFile>) -> ProjectReadReceipt {
        if files == &self.files {
            return self.receipt.clone();
        }
        BifrostIgnoreMatcher::build_with(&self.root, files, |_| Ok(None))
            .expect("explicit file set has no ignore-rule inputs")
            .listing_receipt()
    }

    /// Build a project rooted at `root` containing exactly the files at the
    /// given project-relative paths. Analyzer languages are inferred from the
    /// file extensions; files of unsupported types stay listed but contribute
    /// no language (and so are never parsed).
    ///
    /// The files are a subset of a workspace whose remainder is unknown, so the
    /// listing carries the fail-closed `Unknown` omission and a consumer cannot
    /// prove an absence from it. [`Self::from_listing`] states a complete
    /// listing instead.
    pub fn new(root: impl Into<PathBuf>, rel_paths: impl IntoIterator<Item = PathBuf>) -> Self {
        Self::from_listing(
            root,
            rel_paths,
            vec![WorkspaceFileOmission {
                link_target: None,
                path: PathBuf::new(),
                reason: WorkspaceFileOmissionReason::Unknown,
                bounded: None,
            }],
        )
    }

    /// Build a project over an authoritative listing: `rel_paths` are every file
    /// of the workspace and `omissions` are the only entries it left out.
    pub fn from_listing(
        root: impl Into<PathBuf>,
        rel_paths: impl IntoIterator<Item = PathBuf>,
        omissions: Vec<WorkspaceFileOmission>,
    ) -> Self {
        Self::build(root, rel_paths, omissions)
    }

    fn build(
        root: impl Into<PathBuf>,
        rel_paths: impl IntoIterator<Item = PathBuf>,
        omissions: Vec<WorkspaceFileOmission>,
    ) -> Self {
        let root = root.into().normalize();
        let owned_paths = Arc::new(AnalyzerOwnedPaths::lexical_namespace(&root));
        let files: BTreeSet<ProjectFile> = rel_paths
            .into_iter()
            .filter_map(|relative| crate::analyzer_owned_paths::normalize_relative(&relative))
            .filter(|relative| !owned_paths.contains(&root.join(relative)))
            .map(|rel| ProjectFile::new(root.clone(), rel))
            .collect();
        let mut membership =
            crate::analyzer::canonical_hash::CanonicalHasher::new(b"file-set-membership:v1");
        for file in &files {
            let components = file.rel_path().components().collect::<Vec<_>>();
            membership.sequence("path", &components, |hash, component| {
                hash.value(component.as_os_str().as_encoded_bytes());
            });
        }
        let membership_digest = membership.finish();
        let view_content_digest = Self::view_content_digest(membership_digest, &omissions);
        let languages = detect_languages_in_files(&files);
        let receipt = BifrostIgnoreMatcher::build_with(&root, &files, |_| Ok(None))
            .expect("explicit file set has no ignore-rule inputs")
            .listing_receipt();
        Self {
            view_id: next_project_view_id(),
            membership_digest,
            view_content_digest,
            missing_revision_build_authority: false,
            live_sources_subset: false,
            configuration_omissions_complete: false,
            owned_paths: Arc::new(AnalyzerOwnedPathsState::from_base(
                owned_paths.as_ref().clone(),
            )),
            live_delegate: None,
            live_inventory: None,
            project_reads: ProjectReadSlot::default(),
            root,
            files,
            omissions: Arc::new(omissions),
            receipt,
            languages,
        }
    }

    fn view_content_digest(
        membership_digest: [u8; 32],
        omissions: &[WorkspaceFileOmission],
    ) -> [u8; 32] {
        if omissions.is_empty() {
            return membership_digest;
        }
        let mut omissions: Vec<_> = omissions.iter().collect();
        omissions.sort_unstable();
        let mut hash =
            crate::analyzer::canonical_hash::CanonicalHasher::new(b"file-set-view-omissions:v1");
        hash.value(&membership_digest);
        hash.sequence("omissions", &omissions, |hash, omission| {
            let components: Vec<_> = omission.path.components().collect();
            hash.sequence("path", &components, |hash, component| {
                hash.value(component.as_os_str().as_encoded_bytes());
            });
            hash.value(format!("{:?}", omission.reason).as_bytes());
            if let Some(target) = &omission.link_target {
                hash.value(b"target");
                hash.value(target.as_os_str().as_encoded_bytes());
            } else {
                hash.value(b"no-target");
            }
            if let Some(bounded) = &omission.bounded {
                hash.value(b"bounded");
                hash.value(bounded.tree().as_bytes());
                hash.value(&bounded.digest());
            } else {
                hash.value(b"unbounded");
            }
        });
        hash.finish()
    }

    /// This project, reporting the shared `omissions` as what its listing left
    /// out, in place of those it was built with. A bounded revision image
    /// states its typed bounded-tree record this way.
    pub fn with_omissions(mut self, omissions: Arc<Vec<WorkspaceFileOmission>>) -> Self {
        self.view_content_digest = Self::view_content_digest(self.membership_digest, &omissions);
        self.omissions = omissions;
        self
    }

    /// Attach the certification for this specific listing and its omissions.
    pub fn with_listing_certified(mut self, certified: bool) -> Self {
        self.configuration_omissions_complete = certified;
        self
    }

    /// Mark a historical subset whose full revision build is unavailable.
    pub fn with_missing_revision_build_authority(mut self) -> Self {
        assert!(self.live_delegate.is_none());
        self.view_id = next_project_view_id();
        self.missing_revision_build_authority = true;
        self.live_sources_subset = false;
        self
    }

    /// Attach a live build authority while keeping the declared source
    /// membership fixed. Unrelated root inventory changes do not invalidate
    /// source directory reads or turn this partial source view into a snapshot.
    pub fn with_project_build(mut self, delegate: Arc<FilesystemProject>) -> Self {
        assert_eq!(self.root(), delegate.root());
        assert!(!self.missing_revision_build_authority);
        self.view_id = next_project_view_id();
        self.live_inventory = None;
        self.live_sources_subset = false;
        self.live_delegate = Some(delegate);
        self
    }

    /// Mark the live source subset constructed for an explicit selection.
    pub fn with_live_sources_subset(mut self) -> Self {
        self.live_sources_subset = true;
        self
    }

    /// Freeze a live workspace inventory for a diff image. For a long-lived
    /// source scope use `with_project_build` instead. Bytes remain lazy
    /// disk reads, and the live workspace owns ignore rules and invalidation.
    /// Each transformation gets a fresh identity, including on clones. Equal
    /// memberships constructed separately therefore do not share stamp keys.
    pub fn with_live_delegate(
        self,
        delegate: Arc<FilesystemProject>,
        inventory: Arc<BTreeSet<ProjectFile>>,
    ) -> Self {
        let mut project = self.with_project_build(delegate);
        project.live_inventory = Some(inventory);
        project
    }
}

impl Project for FileSetProject {
    fn configuration_listing_omissions_complete(&self) -> bool {
        record_omission_certification(self.as_project(), self.configuration_omissions_complete);
        self.configuration_omissions_complete
    }

    fn is_live_sources_subset(&self) -> bool {
        self.live_sources_subset
    }

    fn analyzer_owned_paths(&self) -> Arc<AnalyzerOwnedPaths> {
        self.live_delegate.as_ref().map_or_else(
            || self.owned_paths.snapshot(),
            |delegate| delegate.analyzer_owned_paths(),
        )
    }
    fn source_path_refusal(&self, relative: &Path) -> Option<SourcePathRefusal> {
        if let Some(delegate) = &self.live_delegate {
            return delegate.source_path_refusal(relative);
        }
        let Some(relative) = crate::analyzer_owned_paths::normalize_relative(relative) else {
            return Some(SourcePathRefusal::Unresolvable);
        };
        self.owned_paths
            .snapshot()
            .classify(&self.root.join(relative))
            .map(SourcePathRefusal::Owned)
    }

    fn check_source_read_admission(&self, relative: &Path) -> io::Result<()> {
        if let Some(delegate) = &self.live_delegate {
            return delegate.check_source_read_admission(relative);
        }
        check_lexical_source_read_admission(self, relative)
    }
    fn configure_generated_directories(&self, directories: &[PathBuf]) {
        if let Some(delegate) = &self.live_delegate {
            delegate.configure_generated_directories(directories);
        } else {
            self.owned_paths.configure(directories);
        }
    }

    fn preflight_ignore_input_timestamps(
        &self,
        changed: &BTreeSet<ProjectFile>,
        directory_scopes: &BTreeSet<ProjectFile>,
    ) -> Result<IgnoreInputPreflight, InputReceiptUnavailable> {
        match self
            .live_delegate
            .as_ref()
            .filter(|_| self.live_inventory.is_some())
        {
            Some(delegate) => delegate.preflight_ignore_input_timestamps(changed, directory_scopes),
            None => Ok(IgnoreInputPreflight::Unchanged),
        }
    }

    fn retained_ignore_input_paths(&self) -> Vec<PathBuf> {
        self.live_delegate
            .as_ref()
            .filter(|_| self.live_inventory.is_some())
            .map_or_else(Vec::new, |delegate| delegate.retained_ignore_input_paths())
    }

    fn retained_ignore_observation(&self) -> RetainedIgnoreObservation {
        match self
            .live_delegate
            .as_ref()
            .filter(|_| self.live_inventory.is_some())
        {
            Some(delegate) => delegate.retained_ignore_observation(),
            None => RetainedIgnoreObservation::NoIgnoreInputs,
        }
    }

    fn listing_ignore_inputs_verified(&self, listing: &SharedWorkspaceFileListing) -> bool {
        // Explicit source sets override .bifrostignore, including scopes
        // that attach only build authority. A frozen live inventory instead
        // asks its filesystem owner to certify the supplied listing.
        self.live_delegate
            .as_ref()
            .filter(|_| self.live_inventory.is_some())
            .is_none_or(|delegate| delegate.listing_ignore_inputs_verified(listing))
    }

    fn build_authority(&self) -> ProjectBuildAuthority<'_> {
        if self.missing_revision_build_authority {
            ProjectBuildAuthority::MissingRevision
        } else if let Some(delegate) = &self.live_delegate {
            ProjectBuildAuthority::Full {
                project: delegate.as_ref(),
                inventory: self.live_inventory.as_deref(),
            }
        } else {
            ProjectBuildAuthority::Current
        }
    }

    fn is_bifrostignored(&self, rel_path: &Path) -> Result<bool, IgnoreObservationError> {
        // Only a frozen diff image lets the live workspace own ignore rules. A
        // source scope that merely attaches its project build keeps explicit
        // sources overriding `.bifrostignore`, as the bare file set does.
        let Some(delegate) = self
            .live_delegate
            .as_ref()
            .filter(|_| self.live_inventory.is_some())
        else {
            return Ok(false);
        };
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.ignore_rules(self.as_project()));
        delegate.is_bifrostignored(rel_path)
    }

    fn probe_exact_path_absence(&self, rel_path: &Path) -> ProjectPathAbsence {
        let Some(delegate) = self
            .live_delegate
            .as_ref()
            .filter(|_| self.live_inventory.is_some())
        else {
            return ProjectPathAbsence::PresentOrUnproven;
        };
        delegate.probe_exact_path_absence(rel_path)
    }

    /// The declared file set is the membership authority, matching
    /// [`Self::file_by_rel_path`]: a listed file is `Present` even when its
    /// disk bytes are unreadable, and an unlisted path is `Absent` unless a
    /// frozen live inventory backs this view, in which case the live owner's
    /// observation answers. A refusal or operational failure in the delegate
    /// is carried, never read as absence.
    fn probe_selected_path_absence(&self, rel_path: &Path) -> SelectedPathAbsence {
        let file = ProjectFile::new(self.root.clone(), rel_path.to_path_buf());
        if self.files.contains(&file) {
            return SelectedPathAbsence::Present;
        }
        let Some(delegate) = &self.live_delegate else {
            return SelectedPathAbsence::Absent;
        };
        match delegate.probe_selected_path_absence(rel_path) {
            SelectedPathAbsence::Present if self.live_inventory.is_some() => {
                SelectedPathAbsence::Present
            }
            SelectedPathAbsence::Present => SelectedPathAbsence::Absent,
            other => other,
        }
    }

    fn probe_fixed_metadata_nonmember(&self, rel_path: &Path) -> SelectedPathAbsence {
        if self.missing_revision_build_authority
            || self.live_delegate.is_some()
            || self.check_source_read_admission(rel_path).is_err()
            || rel_path.as_os_str().is_empty()
            || rel_path
                .components()
                .any(|c| !matches!(c, std::path::Component::Normal(_)))
        {
            return SelectedPathAbsence::Unavailable;
        }
        if self.probe_selected_path_absence(rel_path) != SelectedPathAbsence::Absent {
            return SelectedPathAbsence::Present;
        }
        // The membership guard precedes any disk access. Check containment
        // separately so an escaping link is not mistaken for a nonmember.
        let root = match contained_read::ContainedRoot::open(&self.root) {
            Ok(root) => root,
            Err(_) => return SelectedPathAbsence::Unknown,
        };
        match root.metadata(rel_path) {
            Ok(metadata) if metadata.is_file() => SelectedPathAbsence::Absent,
            Ok(_) => SelectedPathAbsence::Unavailable,
            Err(error) if contained_read::refusal(&error).is_some() => {
                SelectedPathAbsence::Unavailable
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => SelectedPathAbsence::Absent,
            Err(_) => SelectedPathAbsence::Unknown,
        }
    }

    fn view_stamp(&self) -> Option<ProjectViewStamp> {
        let mut stamp = ProjectViewStamp::own(
            self.view_id,
            self.owned_paths
                .generation
                .load(std::sync::atomic::Ordering::Acquire),
        );
        stamp.content = Some(self.view_content_digest);
        Some(stamp.over(self.live_delegate.as_ref()?.view_stamp()?))
    }

    fn file_listing_stamp(&self) -> Option<Vec<ProjectViewStamp>> {
        let mut own = ProjectViewStamp::own(
            self.view_id,
            self.owned_paths
                .generation
                .load(std::sync::atomic::Ordering::Acquire),
        );
        own.content = Some(self.view_content_digest);
        let mut stamps = vec![own];
        if let Some(delegate) = &self.live_delegate {
            stamps.extend(delegate.file_listing_stamp()?);
        }
        Some(stamps)
    }

    fn invalidate_cached_file_listing(&self) {
        if let Some(delegate) = &self.live_delegate {
            delegate.invalidate_cached_file_listing();
        }
    }

    fn ignore_rules_digest(&self) -> io::Result<[u8; 32]> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.ignore_rules(self.as_project()));
        if let Some(delegate) = &self.live_delegate {
            return delegate.ignore_rules_digest();
        }
        let digest = BifrostIgnoreMatcher::empty_rules_digest();
        publish_ignore_rules(digest);
        Ok(digest)
    }
    fn project_read_slot(&self) -> Option<&ProjectReadSlot> {
        Some(&self.project_reads)
    }
    fn install_read_recorder(&self, capability: ReadCapability) -> bool {
        self.project_reads.install(capability);
        true
    }
    fn open_disk_file(&self, file: &ProjectFile) -> io::Result<std::fs::File> {
        if self.missing_revision_build_authority {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "historical subset has no physical source authority",
            ));
        }
        if self.live_inventory.is_none() && !self.files.contains(file) {
            return Err(contained_read::refuse(file.rel_path()));
        }
        match &self.live_delegate {
            Some(delegate) => delegate.open_disk_file(file),
            None => open_disk_source(file),
        }
    }

    fn observe_rel_path(&self, rel_path: &Path) -> PathObservation {
        let file = ProjectFile::new(self.root.clone(), rel_path);
        let kind = if validate_authority_rel(rel_path).is_err() {
            WorkspacePathKind::Refused
        } else if self.files.contains(&file) {
            match self
                .live_delegate
                .as_ref()
                .map(|delegate| delegate.observe_rel_path(rel_path).kind)
            {
                Some(kind @ (WorkspacePathKind::Refused | WorkspacePathKind::Indeterminate)) => {
                    kind
                }
                _ => WorkspacePathKind::File,
            }
        } else if self
            .files
            .iter()
            .any(|file| strict_descendant(file.rel_path(), rel_path))
        {
            WorkspacePathKind::Directory
        } else {
            WorkspacePathKind::Absent
        };
        PathObservation {
            workspace_rel: rel_path.to_owned(),
            observed_root: Some(self.root.clone()),
            kind,
        }
    }

    fn observe_directory(&self, rel_path: &Path) -> WorkspacePathKind {
        let _read = self.project_reads.directory(self, rel_path);
        let observed = self.observe_rel_path(rel_path);
        publish_path_observation(&self.root, &observed, false);
        publish_directory_kind(observed.kind);
        observed.kind
    }

    fn lookup_literal(&self, rel_path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
        let _read = self.project_reads.path(self, rel_path);
        let Some(rel_path) = crate::analyzer_owned_paths::normalize_relative(rel_path) else {
            return (None, WorkspacePathKind::Refused);
        };
        if !self.admits_source_path(&rel_path) {
            super::project_reads::publish_path_refused(&self.root, &rel_path);
            return (None, WorkspacePathKind::Refused);
        }
        let observed = self.observe_rel_path(&rel_path);
        publish_path_observation(&self.root, &observed, false);
        publish_receipt(self.receipt.clone());
        (
            (observed.kind == WorkspacePathKind::File)
                .then(|| ProjectFile::new(self.root.clone(), rel_path)),
            observed.kind,
        )
    }

    fn read_source(&self, file: &ProjectFile) -> io::Result<String> {
        self.read_source_snapshot(file)
            .map(|snapshot| snapshot.source().to_owned())
    }

    fn read_source_limited(
        &self,
        file: &ProjectFile,
        max_bytes: usize,
    ) -> io::Result<Option<String>> {
        self.read_source_snapshot_limited(file, max_bytes)
            .map(|snapshot| snapshot.map(|snapshot| snapshot.source().to_owned()))
    }

    fn read_file_snapshot(&self, file: &ProjectFile) -> io::Result<ProjectFileSnapshot> {
        self.check_source_read_admission(file.rel_path())?;
        self.project_reads.source(
            self.as_project(),
            file,
            || {
                // A frozen diff image keeps its live delegate's full read
                // authority; only a fixed subset (a source scope or a
                // historical file set) refuses reads outside its membership.
                if self.live_inventory.is_none() && !self.files.contains(file) {
                    return Err(contained_read::refuse(file.rel_path()));
                }
                match &self.live_delegate {
                    Some(delegate) => delegate.read_file_snapshot(file),
                    None => snapshot_from_open(self.open_disk_file(file)?),
                }
            },
            |snapshot| Some(snapshot.oid()),
        )
    }

    fn read_source_snapshot(&self, file: &ProjectFile) -> io::Result<ProjectSourceSnapshot> {
        self.read_file_snapshot(file)?.decode()
    }

    fn read_source_snapshot_limited(
        &self,
        file: &ProjectFile,
        max_bytes: usize,
    ) -> io::Result<Option<ProjectSourceSnapshot>> {
        self.check_source_read_admission(file.rel_path())?;
        self.project_reads.source(
            self.as_project(),
            file,
            || {
                if self.live_inventory.is_none() && !self.files.contains(file) {
                    return Err(contained_read::refuse(file.rel_path()));
                }
                match &self.live_delegate {
                    Some(delegate) => delegate.read_source_snapshot_limited(file, max_bytes),
                    None => snapshot_from_open_limited(self.open_disk_file(file)?, max_bytes),
                }
            },
            |source| source.as_ref().map(ProjectSourceSnapshot::oid),
        )
    }

    fn root(&self) -> &Path {
        &self.root
    }

    fn coverage(&self) -> ProjectCoverage {
        ProjectCoverage::Subset(SubsetCoverage {
            files: self.files.len(),
        })
    }

    fn analyzer_languages(&self) -> BTreeSet<Language> {
        self.project_reads
            .languages(self.as_project(), || self.languages.clone())
    }

    fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        let files = self.ownership_filtered_files(&self.files)?;
        publish_receipt(self.receipt_for_files(&files));
        Ok(files)
    }

    fn all_files_with_omissions(&self) -> io::Result<SharedWorkspaceFileListing> {
        // Live-backed views record selected and live inventories separately
        // (#13799). An enclosing frame would suppress the live owner's read
        // and attribute its final receipt to the selected owner instead.
        if let (Some(delegate), Some(inventory)) = (&self.live_delegate, &self.live_inventory) {
            let files = self.all_files_shared()?;
            if files.len() < inventory.len() && files.is_subset(inventory) {
                // This getter observed only selected membership. Register the
                // missing live inventory on its original owner so direct and
                // replayed reads agree even if another caller lists it later.
                let _live_read = delegate.project_reads.inventory(delegate.as_ref());
                publish_receipt(ProjectReadReceipt {
                    incomplete: Some(IgnoreObservationError::new(
                        delegate.root(),
                        IgnoreObservationOperation::Listing,
                        io::Error::other("live inventory was not observed for the frozen subset"),
                    )),
                    ..ProjectReadReceipt::default()
                });
                // Strict live-backed subsets are request-scoped diff images,
                // not incrementally updated workspace generations.
                return Ok(SharedWorkspaceFileListing::new(
                    files,
                    Arc::clone(&self.omissions),
                ));
            }
            let observed = delegate.all_files_with_ignore_observation()?;
            let (omissions, aliases) = if files.as_ref() == inventory.as_ref() {
                (
                    Arc::clone(observed.listing.omissions()),
                    Arc::clone(observed.listing.aliases()),
                )
            } else {
                (Arc::clone(&self.omissions), Arc::default())
            };
            // The delegate's witness certifies the delegate's own listing, so
            // it is forwarded only when this set is exactly that inventory.
            let witness = (files.as_ref() == inventory.as_ref()
                && observed.listing.files().as_ref() == inventory.as_ref())
            .then(|| observed.listing.witness())
            .flatten();
            return Ok(SharedWorkspaceFileListing::from_parts_witnessed(
                files, omissions, aliases, witness,
            ));
        }
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        let observed = self.all_files_with_ignore_observation()?;
        observed.publish_omissions();
        Ok(observed.listing)
    }

    /// A fixed file set owns immutable files and omissions: a pair equal to
    /// them by value is its own listing, and any other pair is foreign.
    fn bind_listing(
        &self,
        listing: &SharedWorkspaceFileListing,
    ) -> io::Result<ObservedWorkspaceFileListing> {
        let observed = self.all_files_with_ignore_observation()?;
        if observed.listing == *listing {
            Ok(observed)
        } else {
            Err(stale_listing_error())
        }
    }

    fn all_files_with_ignore_observation_for(
        &self,
        additional_files: &BTreeSet<ProjectFile>,
    ) -> io::Result<ObservedWorkspaceFileListing> {
        // Frozen inventories and their live owners are independent getters.
        // Replay must retain registrations on either original source (#13799).
        if let (Some(delegate), Some(inventory)) = (&self.live_delegate, &self.live_inventory) {
            let files = self.all_files_shared()?;
            let observed = delegate.all_files_with_ignore_observation_for(additional_files)?;
            let selection =
                CapturedWorkspaceSelection::ExplicitSources(Box::new(observed.selection));
            let full_inventory = inventory.as_ref() == files.as_ref();
            let delegate_is_inventory =
                full_inventory && observed.listing.files().as_ref() == inventory.as_ref();
            let ignore_observation = if delegate_is_inventory {
                observed.ignore_observation
            } else {
                RetainedIgnoreObservation::Unavailable
            };
            // Forward the delegate's witness only under the checks that
            // forward its observation; otherwise this value carries none.
            let witness = delegate_is_inventory
                .then(|| observed.listing.witness())
                .flatten();
            let (omissions, aliases) = if full_inventory {
                (
                    Arc::clone(observed.listing.omissions()),
                    Arc::clone(observed.listing.aliases()),
                )
            } else {
                (Arc::clone(&self.omissions), Arc::default())
            };
            return Ok(ObservedWorkspaceFileListing {
                configuration_omissions_complete: self.configuration_omissions_complete,
                omission_digest: None,
                selection,
                listing: SharedWorkspaceFileListing::from_parts_witnessed(
                    files, omissions, aliases, witness,
                ),
                ignore_observation,
            });
        }
        // Fixed-set rule reads belong inside its inventory getter boundary.
        let _project_read = self.project_reads.inventory(self.as_project());
        let files = self.all_files_shared()?;
        let rules_evidence = match self.ignore_rules_digest() {
            Ok(digest) => IgnoreRulesEvidence::Known(digest),
            Err(error) => IgnoreRulesEvidence::Unavailable(IgnoreObservationError::new(
                self.root(),
                IgnoreObservationOperation::Matcher,
                error,
            )),
        };
        Ok(ObservedWorkspaceFileListing {
            configuration_omissions_complete: self.configuration_omissions_complete,
            omission_digest: None,
            selection: CapturedWorkspaceSelection::Unignored(rules_evidence),
            listing: SharedWorkspaceFileListing::new(files, Arc::clone(&self.omissions)),
            ignore_observation: if self.live_delegate.is_some() && self.live_inventory.is_some() {
                RetainedIgnoreObservation::Unavailable
            } else {
                RetainedIgnoreObservation::NoIgnoreInputs
            },
        })
    }

    fn authoritative_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
        if let (Some(delegate), Some(inventory)) = (&self.live_delegate, &self.live_inventory) {
            let current = delegate.authoritative_files()?;
            if inventory.as_ref() != &current {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "live workspace inventory changed since this file set was selected",
                ));
            }
        }
        self.ownership_filtered_files(&self.files)
    }

    fn authoritative_files_with_omissions(&self) -> io::Result<SharedWorkspaceFileListing> {
        // A live inventory's full-workspace omissions are the delegate's
        // fresh walk. A subset keeps the omissions it was constructed with.
        // A fixed set with no live delegate has no second walk.
        if let (Some(delegate), Some(inventory)) = (&self.live_delegate, &self.live_inventory) {
            let delegated = delegate.authoritative_files_with_omissions()?;
            if inventory.as_ref() != delegated.files().as_ref() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "live workspace inventory changed since this file set was selected",
                ));
            }
            let files = Arc::new(self.ownership_filtered_files(&self.files)?);
            let (omissions, aliases) = if inventory.as_ref() == files.as_ref() {
                (
                    Arc::clone(delegated.omissions()),
                    Arc::clone(delegated.aliases()),
                )
            } else {
                (Arc::clone(&self.omissions), Arc::default())
            };
            return Ok(SharedWorkspaceFileListing::from_parts(
                files, omissions, aliases,
            ));
        }
        Ok(SharedWorkspaceFileListing::new(
            Arc::new(self.authoritative_files()?),
            Arc::clone(self.all_files_with_omissions()?.omissions()),
        ))
    }

    fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
        let _project_read = listing_read(self);
        Ok(files_for_language(
            &self.all_files()?,
            language,
            language_for_file,
        ))
    }

    fn analyzable_files_from(
        &self,
        files: &BTreeSet<ProjectFile>,
        language: Language,
    ) -> io::Result<BTreeSet<ProjectFile>> {
        let _project_read = listing_read(self);
        let filtered = self.ownership_filtered_files(files)?;
        publish_file_set(self, &filtered)?;
        Ok(files_for_language(&filtered, language, language_for_file))
    }

    fn file_by_abs_path_allow_missing(&self, absolute: &Path) -> Option<ProjectFile> {
        self.file_by_abs_path(absolute)
    }

    fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
        self.lookup_literal(rel_path).0
    }

    fn persistence_root(&self) -> Option<&Path> {
        None
    }
}

/// A [`Project`] backed by several filesystem roots. File enumeration is
/// delegated to each root's own [`FilesystemProject`] so root-local ignore files
/// still decide what belongs to the analyzer.
struct MultiRootListingParts {
    /// The exact combined handle, weakly, and the exact handle of each child.
    listing: WeakWorkspaceFileListing,
    parts: Vec<WeakWorkspaceFileListing>,
    /// The per-root rules a captured acquisition made this combined listing
    /// under, so the pair can later be bound to exactly them even after the
    /// children's own part listings are gone. `None` for a listing that was
    /// assembled from cached children without a captured selection.
    captured: Option<(CapturedWorkspaceSelection, RetainedIgnoreObservation)>,
}

impl std::fmt::Debug for MultiRootListingParts {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MultiRootListingParts")
            .field("roots", &self.parts.len())
            .field("captured", &self.captured.is_some())
            .finish()
    }
}

/// The record of the last listing, with a generation that every invalidation
/// advances. A walk captures the generation before it reads the roots and may
/// record only while it is unchanged, so a walk that overlapped an
/// invalidation can never make its stale listing bindable.
#[derive(Debug, Default)]
struct MultiRootListingState {
    generation: u64,
    parts: Option<MultiRootListingParts>,
}

#[cfg(test)]
thread_local! {
    static AFTER_CHECKOUT_SELECTION: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

type Checkout = FilesystemProject;

#[derive(Debug)]
struct CheckoutPrefix {
    held: Arc<ContainedRoot>,
    checkout: Option<usize>,
    children: std::collections::BTreeMap<std::ffi::OsString, CheckoutPrefix>,
}

impl CheckoutPrefix {
    fn new(held: Arc<ContainedRoot>) -> Self {
        Self {
            held,
            checkout: None,
            children: Default::default(),
        }
    }

    fn enroll(&mut self, path: &Path, checkout: usize) -> io::Result<Arc<ContainedRoot>> {
        let mut node = self;
        for part in path.components() {
            let name = part.as_os_str();
            if !node.children.contains_key(name) {
                let child = node.held.open_child_dir(name)?;
                if node.children.values().any(|registered| {
                    registered.held.directory_identity() == child.directory_identity()
                }) {
                    return Err(contained_read::refuse(path));
                }
                node.children
                    .insert(name.to_owned(), Self::new(Arc::new(child)));
            }
            node = node.children.get_mut(name).expect("registered prefix");
        }
        if node.checkout.replace(checkout).is_some() {
            return Err(contained_read::refuse(path));
        }
        Ok(Arc::clone(&node.held))
    }
}

struct OwnedPath<'a> {
    checkout: &'a Checkout,
    workspace_rel: PathBuf,
    checkout_rel: PathBuf,
}

enum CheckoutPath<'a> {
    Owned(OwnedPath<'a>),
    Unowned { workspace_rel: PathBuf },
}

#[derive(Debug, Clone)]
pub struct MultiRootProject {
    owned_paths: Arc<AnalyzerOwnedPathsState>,
    project_reads: ProjectReadSlot,
    root: PathBuf,
    roots: Vec<Checkout>,
    prefix: Arc<CheckoutPrefix>,
    replaced: Arc<AtomicBool>,
    #[cfg(test)]
    lookup_policy_override: Option<ParentLookupPolicy>,
    listing_parts: Arc<Mutex<MultiRootListingState>>,
    languages: BTreeSet<Language>,
    persistence_dir: Option<PathBuf>,
}

impl MultiRootProject {
    pub fn new(roots: impl IntoIterator<Item = PathBuf>) -> io::Result<Self> {
        Self::build(roots, None, None)
    }

    /// Construct checkouts beneath a separately approved common anchor.
    pub fn with_common_anchor(
        anchor: PathBuf,
        roots: impl IntoIterator<Item = PathBuf>,
    ) -> io::Result<Self> {
        Self::build(roots, Some(anchor), None)
    }

    /// A multi-root project whose persisted database lives under `cache_root`
    /// rather than under the machine cache root `BIFROST_CACHE_ROOT` or the
    /// platform names (see [`gitblob::multiroot_persistence_dir`]).
    ///
    /// A host that places its own caches, and a test that must not depend on
    /// the environment of the process it shares with every other test, says
    /// where the cache goes instead of setting a variable for the whole
    /// process.
    pub fn with_cache_root(
        roots: impl IntoIterator<Item = PathBuf>,
        cache_root: PathBuf,
    ) -> io::Result<Self> {
        Self::build(roots, None, Some(cache_root.into_os_string()))
    }

    fn build(
        roots: impl IntoIterator<Item = PathBuf>,
        anchor: Option<PathBuf>,
        cache_root: Option<std::ffi::OsString>,
    ) -> io::Result<Self> {
        let to_absolute = |root: PathBuf| {
            let absolute = std::path::absolute(root)?;
            if absolute
                .components()
                .any(|part| part == std::path::Component::ParentDir)
            {
                return Err(contained_read::refuse(&absolute));
            }
            Ok(absolute.normalize())
        };
        let mut roots = roots
            .into_iter()
            .map(to_absolute)
            .collect::<io::Result<Vec<_>>>()?;
        roots.sort();

        if roots.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "multi-root project requires at least one root",
            ));
        }

        let root = anchor
            .map(to_absolute)
            .transpose()?
            .or_else(|| common_ancestor(&roots))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "multi-root project roots do not share a filesystem ancestor",
                )
            })?;
        if roots.iter().any(|checkout| !checkout.starts_with(&root)) {
            return Err(contained_read::refuse(&root));
        }
        // The parsed facts of N repositories share one database safely: a blob
        // row is keyed by content oid, language storage key and generation, and
        // never by the repository a file came from, so the same file analyzed
        // from two checkouts is one row and a differing file is two. The rows
        // that *are* workspace-shaped key on `WorkspaceId::for_root`, which
        // this project reports as its common ancestor, so they cannot collide
        // with another workspace's. A different set of roots hashes to a
        // different directory and therefore to a different database.
        let mut prefix = CheckoutPrefix::new(Arc::new(ContainedRoot::open(&root)?));
        let held = roots
            .iter()
            .enumerate()
            .map(|(index, path)| {
                prefix.enroll(
                    path.strip_prefix(&root).expect("checkout under anchor"),
                    index,
                )
            })
            .collect::<io::Result<Vec<_>>>()?;
        let persistence_dir = gitblob::multiroot_persistence_dir_with_overrides(&roots, cache_root);
        let roots = held
            .iter()
            .map(|checkout| {
                let nested = held
                    .iter()
                    .filter(|candidate| strict_descendant(candidate.root(), checkout.root()))
                    .map(|candidate| candidate.directory_identity())
                    .collect();
                FilesystemProject::new_from_capability(Arc::clone(checkout), true, Arc::new(nested))
            })
            .collect::<io::Result<Vec<_>>>()?;
        let languages = roots
            .iter()
            .flat_map(|root| root.languages.iter().copied())
            .collect();
        let mut owned = AnalyzerOwnedPaths::lexical_namespace(&root);
        for project in &roots {
            owned = owned.including_namespace(&project.analyzer_owned_paths());
        }
        if let Some(directory) = &persistence_dir {
            owned = owned.with_generated_directory(directory.clone());
        }
        for project in &roots {
            project.configure_generated_directories(owned.generated_directories());
        }
        Ok(Self {
            project_reads: ProjectReadSlot::default(),
            owned_paths: Arc::new(AnalyzerOwnedPathsState::from_base(owned)),
            root,
            roots,
            prefix: Arc::new(prefix),
            replaced: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            lookup_policy_override: None,
            listing_parts: Arc::new(Mutex::new(MultiRootListingState::default())),
            languages,
            persistence_dir,
        })
    }

    fn invalidate_replaced(&self, path: &Path) -> io::Error {
        if !self.replaced.swap(true, Ordering::AcqRel) {
            self.invalidate_cached_file_listing();
        }
        contained_read::refuse(path)
    }

    fn verify_children(&self, node: &CheckoutPrefix) -> io::Result<()> {
        for (name, child) in &node.children {
            match node.held.open_child_dir(name) {
                Ok(current) if current.directory_identity() == child.held.directory_identity() => {}
                Err(error)
                    if contained_read::refusal(&error).is_none()
                        && !matches!(
                            error.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        )
                        && !is_nofollow_link_error(&error) =>
                {
                    return Err(error);
                }
                _ => return Err(self.invalidate_replaced(child.held.root())),
            }
        }
        Ok(())
    }

    fn verify_anchor(&self) -> io::Result<()> {
        if self.replaced.load(Ordering::Acquire) {
            return Err(contained_read::refuse(&self.root));
        }
        match ContainedRoot::open(&self.root) {
            Ok(current)
                if current.directory_identity() == self.prefix.held.directory_identity() =>
            {
                Ok(())
            }
            Ok(_) => Err(self.invalidate_replaced(&self.root)),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                Err(self.invalidate_replaced(&self.root))
            }
            Err(error) => Err(error),
        }
    }

    fn verify_bindings(&self) -> io::Result<()> {
        self.verify_anchor()?;
        let mut pending = vec![self.prefix.as_ref()];
        while let Some(node) = pending.pop() {
            self.verify_children(node)?;
            pending.extend(node.children.values());
        }
        Ok(())
    }

    fn select_checkout(&self, absolute: &Path) -> io::Result<CheckoutPath<'_>> {
        self.select_checkout_inner(absolute, false)
    }

    /// Select the owning checkout after the caller has already run
    /// [`Self::verify_bindings`] for this operation, avoiding redundant
    /// per-file anchor opens and child-binding re-verifications.
    fn select_checkout_verified(&self, absolute: &Path) -> io::Result<CheckoutPath<'_>> {
        self.select_checkout_inner(absolute, true)
    }

    fn select_checkout_inner(
        &self,
        absolute: &Path,
        bindings_verified: bool,
    ) -> io::Result<CheckoutPath<'_>> {
        if !absolute.is_absolute()
            || absolute
                .components()
                .any(|part| part == std::path::Component::ParentDir)
        {
            return Err(contained_read::refuse(absolute));
        }
        #[cfg(windows)]
        if !same_windows_path_namespace(absolute, &self.root) {
            return Err(contained_read::refuse(absolute));
        }
        if !bindings_verified {
            self.verify_anchor()?;
        }
        let relative = match absolute.strip_prefix(&self.root) {
            Ok(path) => path,
            Err(_) => {
                let mut parts = absolute.components();
                let candidate: PathBuf = parts
                    .by_ref()
                    .take(self.root.components().count())
                    .collect();
                if candidate.components().count() != self.root.components().count() {
                    return Err(contained_read::refuse(absolute));
                }
                let alias = match ContainedRoot::open(&candidate) {
                    Ok(alias) => alias,
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) =>
                    {
                        return Err(contained_read::refuse(absolute));
                    }
                    Err(error) => return Err(error),
                };
                if alias.directory_identity() != self.prefix.held.directory_identity() {
                    return Err(contained_read::refuse(absolute));
                }
                parts.as_path()
            }
        };
        validate_authority_rel(relative)?;
        let mut pending = relative.components();
        let mut node = self.prefix.as_ref();
        let mut workspace_rel = PathBuf::new();
        let mut owner = node.checkout.map(|index| (index, workspace_rel.clone()));
        loop {
            let suffix = pending.as_path();
            let requested = pending.next();
            if !bindings_verified && let Err(error) = self.verify_children(node) {
                if contained_read::transient(&error).is_some() {
                    return Err(error);
                }
                return Err(
                    if requested.is_some_and(|part| node.children.contains_key(part.as_os_str())) {
                        contained_read::refuse(relative)
                    } else {
                        error
                    },
                );
            }
            if node.children.is_empty() {
                workspace_rel.push(suffix);
                break;
            }
            let Some(part) = requested else {
                break;
            };
            let name = part.as_os_str();
            let child = node.children.get_key_value(name);
            let child = if let Some((canonical, child)) = child {
                // The verified registered binding is already held.
                Some((canonical, child))
            } else {
                let probe = node.held.probe_child_component(name);
                match probe {
                    ChildComponentProbe::Directory(dir) => {
                        let found = node.children.iter().find(|(_, child)| {
                            child.held.directory_identity() == dir.directory_identity()
                        });
                        if found.is_none() {
                            self.verify_distinct(node, name)?;
                        }
                        found
                    }
                    ChildComponentProbe::Absent | ChildComponentProbe::NonDirectory { .. } => {
                        self.verify_distinct(node, name)?;
                        None
                    }
                    ChildComponentProbe::Refused => return Err(contained_read::refuse(relative)),
                    ChildComponentProbe::Indeterminate(error) => return Err(error),
                }
            };
            let Some((canonical, child)) = child else {
                workspace_rel.push(suffix);
                break;
            };
            workspace_rel.push(canonical);
            node = child;
            if let Some(checkout) = node.checkout {
                owner = Some((checkout, workspace_rel.clone()));
            }
        }
        Ok(match owner {
            Some((index, prefix)) => CheckoutPath::Owned(OwnedPath {
                checkout: &self.roots[index],
                checkout_rel: workspace_rel
                    .strip_prefix(prefix)
                    .expect("owned coordinate")
                    .to_owned(),
                workspace_rel,
            }),
            None => CheckoutPath::Unowned { workspace_rel },
        })
    }

    fn verify_distinct(
        &self,
        node: &CheckoutPrefix,
        requested: &std::ffi::OsStr,
    ) -> io::Result<()> {
        self.verify_children(node)?;
        let bytes = requested.as_encoded_bytes();
        let policy = node.held.lookup_policy();
        #[cfg(test)]
        let policy = self.lookup_policy_override.unwrap_or(policy);
        let distinct = match policy {
            ParentLookupPolicy::ExactSensitive => true,
            ParentLookupPolicy::Uncertain => false,
            ParentLookupPolicy::CaseFolding => {
                bytes.is_ascii()
                    && !(cfg!(windows) && bytes.contains(&b'~'))
                    && node.children.keys().all(|registered| {
                        let candidate = registered.as_encoded_bytes();
                        candidate.is_ascii() && !candidate.eq_ignore_ascii_case(bytes)
                    })
            }
        };
        if distinct {
            Ok(())
        } else {
            Err(io::Error::other(
                "checkout spelling has unproven native equivalence",
            ))
        }
    }

    fn unowned_error(&self, rel: &Path) -> io::Error {
        let mut parent = match self.prefix.held.open_sub_dir(Path::new("")) {
            Ok(parent) => parent,
            Err(error) => return error,
        };
        for part in rel.components() {
            match parent.probe_child_component(part.as_os_str()) {
                ChildComponentProbe::Directory(child) => parent = child,
                ChildComponentProbe::Absent => return io::Error::from(io::ErrorKind::NotFound),
                ChildComponentProbe::NonDirectory { .. } | ChildComponentProbe::Refused => break,
                ChildComponentProbe::Indeterminate(error) => return error,
            }
        }
        contained_read::refuse(rel)
    }

    fn owning_file(&self, file: &ProjectFile) -> io::Result<OwnedPath<'_>> {
        match self.select_checkout(&file.abs_path())? {
            CheckoutPath::Owned(owned) => Ok(owned),
            CheckoutPath::Unowned { workspace_rel } => Err(self.unowned_error(&workspace_rel)),
        }
    }

    fn open_owned_source(&self, file: &ProjectFile) -> io::Result<std::fs::File> {
        let owned = self.owning_file(file)?;
        #[cfg(test)]
        if let Some(after_selection) =
            AFTER_CHECKOUT_SELECTION.with(|hook| hook.borrow_mut().take())
        {
            after_selection();
        }
        map_source_open(owned.checkout.held_root()?.open_file(&owned.checkout_rel))
    }

    fn files_for_checkout_verified(
        &self,
        checkout: &Checkout,
        files: &BTreeSet<ProjectFile>,
    ) -> io::Result<BTreeSet<ProjectFile>> {
        let mut result = BTreeSet::new();
        for file in files {
            if let CheckoutPath::Owned(owned) = self.select_checkout_verified(&file.abs_path())?
                && std::ptr::eq(checkout, owned.checkout)
            {
                result.insert(ProjectFile::new(checkout.root(), owned.checkout_rel));
            }
        }
        Ok(result)
    }

    fn listed_file_for_verified_root(
        &self,
        checkout: &Checkout,
        file: ProjectFile,
    ) -> io::Result<Option<ProjectFile>> {
        Ok(match self.select_checkout_verified(&file.abs_path())? {
            CheckoutPath::Owned(owned) if std::ptr::eq(owned.checkout, checkout) => {
                Some(ProjectFile::new(self.root.clone(), owned.workspace_rel))
            }
            _ => None,
        })
    }

    fn lookup_absolute(&self, absolute: &Path, allow_missing: bool) -> Option<ProjectFile> {
        let _read = self.project_reads.absolute_path(self, absolute);
        if let Ok(relative) = absolute.strip_prefix(&self.root)
            && !self.admits_source_path(relative)
        {
            super::project_reads::publish_path_refused(&self.root, relative);
            return None;
        }
        let observed = self
            .observe_selection(absolute)
            .unwrap_or_else(|error| PathObservation {
                workspace_rel: absolute
                    .strip_prefix(&self.root)
                    .unwrap_or(absolute)
                    .to_owned(),
                observed_root: None,
                kind: path_kind_for_error(&error),
            });
        publish_path_observation(&self.root, &observed, false);
        (observed.observed_root.is_some()
            && (observed.kind == WorkspacePathKind::File
                || allow_missing && observed.kind == WorkspacePathKind::Absent))
            .then(|| ProjectFile::new(self.root.clone(), observed.workspace_rel))
    }

    fn observe_selection(&self, absolute: &Path) -> io::Result<PathObservation> {
        let (workspace_rel, observed_root, kind) = match self.select_checkout(absolute)? {
            CheckoutPath::Owned(owned) => (
                owned.workspace_rel,
                Some(owned.checkout.root.clone()),
                workspace_path_kind_for_root(owned.checkout.held_root()?, &owned.checkout_rel),
            ),
            CheckoutPath::Unowned { workspace_rel } => {
                let kind = path_kind_for_error(&self.unowned_error(&workspace_rel));
                (workspace_rel, None, kind)
            }
        };
        Ok(PathObservation {
            workspace_rel,
            observed_root,
            kind,
        })
    }

    /// The current record generation; a walk captures it before it reads the
    /// roots.
    fn listing_generation(&self) -> u64 {
        self.listing_parts
            .lock()
            .expect("multi-root listing parts lock poisoned")
            .generation
    }

    /// The combined witness of the child listings `parts`, one per root in
    /// root order: a digest of the sorted (root, child witness) pairs, present
    /// only when EVERY child certifies. One uncertified child leaves the
    /// combined listing uncertified, so a partial certificate never stands for
    /// the whole.
    fn combined_witness(&self, parts: &[SharedWorkspaceFileListing]) -> Option<[u8; 32]> {
        assert_eq!(parts.len(), self.roots.len());
        let mut pairs = self
            .roots
            .iter()
            .zip(parts)
            .map(|(root, part)| part.witness().map(|witness| (root.root(), witness)))
            .collect::<Option<Vec<_>>>()?;
        pairs.sort_unstable();
        let mut hash = crate::analyzer::canonical_hash::CanonicalHasher::new(
            b"workspace-multi-root-ignore-witness-v1",
        );
        hash.sequence("roots", &pairs, |hash, (root, witness)| {
            hash.value(root.as_os_str().as_encoded_bytes());
            hash.value(witness);
        });
        Some(hash.finish())
    }

    fn record_listing_parts(
        &self,
        generation: u64,
        listing: &SharedWorkspaceFileListing,
        parts: &[SharedWorkspaceFileListing],
        captured: Option<(CapturedWorkspaceSelection, RetainedIgnoreObservation)>,
    ) {
        assert_eq!(parts.len(), self.roots.len());
        let mut state = self
            .listing_parts
            .lock()
            .expect("multi-root listing parts lock poisoned");
        // A walk that overlapped an invalidation saw pre-invalidation roots.
        if state.generation != generation {
            return;
        }
        // Only the owner's publication (or the first listing, into an empty
        // record) makes a listing bindable: a reader's private listing must
        // neither evict the owner's entry nor become bindable itself, and an
        // assembly from cached children never downgrades a captured entry.
        match (&captured, state.parts.as_ref()) {
            (Some(_), Some(_)) if !LISTING_PUBLICATION.with(std::cell::Cell::get) => return,
            (None, Some(existing)) if existing.captured.is_some() => return,
            _ => {}
        }
        state.parts = Some(MultiRootListingParts {
            listing: listing.downgrade(),
            parts: parts
                .iter()
                .map(SharedWorkspaceFileListing::downgrade)
                .collect(),
            captured,
        });
    }

    fn common_file_for_root_file(&self, file: ProjectFile) -> ProjectFile {
        let rel_path = file
            .abs_path()
            .strip_prefix(&self.root)
            .expect("workspace root should be under common ancestor")
            .to_path_buf();
        ProjectFile::new(self.root.clone(), rel_path)
    }
}

impl Project for MultiRootProject {
    #[cfg(windows)]
    fn watcher_path_requires_listing_refresh(&self, file: &ProjectFile) -> bool {
        first_reserved_prefix(file.rel_path()).is_some()
    }

    /// A multi-root view is a subset of its anchor exactly when one of its
    /// owned roots is: that root's selected absence is scoped, and the combined
    /// answer cannot tell which root answered a path.
    fn is_live_sources_subset(&self) -> bool {
        self.roots.iter().any(Project::is_live_sources_subset)
    }

    /// Pinned-ness is a per-root property, and a path this view answers may
    /// belong to any root, so one pinned root makes the whole view pinned.
    fn is_pinned_view(&self) -> bool {
        self.roots.iter().any(Project::is_pinned_view)
    }

    fn analyzer_owned_paths(&self) -> Arc<AnalyzerOwnedPaths> {
        self.owned_paths.snapshot()
    }
    fn source_path_refusal(&self, relative: &Path) -> Option<SourcePathRefusal> {
        let Some(relative) = crate::analyzer_owned_paths::normalize_relative(relative) else {
            return Some(SourcePathRefusal::Unresolvable);
        };
        let absolute = self.root.join(&relative);
        if let Some(class) = self.analyzer_owned_paths().classify(&absolute) {
            return Some(SourcePathRefusal::Owned(class));
        }
        for root in &self.roots {
            if let Ok(relative) = absolute.strip_prefix(root.root()) {
                return root.source_path_refusal(relative);
            }
        }
        None
    }

    fn check_source_read_admission(&self, relative: &Path) -> io::Result<()> {
        let Some(relative) = crate::analyzer_owned_paths::normalize_relative(relative) else {
            super::project_reads::publish_path_refused(self.root(), relative);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "invalid workspace-relative path",
            ));
        };
        let absolute = self.root.join(&relative);
        if let Some(class) = self.analyzer_owned_paths().classify(&absolute) {
            super::project_reads::publish_path_refused(self.root(), &relative);
            return Err(crate::analyzer_owned_paths::AnalyzerOwnedRefusal::error(
                &relative, class,
            ));
        }
        for root in &self.roots {
            if let Ok(sub_relative) = absolute.strip_prefix(root.root()) {
                return root
                    .check_source_read_admission(sub_relative)
                    .inspect_err(|_| {
                        super::project_reads::publish_path_refused(self.root(), &relative);
                    });
            }
        }
        Ok(())
    }

    fn configure_generated_directories(&self, directories: &[PathBuf]) {
        let mut child_directories = directories.to_vec();
        child_directories.extend(
            self.owned_paths
                .base
                .generated_directories()
                .iter()
                .cloned(),
        );
        for root in &self.roots {
            root.configure_generated_directories(&child_directories);
        }
        if self.owned_paths.configure(directories) {
            self.invalidate_cached_file_listing();
        }
    }

    fn preflight_ignore_input_timestamps(
        &self,
        changed: &BTreeSet<ProjectFile>,
        directory_scopes: &BTreeSet<ProjectFile>,
    ) -> Result<IgnoreInputPreflight, InputReceiptUnavailable> {
        let mut failure: Option<InputReceiptUnavailable> = None;
        let mut acquisition = IgnoreInputPreflight::Unchanged;
        for root in &self.roots {
            match root.preflight_ignore_input_timestamps(changed, directory_scopes) {
                Ok(IgnoreInputPreflight::NeedsAcquisition) => {
                    acquisition = IgnoreInputPreflight::NeedsAcquisition
                }
                Ok(IgnoreInputPreflight::Unchanged) => {}
                Err(cause) => {
                    if failure
                        .as_ref()
                        .is_none_or(|previous| cause.supersedes(previous))
                    {
                        failure = Some(cause);
                    }
                }
            }
        }
        failure.map_or(Ok(acquisition), Err)
    }

    fn retained_ignore_input_paths(&self) -> Vec<PathBuf> {
        self.roots
            .iter()
            .flat_map(|root| root.retained_ignore_input_paths())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    fn file_listing_stamp(&self) -> Option<Vec<ProjectViewStamp>> {
        self.verify_bindings().ok()?;
        let mut stamps = Vec::new();
        for root in &self.roots {
            stamps.extend(root.file_listing_stamp()?);
        }
        Some(stamps)
    }

    fn listing_ignore_inputs_verified(&self, listing: &SharedWorkspaceFileListing) -> bool {
        if self.verify_bindings().is_err() {
            return false;
        }
        let parts = self
            .listing_parts
            .lock()
            .expect("multi-root listing parts lock poisoned");
        let Some(parts) = parts.parts.as_ref() else {
            return false;
        };
        if !parts.listing.is_listing(listing) {
            return false;
        }
        self.roots.iter().zip(&parts.parts).all(|(root, part)| {
            part.upgrade()
                .is_some_and(|part| root.listing_ignore_inputs_verified(&part))
        })
    }
    fn retained_ignore_observation(&self) -> RetainedIgnoreObservation {
        self.roots
            .iter()
            .fold(RetainedIgnoreObservation::Ok, |result, root| {
                result.merge(root.retained_ignore_observation())
            })
    }

    fn ignore_rules_digest(&self) -> io::Result<[u8; 32]> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.ignore_rules(self.as_project()));
        self.verify_bindings()?;
        let mut hash = crate::analyzer::canonical_hash::CanonicalHasher::new(
            b"bifrost-multiroot-ignore-rules:v1",
        );
        for root in &self.roots {
            hash.field(
                "root",
                crate::path_utils::workspace_relative_slash_path(
                    root.root()
                        .strip_prefix(&self.root)
                        .expect("child root belongs to common root"),
                )
                .as_bytes(),
            );
            hash.field("rules", &root.ignore_rules_digest()?);
        }
        let digest = hash.finish();
        publish_ignore_rules(digest);
        Ok(digest)
    }
    fn project_read_slot(&self) -> Option<&ProjectReadSlot> {
        Some(&self.project_reads)
    }
    fn install_read_recorder(&self, capability: ReadCapability) -> bool {
        for root in &self.roots {
            root.install_read_recorder(capability.clone());
        }
        self.project_reads.install(capability);
        true
    }
    fn read_source(&self, file: &ProjectFile) -> io::Result<String> {
        self.read_source_snapshot(file)
            .map(|snapshot| snapshot.source().to_owned())
    }

    fn read_source_limited(
        &self,
        file: &ProjectFile,
        max_bytes: usize,
    ) -> io::Result<Option<String>> {
        self.read_source_snapshot_limited(file, max_bytes)
            .map(|snapshot| snapshot.map(|snapshot| snapshot.source().to_owned()))
    }

    fn read_file_snapshot(&self, file: &ProjectFile) -> io::Result<ProjectFileSnapshot> {
        self.check_source_read_admission(file.rel_path())?;
        self.project_reads.source(
            self.as_project(),
            file,
            || snapshot_from_open(self.open_owned_source(file)?),
            |snapshot| Some(snapshot.oid()),
        )
    }

    fn read_source_snapshot(&self, file: &ProjectFile) -> io::Result<ProjectSourceSnapshot> {
        self.read_file_snapshot(file)?.decode()
    }

    fn read_source_snapshot_limited(
        &self,
        file: &ProjectFile,
        max_bytes: usize,
    ) -> io::Result<Option<ProjectSourceSnapshot>> {
        self.check_source_read_admission(file.rel_path())?;
        self.project_reads.source(
            self.as_project(),
            file,
            || snapshot_from_open_limited(self.open_owned_source(file)?, max_bytes),
            |source| source.as_ref().map(ProjectSourceSnapshot::oid),
        )
    }

    fn root(&self) -> &Path {
        &self.root
    }

    fn workspace_root_for_file(&self, file: &ProjectFile) -> PathBuf {
        self.owning_file(file)
            .map(|owned| owned.checkout.root.clone())
            .unwrap_or_else(|_| self.root.clone())
    }

    fn open_disk_file(&self, file: &ProjectFile) -> io::Result<std::fs::File> {
        self.open_owned_source(file)
    }

    fn analyzer_languages(&self) -> BTreeSet<Language> {
        self.project_reads
            .languages(self.as_project(), || self.languages.clone())
    }

    fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
        self.all_files_with_ignore_observation()
            .map(|observed| (**observed.listing.files()).clone())
    }

    fn cached_omissions_if_available(&self) -> io::Result<Option<Arc<Vec<WorkspaceFileOmission>>>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        self.verify_bindings()?;
        let mut omissions = Vec::new();
        for root in &self.roots {
            let Some(rows) = root.cached_omissions_if_available()? else {
                return Ok(None);
            };
            omissions.extend(rows.iter().map(|omission| {
                WorkspaceFileOmission {
                    link_target: omission.link_target.as_ref().map(|target| {
                        root.root()
                            .strip_prefix(&self.root)
                            .expect("child root belongs to common root")
                            .join(target)
                    }),
                    path: root
                        .root()
                        .strip_prefix(&self.root)
                        .expect("child root belongs to common root")
                        .join(&omission.path),
                    reason: omission.reason,
                    bounded: omission.bounded.clone(),
                }
            }));
        }
        Ok(Some(Arc::new(omissions)))
    }
    fn cached_listing_if_available(&self) -> io::Result<Option<SharedWorkspaceFileListing>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        self.verify_bindings()?;
        let generation = self.listing_generation();
        let mut files = BTreeSet::new();
        let mut omissions = Vec::new();
        let mut parts = Vec::with_capacity(self.roots.len());
        let mut aliases = AliasDependencies::default();
        for root in &self.roots {
            let Some(child) = root.cached_listing_if_available()? else {
                return Ok(None);
            };
            for file in child.files().iter().cloned() {
                if let Some(file) = self.listed_file_for_verified_root(root, file)? {
                    files.insert(file);
                }
            }
            aliases.add_from_child(child.aliases(), &self.root);
            let rows = Arc::clone(child.omissions());
            // The child's own handle, so its authority check recognizes it.
            parts.push(child);
            omissions.extend(rows.iter().map(|omission| {
                WorkspaceFileOmission {
                    link_target: omission.link_target.as_ref().map(|target| {
                        root.root()
                            .strip_prefix(&self.root)
                            .expect("child root belongs to common root")
                            .join(target)
                    }),
                    path: root
                        .root()
                        .strip_prefix(&self.root)
                        .expect("child root belongs to common root")
                        .join(&omission.path),
                    reason: omission.reason,
                    bounded: omission.bounded.clone(),
                }
            }));
        }
        let witness = self.combined_witness(&parts);
        let listing = SharedWorkspaceFileListing::from_parts_witnessed(
            Arc::new(files),
            Arc::new(omissions),
            Arc::new(aliases),
            witness,
        );
        self.record_listing_parts(generation, &listing, &parts, None);
        Ok(Some(listing))
    }
    fn cached_analyzable_files_from(
        &self,
        files: &BTreeSet<ProjectFile>,
        language: Language,
    ) -> io::Result<Option<BTreeSet<ProjectFile>>> {
        let _project_read = listing_read(self);
        self.verify_bindings()?;
        let mut analyzable = BTreeSet::new();
        for root in &self.roots {
            let root_files = self.files_for_checkout_verified(root, files)?;
            let Some(rows) = root.cached_analyzable_files_from(&root_files, language)? else {
                return Ok(None);
            };
            analyzable.extend(
                rows.into_iter()
                    .map(|file| self.common_file_for_root_file(file)),
            );
        }
        Ok(Some(analyzable))
    }
    fn all_files_with_omissions(&self) -> io::Result<SharedWorkspaceFileListing> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        let observed = self.all_files_with_ignore_observation()?;
        observed.publish_omissions();
        Ok(observed.listing)
    }

    /// Binds only the combined listing this project last produced under a
    /// captured selection, by the identity of that listing, to the per-root
    /// rules it was captured under. Any other pair is refused.
    fn bind_listing(
        &self,
        listing: &SharedWorkspaceFileListing,
    ) -> io::Result<ObservedWorkspaceFileListing> {
        self.verify_bindings()?;
        let parts = self
            .listing_parts
            .lock()
            .expect("multi-root listing parts lock poisoned");
        let (selection, ignore_observation) = parts
            .parts
            .as_ref()
            .filter(|parts| parts.listing.is_listing(listing))
            .and_then(|parts| parts.captured.clone())
            .ok_or_else(stale_listing_error)?;
        Ok(ObservedWorkspaceFileListing {
            configuration_omissions_complete: false,
            omission_digest: None,
            selection,
            listing: listing.clone(),
            ignore_observation,
        })
    }

    fn all_files_with_ignore_observation_for(
        &self,
        additional_files: &BTreeSet<ProjectFile>,
    ) -> io::Result<ObservedWorkspaceFileListing> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        self.verify_bindings()?;
        let generation = self.listing_generation();
        let mut children = Vec::with_capacity(self.roots.len());
        let mut ignore_observation = RetainedIgnoreObservation::Ok;
        let mut files = BTreeSet::new();
        let mut omissions = Vec::new();
        let mut parts = Vec::with_capacity(self.roots.len());
        let mut aliases = AliasDependencies::default();
        for root in &self.roots {
            let root_additions = self.files_for_checkout_verified(root, additional_files)?;
            let observed = root.all_files_with_ignore_observation_for(&root_additions)?;
            children.push((root.root().to_path_buf(), observed.selection));
            ignore_observation = ignore_observation.merge(observed.ignore_observation);
            let child = observed.listing;
            for file in child.files().iter().cloned() {
                if let Some(file) = self.listed_file_for_verified_root(root, file)? {
                    files.insert(file);
                }
            }
            aliases.add_from_child(child.aliases(), &self.root);
            let root_omissions = Arc::clone(child.omissions());
            // The child's own handle, so its authority check recognizes it.
            parts.push(child);
            omissions.extend(root_omissions.iter().map(|omission| {
                WorkspaceFileOmission {
                    link_target: omission.link_target.as_ref().map(|target| {
                        root.root()
                            .strip_prefix(&self.root)
                            .expect("child root belongs to common root")
                            .join(target)
                    }),
                    path: root
                        .root()
                        .strip_prefix(&self.root)
                        .expect("child root belongs to common root")
                        .join(&omission.path),
                    reason: omission.reason,
                    bounded: omission.bounded.clone(),
                }
            }));
        }
        // The read ledger records the decisions this acquisition captured,
        // never ones recomputed through the live child projects: a child whose
        // rules changed after its capture would otherwise record newer
        // decisions than the selection the caller receives.
        let selection = CapturedWorkspaceSelection::Roots {
            root: self.root.clone(),
            children,
        };
        super::project_reads::publish_captured_file_set(&files, &selection)?;
        let witness = self.combined_witness(&parts);
        let listing = SharedWorkspaceFileListing::from_parts_witnessed(
            Arc::new(files),
            Arc::new(omissions),
            Arc::new(aliases),
            witness,
        );
        self.record_listing_parts(
            generation,
            &listing,
            &parts,
            Some((selection.clone(), ignore_observation.clone())),
        );
        Ok(ObservedWorkspaceFileListing {
            configuration_omissions_complete: false,
            omission_digest: None,
            selection,
            listing,
            ignore_observation,
        })
    }

    fn workspace_file_listing_count(&self) -> usize {
        self.roots
            .iter()
            .map(Project::workspace_file_listing_count)
            .sum()
    }

    fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
        let _project_read = listing_read(self);
        // One acquisition: the listing and the rules selecting from it.
        let observed = self.all_files_with_ignore_observation()?;
        analyzable_files_of(self.as_project(), &observed, language)
    }

    fn analyzable_files_from(
        &self,
        files: &BTreeSet<ProjectFile>,
        language: Language,
    ) -> io::Result<BTreeSet<ProjectFile>> {
        let _project_read = listing_read(self);
        self.verify_bindings()?;
        let mut analyzable = BTreeSet::new();
        for root in &self.roots {
            let root_files = self.files_for_checkout_verified(root, files)?;
            for file in root.analyzable_files_from(&root_files, language)? {
                analyzable.insert(self.common_file_for_root_file(file));
            }
        }
        publish_file_set(self, files)?;
        Ok(analyzable)
    }

    fn observe_rel_path(&self, rel_path: &Path) -> PathObservation {
        validate_authority_rel(rel_path)
            .and_then(|()| self.observe_selection(&self.root.join(rel_path)))
            .unwrap_or_else(|error| PathObservation {
                workspace_rel: rel_path.to_owned(),
                observed_root: None,
                kind: path_kind_for_error(&error),
            })
    }

    fn observe_absolute_path(&self, absolute: &Path) -> io::Result<PathObservation> {
        self.observe_selection(absolute)
    }

    fn workspace_coordinate(&self, absolute: &Path) -> io::Result<PathBuf> {
        match self.select_checkout(absolute)? {
            CheckoutPath::Owned(owned) => Ok(self.root.join(owned.workspace_rel)),
            CheckoutPath::Unowned { workspace_rel } => Err(contained_read::refuse(&workspace_rel)),
        }
    }

    fn lookup_literal(&self, rel_path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
        let _read = self.project_reads.path(self.as_project(), rel_path);
        let Some(rel_path) = crate::analyzer_owned_paths::normalize_relative(rel_path) else {
            return (None, WorkspacePathKind::Refused);
        };
        if !self.admits_source_path(&rel_path) {
            super::project_reads::publish_path_refused(&self.root, &rel_path);
            return (None, WorkspacePathKind::Refused);
        }
        let observed = self.observe_rel_path(&rel_path);
        let file = (observed.kind == WorkspacePathKind::File)
            .then(|| ProjectFile::new(self.root.clone(), &observed.workspace_rel));
        publish_path_observation(&self.root, &observed, false);
        (file, observed.kind)
    }

    fn observe_directory(&self, rel_path: &Path) -> WorkspacePathKind {
        let _read = self.project_reads.directory(self.as_project(), rel_path);
        let observed = self.observe_rel_path(rel_path);
        publish_path_observation(&self.root, &observed, false);
        publish_directory_kind(observed.kind);
        observed.kind
    }

    fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
        self.lookup_literal(rel_path).0
    }

    fn file_by_abs_path(&self, abs_path: &Path) -> Option<ProjectFile> {
        self.lookup_absolute(abs_path, false)
    }

    fn file_by_abs_path_allow_missing(&self, abs_path: &Path) -> Option<ProjectFile> {
        self.lookup_absolute(abs_path, true)
    }

    fn invalidate_cached_file_listing(&self) {
        // Roots first, then the record and its generation: a walk that read
        // pre-invalidation roots recorded under the old generation and is
        // refused, so an invalidated listing is no longer one this project
        // can bind.
        for root in &self.roots {
            root.invalidate_cached_file_listing();
        }
        let mut state = self
            .listing_parts
            .lock()
            .expect("multi-root listing parts lock poisoned");
        state.parts = None;
        state.generation += 1;
    }

    fn revalidate_symlink_omissions(&self, changed: &BTreeSet<ProjectFile>) {
        for root in &self.roots {
            // Each child keeps its own listing cache, so it sees the changed
            // paths relative to its own root; paths outside it are not its.
            let root_changed = changed
                .iter()
                .filter_map(|file| {
                    let abs_path = file.abs_path();
                    let rel_path = abs_path.strip_prefix(root.root()).ok()?;
                    Some(ProjectFile::new(
                        root.root().to_path_buf(),
                        rel_path.to_path_buf(),
                    ))
                })
                .collect::<BTreeSet<_>>();
            root.revalidate_symlink_omissions(&root_changed);
        }
    }

    fn is_gitignored(&self, rel_path: &Path) -> bool {
        let _read = self.project_reads.git_ignore(self, rel_path);
        let observed = self.observe_rel_path(rel_path);
        publish_path_observation(&self.root, &observed, false);
        if observed.kind == WorkspacePathKind::Absent {
            publish_git_ignore_presence_only();
            return false;
        }
        if observed.observed_root.is_none() || observed.kind == WorkspacePathKind::Indeterminate {
            return false;
        }
        self.all_files_with_omissions().is_ok_and(|listing| {
            !listing
                .files()
                .contains(&ProjectFile::new(&self.root, observed.workspace_rel))
        })
    }

    fn is_bifrostignored(&self, rel_path: &Path) -> Result<bool, IgnoreObservationError> {
        let _read = self.project_reads.ignore_rules(self);
        let cause = |error| {
            IgnoreObservationError::new(
                self.root.join(rel_path),
                IgnoreObservationOperation::Matcher,
                error,
            )
        };
        validate_authority_rel(rel_path).map_err(cause)?;
        let ignored = match self
            .select_checkout(&self.root.join(rel_path))
            .map_err(cause)?
        {
            CheckoutPath::Owned(owned) => owned.checkout.is_bifrostignored(&owned.checkout_rel)?,
            CheckoutPath::Unowned { workspace_rel } => {
                let error = self.unowned_error(&workspace_rel);
                if error.kind() != io::ErrorKind::NotFound {
                    return Err(cause(error));
                }
                false
            }
        };
        self.ignore_rules_digest().map_err(cause)?;
        Ok(ignored)
    }

    fn probe_exact_path_absence(&self, rel_path: &Path) -> ProjectPathAbsence {
        if validate_authority_rel(rel_path).is_err() {
            return ProjectPathAbsence::PresentOrUnproven;
        }
        match self.select_checkout(&self.root.join(rel_path)) {
            Ok(CheckoutPath::Owned(owned)) => {
                owned.checkout.probe_exact_path_absence(&owned.checkout_rel)
            }
            _ => ProjectPathAbsence::PresentOrUnproven,
        }
    }

    fn has_exact_directory_entry(&self, file: &ProjectFile) -> io::Result<bool> {
        let owned = self.owning_file(file)?;
        owned
            .checkout
            .has_exact_directory_entry(&ProjectFile::new(owned.checkout.root(), owned.checkout_rel))
    }

    fn directory_entries(&self, parent: &Path) -> io::Result<BTreeSet<ProjectFile>> {
        validate_authority_rel(parent)?;
        self.verify_bindings()?;
        let owned = match self.select_checkout_verified(&self.root.join(parent))? {
            CheckoutPath::Owned(owned) => owned,
            CheckoutPath::Unowned { workspace_rel } => {
                return Err(self.unowned_error(&workspace_rel));
            }
        };
        let mut entries = BTreeSet::new();
        for entry in owned.checkout.directory_entries(&owned.checkout_rel)? {
            if let Some(file) = self.listed_file_for_verified_root(owned.checkout, entry)? {
                entries.insert(file);
            }
        }
        Ok(entries)
    }

    fn update_cached_listing_for_resolved_path(&self, file: &ProjectFile) -> bool {
        let Ok(owned) = self.owning_file(file) else {
            return false;
        };
        self.invalidate_cached_file_listing();
        owned
            .checkout
            .update_cached_listing_for_resolved_path(&ProjectFile::new(
                owned.checkout.root(),
                owned.checkout_rel,
            ))
    }

    fn update_cached_listing_for_path(&self, rel_path: &Path) -> bool {
        if validate_authority_rel(rel_path).is_err() {
            return false;
        }
        self.update_cached_listing_for_resolved_path(&ProjectFile::new(&self.root, rel_path))
    }

    fn update_cached_listing_for_removed_paths(&self, files: &[ProjectFile]) -> bool {
        if files.iter().any(|file| self.owning_file(file).is_ok()) {
            self.invalidate_cached_file_listing();
        }
        false
    }

    /// Routed through the owning child root(s), like
    /// [`Self::workspace_root_for_file`]: a child-owned path is never probed
    /// through the enclosing common ancestor. Overlapping children combine
    /// conservatively -- any `Present` wins, then any refusal, then any
    /// unknown -- and a path under no child is `Unknown`, never `Absent`.
    fn probe_selected_path_absence(&self, rel_path: &Path) -> SelectedPathAbsence {
        let abs_path = self.root.join(rel_path);
        let mut result = None;
        for root in &self.roots {
            let Ok(root_rel_path) = abs_path.strip_prefix(root.root()) else {
                continue;
            };
            match root.probe_selected_path_absence(root_rel_path) {
                SelectedPathAbsence::Present => return SelectedPathAbsence::Present,
                answer => {
                    result = Some(match (result, answer) {
                        (Some(SelectedPathAbsence::Unavailable), _) => {
                            SelectedPathAbsence::Unavailable
                        }
                        (_, SelectedPathAbsence::Unavailable) => SelectedPathAbsence::Unavailable,
                        (Some(SelectedPathAbsence::Unknown), _) => SelectedPathAbsence::Unknown,
                        (_, answer) => answer,
                    });
                }
            }
        }
        result.unwrap_or(SelectedPathAbsence::Unknown)
    }

    /// One observation per child root, each deciding with one matcher and
    /// naming that matcher's rules, composed as `ignore_rules_digest` composes
    /// the children's rules. The trait's default decides path by path and
    /// samples the rules afterwards, so a rule edit and its revert between two
    /// decisions would leave the named rules unchanged (#14737).
    fn ignore_observation_for_files(
        &self,
        files: &BTreeSet<ProjectFile>,
    ) -> Result<IgnoreObservation, IgnoreObservationError> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.ignore_rules(self.as_project()));
        let cause = |error| {
            IgnoreObservationError::new(&self.root, IgnoreObservationOperation::Matcher, error)
        };
        let mut groups = vec![Vec::new(); self.roots.len()];
        for (index, file) in files.iter().enumerate() {
            let owned = self.owning_file(file).map_err(cause)?;
            let position = self
                .roots
                .iter()
                .position(|root| std::ptr::eq(root, owned.checkout))
                .expect("selected checkout belongs to this project");
            groups[position].push((
                index,
                file,
                ProjectFile::new(owned.checkout.root(), owned.checkout_rel),
            ));
        }
        let mut ignored = vec![false; files.len()];
        let mut selected = BTreeSet::new();
        let mut hash = crate::analyzer::canonical_hash::CanonicalHasher::new(
            b"bifrost-multiroot-ignore-rules:v1",
        );
        let mut unavailable = None;
        for (root, inputs) in self.roots.iter().zip(groups) {
            let child_files: BTreeSet<_> =
                inputs.iter().map(|(_, _, child)| child.clone()).collect();
            let observation = root.ignore_observation_for_files(&child_files)?;
            let decided: HashMap<_, _> = child_files.iter().zip(observation.ignored).collect();
            for (index, original, child) in inputs {
                ignored[index] = decided[&child];
                if observation.selected.contains(&child) {
                    selected.insert(original.clone());
                }
            }
            hash.field(
                "root",
                crate::path_utils::workspace_relative_slash_path(
                    root.root()
                        .strip_prefix(&self.root)
                        .expect("root under anchor"),
                )
                .as_bytes(),
            );
            match observation.rules_evidence {
                IgnoreRulesEvidence::Known(digest) => hash.field("rules", &digest),
                IgnoreRulesEvidence::Unavailable(error) => {
                    unavailable.get_or_insert(error);
                }
            }
        }
        let rules_evidence = match unavailable {
            Some(error) => IgnoreRulesEvidence::Unavailable(error),
            None => {
                let digest = hash.finish();
                publish_ignore_rules(digest);
                IgnoreRulesEvidence::Known(digest)
            }
        };
        Ok(IgnoreObservation {
            selected,
            ignored,
            rules_evidence,
        })
    }

    fn persistence_root(&self) -> Option<&Path> {
        self.persistence_dir.as_deref()
    }
}

fn common_ancestor(paths: &[PathBuf]) -> Option<PathBuf> {
    let mut ancestor = paths[0].clone();
    for path in &paths[1..] {
        while !path.starts_with(&ancestor) {
            if !ancestor.pop() {
                return None;
            }
        }
    }
    Some(ancestor)
}

pub use crate::analyzer_owned_paths::{AnalyzerOwnedPathClass, AnalyzerOwnedPaths};

/// Why a project does not admit a workspace-relative path as source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourcePathRefusal {
    /// The path is in the analyzer-owned namespace.
    Owned(AnalyzerOwnedPathClass),
    /// The spelling is invalid, escapes the workspace, or could not be
    /// resolved. This is never reported as ownership.
    Unresolvable,
}

/// One project keeps its discovery result and replaces only configured roots.
/// Snapshots are shared by listing and watcher batches; no path memo survives.
#[derive(Debug)]
pub struct AnalyzerOwnedPathsState {
    generation: std::sync::atomic::AtomicU64,
    base: AnalyzerOwnedPaths,
    current: std::sync::RwLock<std::sync::Arc<AnalyzerOwnedPaths>>,
    directories: std::sync::Mutex<Vec<PathBuf>>,
}

impl AnalyzerOwnedPaths {
    /// A held root is enumerated through opened handles, so it needs no Git
    /// discovery or symlink resolution: the legacy cache directory, the
    /// configured cache directory, and the machine-wide open-pack cache are
    /// the analyzer's own state.
    fn for_held_root(root: &Path) -> Self {
        let mut owned = Self::lexical_namespace(root);
        if let Some(directory) = std::env::var_os(gitblob::CACHE_DIR_ENV)
            .filter(|directory| !directory.is_empty())
            .map(PathBuf::from)
        {
            owned = owned.with_cache_dir(directory);
        }
        owned
    }
}

impl AnalyzerOwnedPathsState {
    pub fn new(root: &Path) -> Self {
        Self::from_base(AnalyzerOwnedPaths::new(root))
    }

    pub fn lexical_namespace(root: &Path) -> Self {
        Self::from_base(AnalyzerOwnedPaths::lexical_namespace(root))
    }

    pub(crate) fn from_base(base: AnalyzerOwnedPaths) -> Self {
        Self {
            generation: std::sync::atomic::AtomicU64::new(0),
            current: std::sync::RwLock::new(std::sync::Arc::new(base.clone())),
            base,
            directories: std::sync::Mutex::new(Vec::new()),
        }
    }

    pub fn snapshot(&self) -> std::sync::Arc<AnalyzerOwnedPaths> {
        self.current.read().expect("owned paths lock").clone()
    }

    pub fn configure(&self, directories: &[PathBuf]) -> bool {
        let mut previous = self.directories.lock().expect("generated directories lock");
        if previous.is_empty() && directories.is_empty() {
            return false;
        }
        let mut next = self.base.clone();
        for directory in directories {
            next = next.with_generated_directory(directory.clone());
        }
        let changed = self.current.read().expect("owned paths lock").as_ref() != &next;
        if changed {
            *self.current.write().expect("owned paths lock") = std::sync::Arc::new(next);
            self.generation
                .fetch_add(1, std::sync::atomic::Ordering::Release);
        }
        *previous = directories.to_vec();
        changed
    }
}

/// Collect every file under `root` that belongs to the analyzer's view of the
/// workspace. The walk is ignore-aware, skips `.git/`, and keeps other dotted
/// directories in scope.
pub fn collect_workspace_files(root: &Path) -> io::Result<BTreeSet<ProjectFile>> {
    collect_workspace_files_with_omissions(root).map(|listing| listing.files)
}

/// A listing and the paths discarded by enumeration itself. Ignore rules are
/// outside the listing universe and therefore do not produce omissions.
#[derive(Debug)]
pub struct WorkspaceFileListing {
    pub files: BTreeSet<ProjectFile>,
    pub omissions: Vec<WorkspaceFileOmission>,
    /// Where each symlink omission resolved when the listing was built.
    pub symlinks: SymlinkTargets,
    alias_dependencies: AliasDependencies,
    /// Err means input enumeration was unavailable: every outer update re-lists.
    enumeration: WorkspaceEnumeration,
    pub(crate) ignore_inputs: ignore_inputs::InputReceipt,
    matcher: Option<Result<Arc<BifrostIgnoreMatcher>, IgnoreObservationError>>,
    // Enumeration-only evidence, discarded with this listing and never persisted.
    #[cfg(windows)]
    reserved_directories: HashMap<PathBuf, bool>,
}

impl WorkspaceFileListing {
    /// The witness of this walk's own evidence; only tests read it.
    #[cfg(test)]
    fn witness(&self) -> Option<[u8; 32]> {
        listing_witness(
            self.matcher.as_ref()?,
            &self.ignore_inputs,
            self.enumeration,
        )
    }

    /// The input identity of this walk's own matcher, receipt and
    /// enumeration, whether or not the environment lets it certify a witness.
    fn identity_digest(&self) -> Option<[u8; 32]> {
        listing_identity(
            self.matcher.as_ref()?,
            &self.ignore_inputs,
            self.enumeration,
        )
    }
}

/// The resolved target of every symlink omission of one listing, kept beside
/// the omissions so that an update rechecks only the links a change can
/// affect.
#[derive(Debug, Default)]
pub struct SymlinkTargets {
    /// The canonical workspace root the targets were resolved against.
    canonical_root: PathBuf,
    links: Vec<SymlinkRecord>,
    /// For each path that can alter an in-workspace link's classification, the
    /// indices into `links` of the links it can alter: the link's target and
    /// every ancestor of the target, the link itself and every ancestor of the
    /// link (a directory removed, renamed or replaced).
    by_path: HashMap<PathBuf, Vec<usize>>,
    /// The links with no recorded path to wait for: a target outside the
    /// workspace, through another symlink, or none. Every update rechecks them.
    always: Vec<usize>,
}

impl SymlinkTargets {
    fn new(canonical_root: PathBuf, links: Vec<SymlinkRecord>) -> Self {
        let mut by_path: HashMap<PathBuf, Vec<usize>> = HashMap::new();
        let mut always = Vec::new();
        for (index, link) in links.iter().enumerate() {
            match &link.target {
                SymlinkTarget::Inside(target) => {
                    for ancestor in target.ancestors().chain(link.path.ancestors()) {
                        let indices = by_path.entry(ancestor.to_path_buf()).or_default();
                        // The target and the link share their ancestors.
                        if indices.last() != Some(&index) {
                            indices.push(index);
                        }
                    }
                }
                SymlinkTarget::External
                | SymlinkTarget::Indirect
                | SymlinkTarget::Dangling
                | SymlinkTarget::Unresolved => {
                    always.push(index);
                }
            }
        }
        Self {
            canonical_root,
            links,
            by_path,
            always,
        }
    }

    /// The links a change to any path of `changed` can affect: the indexed
    /// links that name a changed path, then the links that are always rechecked.
    /// The cost follows the changed paths and the always-rechecked links, not
    /// the number of links in the workspace.
    fn affected_by<'a>(
        &'a self,
        changed: &BTreeSet<ProjectFile>,
    ) -> impl Iterator<Item = &'a SymlinkRecord> {
        let mut indexed: Vec<usize> = changed
            .iter()
            .filter_map(|file| self.by_path.get(file.rel_path()))
            .flatten()
            .copied()
            .collect();
        indexed.sort_unstable();
        indexed.dedup();
        #[cfg(any(test, feature = "test-support"))]
        for _ in &indexed {
            super::project_reads::count_project_io(
                super::project_reads::ProjectIo::SymlinkCandidate,
            );
        }
        // A link is in the index or in `always`, never both.
        indexed
            .into_iter()
            .chain(self.always.iter().copied())
            .map(|index| &self.links[index])
    }
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SymlinkRecord {
    path: PathBuf,
    reason: WorkspaceFileOmissionReason,
    target: SymlinkTarget,
    link_target: Option<PathBuf>,
    /// Whether a Git listing reads the link as a file: its target is a
    /// regular file inside the workspace and the contained reader accepts
    /// the path. Kept with the record so an update recheck compares the same
    /// decision a fresh listing makes.
    admitted: bool,
}

/// Where a workspace symlink resolves, chains included. This is the single
/// link classification: the listing, its update recheck and the contained
/// reader ([`crate::contained_read`]) agree on it. Only a link whose target is
/// inside the workspace (`Inside` or `Indirect`) is read through; the reader
/// refuses any other target at open time.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SymlinkTarget {
    /// The link's first hop, taken lexically, is its canonical target, which
    /// is this path relative to the canonical workspace root.
    Inside(PathBuf),
    /// The target lies outside the workspace, so no workspace event names it.
    External,
    /// The target is inside the workspace but resolves through another
    /// symlink, in its target or in one of the target's directories. That hop
    /// can be ignored or unlisted, so no event on a recorded path need name it.
    Indirect,
    /// The target, or a directory on its path, does not exist. It can appear
    /// later with no event on the link.
    Dangling,
    /// Canonicalization failed for another reason: a loop or no permission.
    Unresolved,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct WorkspaceFileOmission {
    pub path: PathBuf,
    pub reason: WorkspaceFileOmissionReason,
    /// Resolved in-tree target of a link, when known.
    pub link_target: Option<PathBuf>,
    /// The typed record of a `BoundedTree` row; `None` for every other row.
    pub bounded: Option<Arc<BoundedTreeOmission>>,
}

/// What a bounded revision image left out, in constant space: the Git tree of
/// the endpoint and the paths the image did materialize. A path is omitted if
/// and only if the tree holds an entry there (a blob of any mode, or anything
/// below a gitlink) and the image did not materialize it. A path the tree does
/// not hold is not omitted. Questions about omitted paths go through the
/// [`BoundedListingResolver`], which reads the tree on demand.
///
/// Two records are equal when their tree and materialized digest are.
pub struct BoundedTreeOmission {
    tree: git2::Oid,
    materialized: Arc<[String]>,
    /// For a working-tree endpoint, the tree is the comparison's base tree and
    /// these are the base-to-worktree changes: paths the worktree holds that
    /// the base tree lacks or changed (`overlay_present`), and paths of the
    /// base tree the worktree deleted (`overlay_absent`). A path is in the
    /// endpoint iff it is in the tree and not `overlay_absent`, or it is
    /// `overlay_present`. Both are empty for a commit endpoint.
    /// Regular files only: the worktree overlay producer rejects links and
    /// non-regular entries before constructing this record.
    overlay_present: Arc<[String]>,
    overlay_absent: Arc<[String]>,
    digest: [u8; 32],
    resolver: Option<Arc<dyn BoundedListingResolver>>,
}

impl BoundedTreeOmission {
    const DIGEST_DOMAIN: &'static [u8] = b"bounded-tree-materialized:v2";

    /// A commit endpoint. `materialized` are workspace-relative, `/`-separated
    /// paths of the files the image holds, in any order.
    pub fn new(tree: git2::Oid, materialized: impl IntoIterator<Item = String>) -> Self {
        Self::with_overlay(tree, materialized, Vec::new(), Vec::new())
    }

    /// A working-tree endpoint: `tree` plus the base-to-worktree overlay.
    pub fn with_overlay(
        tree: git2::Oid,
        materialized: impl IntoIterator<Item = String>,
        overlay_present: impl IntoIterator<Item = String>,
        overlay_absent: impl IntoIterator<Item = String>,
    ) -> Self {
        let normalize = |paths: &mut Vec<String>| {
            paths.sort_unstable();
            paths.dedup();
            for path in paths.iter() {
                assert!(
                    !path.is_empty()
                        && !path.starts_with('/')
                        && path.split('/').all(|part| !part.is_empty() && part != ".."),
                    "a bounded-tree path is relative and normalized: {path:?}"
                );
            }
        };
        let mut materialized: Vec<String> = materialized.into_iter().collect();
        let mut present: Vec<String> = overlay_present.into_iter().collect();
        let mut absent: Vec<String> = overlay_absent.into_iter().collect();
        normalize(&mut materialized);
        normalize(&mut present);
        normalize(&mut absent);
        let digest = Self::digest_of(&materialized, &present, &absent);
        Self {
            tree,
            materialized: materialized.into(),
            overlay_present: present.into(),
            overlay_absent: absent.into(),
            digest,
            resolver: None,
        }
    }

    /// The digest over the three sorted, deduplicated path sets.
    pub fn digest_of(materialized: &[String], present: &[String], absent: &[String]) -> [u8; 32] {
        let mut hasher = crate::analyzer::canonical_hash::CanonicalHasher::new(Self::DIGEST_DOMAIN);
        for (name, paths) in [
            ("materialized", materialized),
            ("overlay_present", present),
            ("overlay_absent", absent),
        ] {
            hasher.sequence(name, paths, |hasher, path| {
                hasher.value(path.as_bytes());
            });
        }
        hasher.finish()
    }

    pub fn with_resolver(mut self, resolver: Arc<dyn BoundedListingResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    pub fn tree(&self) -> git2::Oid {
        self.tree
    }

    /// The materialized paths, sorted and unique.
    pub fn materialized(&self) -> &Arc<[String]> {
        &self.materialized
    }

    /// Paths a working-tree endpoint holds that its base tree lacks or changed.
    pub fn overlay_present(&self) -> &Arc<[String]> {
        &self.overlay_present
    }

    /// Paths of the base tree a working-tree endpoint deleted.
    pub fn overlay_absent(&self) -> &Arc<[String]> {
        &self.overlay_absent
    }

    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// An estimate of the bytes the record retains: the header and each path
    /// with its string header. The resolver's Git handle is counted by its
    /// owner.
    pub fn retained_bytes(&self) -> usize {
        let paths = |paths: &[String]| {
            std::mem::size_of_val(paths) + paths.iter().map(String::len).sum::<usize>()
        };
        std::mem::size_of::<Self>()
            + paths(&self.materialized)
            + paths(&self.overlay_present)
            + paths(&self.overlay_absent)
    }

    /// The resolver that answers membership questions, when the image holds a
    /// Git handle. A record read back from the store has none.
    pub fn resolver(&self) -> Option<&Arc<dyn BoundedListingResolver>> {
        self.resolver.as_ref()
    }
}

impl PartialEq for BoundedTreeOmission {
    fn eq(&self, other: &Self) -> bool {
        self.tree == other.tree && self.digest == other.digest
    }
}

impl Eq for BoundedTreeOmission {}

impl PartialOrd for BoundedTreeOmission {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Ordered by the same (tree, digest) pair equality uses.
impl Ord for BoundedTreeOmission {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.tree.as_bytes(), self.digest).cmp(&(other.tree.as_bytes(), other.digest))
    }
}

impl std::fmt::Debug for BoundedTreeOmission {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BoundedTreeOmission")
            .field("tree", &self.tree)
            .field(
                "digest",
                &crate::analyzer::canonical_hash::lower_hex_string(&self.digest),
            )
            .field("materialized", &self.materialized)
            .field("overlay_present", &self.overlay_present)
            .field("overlay_absent", &self.overlay_absent)
            .field("resolver", &self.resolver.as_ref().map(|_| "present"))
            .finish()
    }
}

/// The resolver could not describe the omissions: the caller treats the whole
/// listing as unknown, as a root `Unknown` omission would.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListingUnknown {
    pub reason: String,
}

/// An incomplete bounded configuration inventory or an interrupted walk.
#[derive(Debug, Clone)]
pub enum ConfigurationListingError {
    Unknown(ListingUnknown),
    Cancelled,
}

impl From<ListingUnknown> for ConfigurationListingError {
    fn from(value: ListingUnknown) -> Self {
        Self::Unknown(value)
    }
}

/// Kind of a configuration path omitted from a bounded image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundedConfigurationEntry {
    UnmaterializedFile,
    OverlayFile,
    Symlink,
    DanglingSymlink,
}

/// Answers "what did a bounded image leave out" for one endpoint, lazily and
/// in batches, from the endpoint's Git tree and the image's materialized
/// paths. Path arguments and results are workspace-relative, `/`-separated
/// strings; matching uses the case-folded, NFD-normalized path key the Rust
/// listing certificate uses, so a volume that folds case or normalizes names
/// is still described correctly. An `Err` means root `Unknown` to the caller.
///
/// The trait extends `Any` so that [`Self::changed_paths`] can read the other
/// resolver's tree and materialized paths; a resolver of another kind makes it
/// return `Err`.
pub trait BoundedListingResolver: Send + Sync + std::any::Any {
    /// Walk until a matching omitted configuration file or reaching opaque entry
    /// is found. Cost is proportional to the visited tree; no inventory is retained.
    fn any_omitted_configuration_file(
        &self,
        keep: &dyn Fn(&str, BoundedConfigurationEntry) -> bool,
        may_hide_below: &dyn Fn(&str) -> bool,
        cancellation: &crate::CancellationToken,
    ) -> Result<bool, ConfigurationListingError>;
    /// The probe paths that name an omitted file: the tree holds a blob of any
    /// mode there, or an ancestor is a gitlink, and the image did not
    /// materialize it. A probe the tree does not hold is not omitted.
    fn omitted_files(&self, files: &[&str]) -> Result<Vec<String>, ListingUnknown>;

    /// The probe directories under which some file is omitted. The search
    /// stops at the first omitted entry of each directory.
    fn dirs_with_omissions(&self, dirs: &[&str]) -> Result<Vec<String>, ListingUnknown>;

    /// The paths whose omission status may differ between the two resolvers:
    /// the tree-to-tree difference united with the symmetric difference of the
    /// materialized sets, and every symlink whose omission differs between
    /// the two because its target kind differs. Empty when the (tree,
    /// materialized digest) pairs are equal.
    ///
    /// The symlink check reads every tree of both endpoints whenever they
    /// differ, so its cost follows the repository size, not the change. A
    /// caller on an incremental path needs a link index first.
    fn changed_paths(
        &self,
        other: &dyn BoundedListingResolver,
    ) -> Result<Vec<String>, ListingUnknown>;
}

/// Serde's `PathBuf` implementation fails on the non-UTF-8 paths `NonUtf8GitPath`
/// records. The path is displayed through `workspace_relative_slash_path`, and
/// `lossy` is set when that display replaced bytes, so two different paths can
/// share a display. Identity and digests use the raw path, never this string.
impl serde::Serialize for WorkspaceFileOmission {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let lossy = self.path.to_str().is_none();
        let mut state =
            serializer.serialize_struct("WorkspaceFileOmission", 2 + usize::from(lossy))?;
        state.serialize_field(
            "path",
            &crate::path_utils::workspace_relative_slash_path(&self.path),
        )?;
        state.serialize_field("reason", &self.reason)?;
        if lossy {
            state.serialize_field("lossy", &true)?;
        }
        state.end()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AliasDependencies {
    by_path: HashMap<PathBuf, Vec<ProjectFile>>,
    always: Vec<ProjectFile>,
}

impl AliasDependencies {
    /// Conservative retained allocation, shared by generation accounting and
    /// the listing cache census.
    pub fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + crate::hash::map_slot_bytes(&self.by_path)
            + self
                .by_path
                .iter()
                .map(|(path, aliases)| {
                    path.capacity()
                        + aliases.capacity() * std::mem::size_of::<ProjectFile>()
                        + aliases
                            .iter()
                            .map(ProjectFile::retained_heap_bytes)
                            .sum::<usize>()
                })
                .sum::<usize>()
            + self.always.capacity() * std::mem::size_of::<ProjectFile>()
            + self
                .always
                .iter()
                .map(ProjectFile::retained_heap_bytes)
                .sum::<usize>()
    }

    fn add_from_child(&mut self, child: &Self, root: &Path) {
        let rebase = |file: &ProjectFile| {
            ProjectFile::new(
                root,
                file.abs_path()
                    .strip_prefix(root)
                    .expect("child alias within root"),
            )
        };
        for (path, aliases) in &child.by_path {
            self.by_path
                .entry(path.clone())
                .or_default()
                .extend(aliases.iter().map(rebase));
        }
        self.always.extend(child.always.iter().map(rebase));
    }

    fn from_links(root: &Path, links: &[SymlinkRecord]) -> Self {
        let mut dependencies = Self::default();
        for link in links.iter().filter(|link| link.admitted) {
            let alias = ProjectFile::new(root, &link.path);
            match &link.target {
                SymlinkTarget::Inside(target) => {
                    for path in target
                        .ancestors()
                        .chain(link.path.parent().into_iter().flat_map(Path::ancestors))
                        .filter(|p| !p.as_os_str().is_empty())
                    {
                        dependencies
                            .by_path
                            .entry(root.join(path))
                            .or_default()
                            .push(alias.clone());
                    }
                }
                SymlinkTarget::Indirect => dependencies.always.push(alias),
                _ => {}
            }
        }
        for aliases in dependencies.by_path.values_mut() {
            aliases.sort_unstable();
            aliases.dedup();
        }
        dependencies.always.sort_unstable();
        dependencies
    }
}

/// The immutable contents of one workspace file listing: its members,
/// omissions and alias dependencies, plus an optional ignore-input witness.
///
/// Every field is fixed at construction and nothing exposes a setter. The
/// OUTER handle ([`SharedWorkspaceFileListing`]) is the identity that binds a
/// listing to the owner that produced it: a witness never changes on an
/// existing handle, and a different witness means a different outer `Arc`. The
/// inner `Arc`s only share storage. Two handles may share them and still be
/// different listings. Outer pointer equality proves two handles are the same
/// object, never that two different values carry equal witnesses; use
/// [`SharedWorkspaceFileListing::same_ignore_witness`] for that.
#[derive(Debug)]
pub struct ListingValue {
    files: Arc<BTreeSet<ProjectFile>>,
    omissions: Arc<Vec<WorkspaceFileOmission>>,
    aliases: Arc<AliasDependencies>,
    witness: Option<[u8; 32]>,
}

/// A shared handle to one [`ListingValue`].
///
/// Equality compares membership (files, omissions and aliases) only, never the
/// witness and never the allocation. Authority checks compare the outer
/// allocation with [`Self::ptr_eq`] or a [`WeakWorkspaceFileListing`].
///
/// A handle built with [`Self::new`] or [`Self::from_parts`] is a plain value:
/// an owner recognizes only the exact handle it produced, so a handle
/// reconstructed from an authoritative listing's components is never
/// authoritative.
#[derive(Debug, Clone)]
pub struct SharedWorkspaceFileListing(Arc<ListingValue>);

impl PartialEq for SharedWorkspaceFileListing {
    fn eq(&self, other: &Self) -> bool {
        self.0.files == other.0.files
            && self.0.omissions == other.0.omissions
            && self.0.aliases == other.0.aliases
    }
}

impl Eq for SharedWorkspaceFileListing {}

/// Whether two ignore-input witnesses certify the same inputs: both present
/// and equal. The one comparison shared by update decisions, request binding
/// and listing confirmation, so none can compare a subset again.
pub(crate) fn same_witness(left: Option<[u8; 32]>, right: Option<[u8; 32]>) -> bool {
    matches!((left, right), (Some(a), Some(b)) if a == b)
}

/// The input identity of a listing built from this matcher, input receipt and
/// enumeration: always computed when both are available, whatever the
/// environment's witness eligibility. Reuse and confirmation compare it.
fn listing_identity(
    matcher: &Result<Arc<BifrostIgnoreMatcher>, IgnoreObservationError>,
    receipt: &ignore_inputs::InputReceipt,
    enumeration: WorkspaceEnumeration,
) -> Option<[u8; 32]> {
    receipt.as_ref().ok()?.identity_digest(
        enumeration == WorkspaceEnumeration::Git,
        matcher.as_ref().ok()?.rules_digest(),
    )
}

/// The witness of a listing built from this matcher, input receipt and
/// enumeration. None when either the matcher or the receipt is unavailable, or
/// the receipt's Git environment is ineligible or no longer current. Only the
/// listing value and the update decision use a witness.
fn listing_witness(
    matcher: &Result<Arc<BifrostIgnoreMatcher>, IgnoreObservationError>,
    receipt: &ignore_inputs::InputReceipt,
    enumeration: WorkspaceEnumeration,
) -> Option<[u8; 32]> {
    receipt.as_ref().ok()?.witness(
        enumeration == WorkspaceEnumeration::Git,
        matcher.as_ref().ok()?.rules_digest(),
    )
}

/// A non-owning outer handle: it upgrades only while the exact listing it was
/// taken from is alive.
#[derive(Debug, Clone)]
pub struct WeakWorkspaceFileListing(Weak<ListingValue>);

impl WeakWorkspaceFileListing {
    pub fn upgrade(&self) -> Option<SharedWorkspaceFileListing> {
        self.0.upgrade().map(SharedWorkspaceFileListing)
    }

    /// Whether `listing` is the exact outer handle this was taken from.
    pub fn is_listing(&self, listing: &SharedWorkspaceFileListing) -> bool {
        Weak::ptr_eq(&self.0, &Arc::downgrade(&listing.0))
    }
}

impl SharedWorkspaceFileListing {
    /// The shared workspace members.
    pub fn files(&self) -> &Arc<BTreeSet<ProjectFile>> {
        &self.0.files
    }

    /// The shared workspace omissions.
    pub fn omissions(&self) -> &Arc<Vec<WorkspaceFileOmission>> {
        &self.0.omissions
    }

    /// The shared alias dependencies.
    pub fn aliases(&self) -> &Arc<AliasDependencies> {
        &self.0.aliases
    }

    /// The members, omissions and aliases as one borrowed triple.
    pub fn parts(
        &self,
    ) -> (
        &Arc<BTreeSet<ProjectFile>>,
        &Arc<Vec<WorkspaceFileOmission>>,
        &Arc<AliasDependencies>,
    ) {
        (&self.0.files, &self.0.omissions, &self.0.aliases)
    }

    /// The ignore-input witness fixed at this value's construction, if any.
    pub fn witness(&self) -> Option<[u8; 32]> {
        self.0.witness
    }

    /// Whether both values carry the same present witness. A missing witness
    /// on either side is never the same.
    ///
    /// A witness is fixed when a value is built and never changes on an
    /// existing handle; a different witness means a different outer `Arc`.
    /// Outer pointer equality ([`Self::ptr_eq`]) proves two handles are one
    /// object, so it also proves one witness. It never stands in for this
    /// comparison between two different values, and equal members never imply
    /// equal witnesses.
    pub fn same_ignore_witness(&self, other: &Self) -> bool {
        same_witness(self.0.witness, other.0.witness)
    }

    /// A listing whose witness was computed from the fresh evidence of the
    /// capture that built it. Only core owners mint a witness, here.
    pub(crate) fn from_parts_witnessed(
        files: Arc<BTreeSet<ProjectFile>>,
        omissions: Arc<Vec<WorkspaceFileOmission>>,
        aliases: Arc<AliasDependencies>,
        witness: Option<[u8; 32]>,
    ) -> Self {
        Self(Arc::new(ListingValue {
            files,
            omissions,
            aliases,
            witness,
        }))
    }

    /// A different listing that shares this one's omissions and aliases with
    /// its own members, for an owner whose evidence is unchanged (a point
    /// update). The caller recomputes `witness` from that evidence.
    pub(crate) fn with_files_witnessed(
        &self,
        files: Arc<BTreeSet<ProjectFile>>,
        witness: Option<[u8; 32]>,
    ) -> Self {
        Self(Arc::new(ListingValue {
            files,
            omissions: Arc::clone(&self.0.omissions),
            aliases: Arc::clone(&self.0.aliases),
            witness,
        }))
    }

    /// A listing with no aliases and no witness.
    pub fn new(
        files: Arc<BTreeSet<ProjectFile>>,
        omissions: Arc<Vec<WorkspaceFileOmission>>,
    ) -> Self {
        Self::from_parts(files, omissions, Arc::default())
    }

    /// A listing with no witness.
    pub fn from_parts(
        files: Arc<BTreeSet<ProjectFile>>,
        omissions: Arc<Vec<WorkspaceFileOmission>>,
        aliases: Arc<AliasDependencies>,
    ) -> Self {
        Self(Arc::new(ListingValue {
            files,
            omissions,
            aliases,
            witness: None,
        }))
    }

    /// The same members, omissions and aliases with a fixed synthetic witness,
    /// for test doubles whose retained observation is hardcoded Ok. Production
    /// owners mint witnesses only from a captured receipt.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_synthetic_witness(&self, witness: [u8; 32]) -> Self {
        Self::from_parts_witnessed(
            Arc::clone(&self.0.files),
            Arc::clone(&self.0.omissions),
            Arc::clone(&self.0.aliases),
            Some(witness),
        )
    }

    /// A different listing that shares this one's omissions and aliases with
    /// its own members. A witness certifies only the value it was computed
    /// for, so none carries over.
    pub fn with_files(&self, files: Arc<BTreeSet<ProjectFile>>) -> Self {
        Self(Arc::new(ListingValue {
            files,
            omissions: Arc::clone(&self.0.omissions),
            aliases: Arc::clone(&self.0.aliases),
            witness: None,
        }))
    }

    /// A different listing that shares this one's members and aliases with its
    /// own omissions, without a witness.
    pub fn with_omissions(&self, omissions: Arc<Vec<WorkspaceFileOmission>>) -> Self {
        Self(Arc::new(ListingValue {
            files: Arc::clone(&self.0.files),
            omissions,
            aliases: Arc::clone(&self.0.aliases),
            witness: None,
        }))
    }

    /// A different listing that shares this one's members and omissions with
    /// its own aliases, without a witness.
    pub fn with_aliases(&self, aliases: Arc<AliasDependencies>) -> Self {
        Self(Arc::new(ListingValue {
            files: Arc::clone(&self.0.files),
            omissions: Arc::clone(&self.0.omissions),
            aliases,
            witness: None,
        }))
    }

    /// Whether both handles are the same listing object.
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub fn downgrade(&self) -> WeakWorkspaceFileListing {
        WeakWorkspaceFileListing(Arc::downgrade(&self.0))
    }

    /// The outer allocation, for retained-memory accounting.
    pub fn outer(&self) -> &Arc<ListingValue> {
        &self.0
    }

    /// The members, omissions and aliases, for a caller that owns the handle.
    pub fn into_parts(
        self,
    ) -> (
        Arc<BTreeSet<ProjectFile>>,
        Arc<Vec<WorkspaceFileOmission>>,
        Arc<AliasDependencies>,
    ) {
        match Arc::try_unwrap(self.0) {
            Ok(value) => (value.files, value.omissions, value.aliases),
            Err(shared) => (
                Arc::clone(&shared.files),
                Arc::clone(&shared.omissions),
                Arc::clone(&shared.aliases),
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub enum WorkspaceFileOmissionReason {
    Unknown,
    /// A regular file at a known path that this listing deliberately does not
    /// supply, such as a file outside a bounded revision image's ecosystem.
    /// A consumer whose own files could be at that path treats it as missing.
    NotSupplied,
    WalkError,
    NonUtf8GitPath,
    /// A symbolic link whose target is a file.
    Symlink,
    /// A symbolic link whose target is a directory. The files below it are not
    /// listed.
    SymlinkToDirectory,
    /// A symbolic link whose target does not exist (`NotFound` / `ENOENT`).
    /// Neither `cargo` nor `rustc` can read a file or directory through it, so
    /// it cannot hide source behind a directory; it is still tracked as an
    /// omission so creating its target later invalidates the cached listing.
    DanglingSymlink,
    /// A symbolic link whose target could not be read for another reason
    /// (such as `EACCES` or `ELOOP`), so its kind is unknown.
    UnreadableSymlink,
    NonRegular,
    /// A regular file with a non-UTF-8 name, omitted at its known path.
    NonUtf8Name,
    /// An unentered directory with a non-UTF-8 name; its subtree may contain source.
    NonUtf8Directory,
    /// A bounded revision image holds some files of a Git tree and leaves the
    /// rest out. The row's `bounded` record says which. Like `Unknown`, a
    /// consumer that cannot read the record must assume the left-out files
    /// include source, so this reason may hide source.
    BoundedTree,
    /// The listing is a recorded selection (`sources`): every file outside it
    /// is unsupplied by request, and nothing failed. The row sits at the
    /// workspace root and means the listing does not account for the rest of
    /// the workspace. A whole-workspace inventory consumer treats it exactly
    /// as it treats `Unknown` (`omission_may_hide_source` returns true): it may
    /// hide source, and it is never bounded to a path. It differs only in the
    /// cause it records, which is the caller's own selection. RQL's scoped
    /// execution excludes its own selection row from its source gaps, because
    /// the selected domain is the caller's declared frame of reference; every
    /// real omission inside that selection still fails closed.
    NotSelected,
}

/// Whether an omission can hide a workspace source for any language. A walk
/// error, an undecodable Git path, or a project that cannot say why
/// (`Unknown`, which is also the default listing's single row) may drop a
/// source this analyzer should have indexed. So may a recorded selection
/// (`NotSelected`), which leaves the rest of the workspace unsupplied for a
/// whole-workspace inventory consumer; RQL's scoped execution excludes its own
/// selection row at the RQL reader call site, where the selection is the
/// declared frame of reference. So may an undecodable directory or a symbolic
/// link to a directory, which the listing does not descend into, or an
/// unreadable symbolic link. A bounded revision image's `BoundedTree` row says
/// only that files of a Git tree were left out, so it may hide source too. Ignore rules, configured excludes and other non-regular entries are
/// outside the analyzer's universe. A file at a known path (`NotSupplied`, a
/// file `Symlink`, `NonUtf8Name`) hides a source only for a consumer whose
/// own files could live at that path; the language hook decides that.
pub fn omission_may_hide_source(reason: WorkspaceFileOmissionReason) -> bool {
    match reason {
        WorkspaceFileOmissionReason::WalkError
        | WorkspaceFileOmissionReason::NonUtf8GitPath
        | WorkspaceFileOmissionReason::NonUtf8Directory
        | WorkspaceFileOmissionReason::Unknown
        | WorkspaceFileOmissionReason::NotSelected
        | WorkspaceFileOmissionReason::SymlinkToDirectory
        | WorkspaceFileOmissionReason::UnreadableSymlink
        | WorkspaceFileOmissionReason::BoundedTree => true,
        WorkspaceFileOmissionReason::NotSupplied
        | WorkspaceFileOmissionReason::Symlink
        | WorkspaceFileOmissionReason::DanglingSymlink
        | WorkspaceFileOmissionReason::NonRegular
        | WorkspaceFileOmissionReason::NonUtf8Name => false,
    }
}

/// Whether a listing omission is a known-path row for a file the root listing
/// supplied (as a file) but an explicit selection did not select.
///
/// A filesystem walk both supplies a readable in-workspace file symlink as a
/// file and records its `Symlink` nature, so a source subset inherits a row
/// for an alias path its projected inventory does not contain. That alias was
/// supplied and simply not selected; the selection's own `NotSelected` row
/// already accounts for it. The same holds for any other known-path reason
/// (`!omission_may_hide_source`) whose path the root inventory supplies.
pub fn omission_is_supplied_but_unselected(
    root: &Path,
    inventory: &BTreeSet<ProjectFile>,
    selected: &std::collections::HashSet<&Path>,
    omission: &WorkspaceFileOmission,
) -> bool {
    !omission_may_hide_source(omission.reason)
        && !omission.path.as_os_str().is_empty()
        && !selected.contains(omission.path.as_path())
        && inventory.contains(&ProjectFile::new(root.to_path_buf(), omission.path.clone()))
}

/// The omission reason and resolved target of the symbolic link at `absolute`
/// in the workspace whose canonical root is `canonical_root`. The kind of the
/// target decides whether files may hide behind it. The walk and the
/// revalidation share this classifier, so they agree on every link.
#[cfg(all(test, unix))]
fn classify_symlink(canonical_root: &Path, absolute: &Path, path: PathBuf) -> SymlinkRecord {
    classify_symlink_with_owned(
        canonical_root,
        absolute,
        path,
        &AnalyzerOwnedPaths::lexical_namespace(canonical_root),
    )
}

fn classify_symlink_with_owned(
    canonical_root: &Path,
    absolute: &Path,
    path: PathBuf,
    owned_paths: &AnalyzerOwnedPaths,
) -> SymlinkRecord {
    let reason = match std::fs::metadata(absolute) {
        Ok(target) if target.is_file() => WorkspaceFileOmissionReason::Symlink,
        Ok(target) if target.is_dir() => WorkspaceFileOmissionReason::SymlinkToDirectory,
        // A FIFO, socket or device: reading it can block, and nothing can
        // hide behind it.
        Ok(_) => WorkspaceFileOmissionReason::NonRegular,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            WorkspaceFileOmissionReason::DanglingSymlink
        }
        Err(_) => WorkspaceFileOmissionReason::UnreadableSymlink,
    };
    let target = match std::fs::canonicalize(absolute) {
        Ok(canonical) => {
            let canonical = canonical.normalize();
            // The link's own directories are real: the listing does not
            // descend through a symlink. So when its first hop, taken
            // lexically, already names the canonical path, no other symlink
            // took part in the resolution.
            let direct = std::fs::read_link(absolute).ok().is_some_and(|hop| {
                // `name/..` in the link text is not lexical: `name` can itself
                // be a link, which normalization would erase, so such a link
                // is indirect and rechecked on every update.
                let mut named = false;
                let lexical = hop.components().all(|component| match component {
                    std::path::Component::ParentDir => !named,
                    std::path::Component::Normal(_) => {
                        named = true;
                        true
                    }
                    _ => true,
                });
                lexical
                    && canonical_root
                        .join(&path)
                        .parent()
                        .expect("a listed symlink has a parent directory")
                        .join(hop)
                        .normalize()
                        == canonical
            });
            match canonical.strip_prefix(canonical_root) {
                Ok(rel) if direct => SymlinkTarget::Inside(rel.to_path_buf()),
                Ok(_) => SymlinkTarget::Indirect,
                Err(_) => SymlinkTarget::External,
            }
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            SymlinkTarget::Dangling
        }
        Err(_) => SymlinkTarget::Unresolved,
    };
    // The reader decides admissibility, so the listing and the read agree on
    // links whose resolution leaves and re-enters the workspace.
    let admitted = reason == WorkspaceFileOmissionReason::Symlink
        && matches!(target, SymlinkTarget::Inside(_) | SymlinkTarget::Indirect)
        && crate::contained_read::ContainedRoot::open(canonical_root).is_ok_and(|root| {
            root.resolve_contained_path(&path)
                .is_ok_and(|resolved| !owned_paths.contains_resolved(&path, &resolved))
                && root
                    .metadata(&path)
                    .is_ok_and(|metadata| metadata.is_file())
        });
    let link_target = crate::contained_read::ContainedRoot::open(canonical_root)
        .ok()
        .and_then(|root| checked_live_link_target(&root, &path, reason));
    SymlinkRecord {
        path,
        reason,
        target,
        link_target,
        admitted,
    }
}

/// Publish only a target for which the contained reader and resolver agree.
fn checked_live_link_target(
    root: &crate::contained_read::ContainedRoot,
    path: &Path,
    reason: WorkspaceFileOmissionReason,
) -> Option<PathBuf> {
    use crate::link_resolution::LinkResolution;
    use std::path::Component;
    // The resolver's namespace splits only on `/`; a walk on Windows joins
    // with `\`, so respell the native components first.
    let mut names = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(name) => names.push(name.to_str()?),
            _ => return None,
        }
    }
    let resolved = crate::link_resolution::resolve_link(root, &names.join("/")).ok()?;
    let target = match (resolved, reason) {
        (LinkResolution::File { target }, WorkspaceFileOmissionReason::Symlink)
        | (LinkResolution::Directory { target }, WorkspaceFileOmissionReason::SymlinkToDirectory) => {
            target?
        }
        _ => return None,
    };
    // The contained reader spells the workspace root as `.` and the resolver
    // as an empty path; compare the names, not the spelling.
    let named = |component: &Component<'_>| !matches!(component, Component::CurDir);
    let contained = root.resolve_contained_path(path).ok()?;
    let same = contained
        .components()
        .filter(named)
        .eq(target.components().filter(named));
    same.then_some(target)
}

impl SymlinkRecord {
    fn omission(&self) -> WorkspaceFileOmission {
        WorkspaceFileOmission {
            link_target: self.link_target.clone(),
            path: self.path.clone(),
            reason: self.reason,
            bounded: None,
        }
    }
}

// A reserved component cannot be opened safely by its ordinary Win32 name.
// Report a known regular leaf precisely; a directory or an unknown type may
// conceal source below it.
#[cfg(any(windows, test))]
fn reserved_listing_omission(path: PathBuf, regular_leaf: bool) -> WorkspaceFileOmission {
    WorkspaceFileOmission {
        link_target: None,
        path,
        reason: if regular_leaf {
            WorkspaceFileOmissionReason::NotSupplied
        } else {
            WorkspaceFileOmissionReason::WalkError
        },
        bounded: None,
    }
}

#[cfg(any(windows, test))]
fn first_reserved_prefix(path: &Path) -> Option<PathBuf> {
    let mut prefix = PathBuf::new();
    for component in path.components() {
        prefix.push(component.as_os_str());
        if contained_read::windows_reserved_component(component.as_os_str()) {
            return Some(prefix);
        }
    }
    None
}

#[cfg(any(windows, test))]
fn reserved_omission_ignored(
    matcher: &BifrostIgnoreMatcher,
    omission: &WorkspaceFileOmission,
    known_directory: bool,
) -> bool {
    if !matches!(
        omission.reason,
        WorkspaceFileOmissionReason::NotSupplied | WorkspaceFileOmissionReason::WalkError
    ) {
        return false;
    }
    if first_reserved_prefix(&omission.path).as_deref() != Some(omission.path.as_path()) {
        return false;
    }
    if known_directory {
        matcher.is_ignored_directory_path(&omission.path)
    } else {
        matcher.is_ignored_path(&omission.path)
            && (omission.reason == WorkspaceFileOmissionReason::NotSupplied
                || matcher.is_ignored_directory_path(&omission.path))
    }
}

// Repeated observations can race: trust directory evidence only if every
// observation of this coordinate found a directory.
#[cfg(windows)]
fn record_reserved_directory(
    directories: &mut HashMap<PathBuf, bool>,
    omission: &WorkspaceFileOmission,
    is_directory: bool,
) {
    directories
        .entry(omission.path.clone())
        .and_modify(|known| *known &= is_directory)
        .or_insert(is_directory);
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReservedEntryKind {
    File,
    Directory,
    Unknown,
}

/// Enumerate each reserved prefix's parent once per Git listing. A regular
/// entry proves a leaf but not a candidate beneath that entry.
#[cfg(any(windows, test))]
fn git_reserved_listing_omission(
    rel: &Path,
    parents: &mut HashMap<PathBuf, HashMap<std::ffi::OsString, ReservedEntryKind>>,
    mut list_parent: impl FnMut(&Path) -> HashMap<std::ffi::OsString, ReservedEntryKind>,
) -> Option<(WorkspaceFileOmission, bool)> {
    let prefix = first_reserved_prefix(rel)?;
    let parent = prefix.parent()?;
    let kind = parents
        .entry(parent.to_path_buf())
        .or_insert_with(|| list_parent(parent))
        .get(prefix.file_name()?)
        .copied()
        .unwrap_or(ReservedEntryKind::Unknown);
    let regular_leaf = prefix == rel && kind == ReservedEntryKind::File;
    Some((
        reserved_listing_omission(prefix, regular_leaf),
        kind == ReservedEntryKind::Directory,
    ))
}

/// Retain only reserved entries from the held parent. A failed enumeration
/// cannot prove the kind of any name, even if it yielded entries first.
#[cfg(windows)]
fn git_reserved_parent_entries(
    checkout: &ContainedRoot,
    parent: &Path,
) -> HashMap<std::ffi::OsString, ReservedEntryKind> {
    let collect = || -> io::Result<_> {
        let mut reserved = HashMap::new();
        for entry in checkout.open_sub_dir(parent)?.read_dir_held()? {
            let entry = entry?;
            let name = entry.file_name();
            if !contained_read::windows_reserved_component(&name) {
                continue;
            }
            let kind = match entry.file_type() {
                Ok(ty) if ty.is_file() => ReservedEntryKind::File,
                Ok(ty) if ty.is_dir() => ReservedEntryKind::Directory,
                _ => ReservedEntryKind::Unknown,
            };
            reserved.insert(name, kind);
        }
        Ok(reserved)
    };
    collect().unwrap_or_default()
}

/// The workspace listing under `root` that one Git membership describes.
///
/// `active_paths` and `non_utf8_paths` are relative to `canonical_workdir`, as
/// [`crate::gitblob::working_tree_paths_with_non_utf8`] and
/// [`crate::gitblob::WorkingTreeIdentity::working_tree_paths`] return them.
/// Paths outside `canonical_root` and analyzer-owned paths are dropped, and
/// every symbolic link and non-regular entry is classified the same way the
/// walk classifies it.
///
/// `None` means Git names no file under the root: an ancestor repository's
/// ignore rules hide the whole selected subtree, so Git cannot represent the
/// workspace and the caller must walk it.
fn git_workspace_listing(
    root: &Path,
    owned_paths: &AnalyzerOwnedPaths,
    canonical_root: &Path,
    canonical_workdir: &Path,
    active_paths: impl IntoIterator<Item = String>,
    non_utf8_paths: impl IntoIterator<Item = PathBuf>,
) -> Option<WorkspaceFileListing> {
    let checkout = crate::contained_read::ContainedRoot::open(canonical_root).ok()?;
    let mut ancestor_links = std::collections::HashMap::<PathBuf, bool>::new();
    let mut files = BTreeSet::new();
    let mut symlinks = Vec::new();
    // Git named a path here that the listing omits (a link, including one
    // that leaves the workspace, or a non-regular entry). That is still Git
    // membership: the caller must not fall back to a walk, which does not
    // apply an enclosing repository's ignore rules.
    let mut git_named_omission = false;
    let mut omissions = Vec::new();
    #[cfg(windows)]
    let mut reserved_directories = HashMap::new();
    #[cfg(windows)]
    let mut reserved_parents = HashMap::new();
    for path in non_utf8_paths {
        let absolute = canonical_workdir.join(path);
        let Ok(rel) = absolute.strip_prefix(canonical_root) else {
            continue;
        };
        // The Windows display spelling can contain replacement characters.
        // Keep Git's omission even if it is the only path in the listing.
        #[cfg(windows)]
        {
            git_named_omission = true;
        }
        omissions.push(WorkspaceFileOmission {
            link_target: None,
            path: rel.to_path_buf(),
            reason: WorkspaceFileOmissionReason::NonUtf8GitPath,
            bounded: None,
        });
    }
    for rel in active_paths {
        let absolute = canonical_workdir.join(rel);
        let Ok(project_rel) = absolute.strip_prefix(canonical_root) else {
            continue;
        };
        if owned_paths.contains(&absolute) {
            continue;
        }
        #[cfg(windows)]
        if let Some((omission, is_directory)) =
            git_reserved_listing_omission(project_rel, &mut reserved_parents, |parent| {
                git_reserved_parent_entries(&checkout, parent)
            })
        {
            reserved_directories.insert(omission.path.clone(), is_directory);
            git_named_omission = true;
            omissions.push(omission);
            continue;
        }
        if let Ok(metadata) = absolute.symlink_metadata() {
            let mut target_inside = true;
            let mut parent = project_rel.parent();
            let mut ancestors = Vec::new();
            let mut linked = false;
            while let Some(directory) = parent.filter(|p| !p.as_os_str().is_empty()) {
                if let Some(value) = ancestor_links.get(directory) {
                    linked = *value;
                    break;
                }
                ancestors.push(directory.to_path_buf());
                parent = directory.parent();
            }
            for directory in ancestors.into_iter().rev() {
                linked |= checkout
                    .symlink_metadata(&directory)
                    .map_or(true, |metadata| metadata.file_type().is_symlink());
                ancestor_links.insert(directory, linked);
            }
            let reason = if metadata.file_type().is_symlink() || linked {
                let record = classify_symlink_with_owned(
                    canonical_root,
                    &absolute,
                    project_rel.to_path_buf(),
                    owned_paths,
                );
                let reason = record.reason;
                target_inside = record.admitted;
                symlinks.push(record);
                Some(reason)
            } else if !metadata.file_type().is_file() {
                Some(WorkspaceFileOmissionReason::NonRegular)
            } else {
                None
            };
            if let Some(reason) = reason {
                git_named_omission = true;
                omissions.push(WorkspaceFileOmission {
                    link_target: symlinks
                        .last()
                        .filter(|record| record.path == project_rel)
                        .and_then(|record| record.link_target.clone()),
                    path: project_rel.to_path_buf(),
                    reason,
                    bounded: None,
                });
                // Git lists every symlink so that it reaches this
                // classification. Only a link to a regular file inside the
                // workspace is read as a file. A link that resolves outside
                // the workspace is never read (`contained_read` refuses it). A
                // link to a directory, to a FIFO or device, or to nothing
                // readable has no content to analyze, and neither has a
                // non-regular entry.
                if reason != WorkspaceFileOmissionReason::Symlink || !target_inside {
                    continue;
                }
            }
        }
        files.insert(ProjectFile::new(
            root.to_path_buf(),
            project_rel.to_path_buf(),
        ));
    }
    #[cfg(windows)]
    {
        omissions.sort_unstable();
        omissions.dedup();
    }
    (!files.is_empty() || git_named_omission).then(|| WorkspaceFileListing {
        files,
        omissions,
        alias_dependencies: AliasDependencies::from_links(root, &symlinks),
        symlinks: SymlinkTargets::new(canonical_root.to_path_buf(), symlinks),
        #[cfg(windows)]
        reserved_directories,
        enumeration: WorkspaceEnumeration::Git,
        ignore_inputs: Err(ignore_inputs::unavailable(
            root,
            "identity scan has no ignore inputs",
        )),
        matcher: None,
    })
}

pub fn collect_workspace_files_with_omissions(root: &Path) -> io::Result<WorkspaceFileListing> {
    collect_workspace_files_with_retained_matcher(root, None, &AnalyzerOwnedPaths::new(root))
}

/// Fresh enumeration with the caller's configured source namespace.
pub fn collect_workspace_files_with_owned_paths(
    root: &Path,
    owned_paths: &AnalyzerOwnedPaths,
) -> io::Result<WorkspaceFileListing> {
    collect_workspace_files_with_retained_matcher(root, None, owned_paths)
}

fn collect_workspace_files_with_retained_matcher(
    root: &Path,
    retained: Option<&IgnoreRulesSnapshot>,
    owned_paths: &AnalyzerOwnedPaths,
) -> io::Result<WorkspaceFileListing> {
    let first = collect_workspace_files_once(root, retained, owned_paths)?;
    let Ok(before) = &first.ignore_inputs else {
        return Ok(first);
    };
    #[cfg(test)]
    let force_confirmation = FORCE_LISTING_CONFIRMATION.with(|force| force.replace(false));
    #[cfg(not(test))]
    let force_confirmation = false;
    if !before.needs_confirmation() && !force_confirmation {
        return Ok(first);
    }
    // Tests change an input between the two confirmation passes.
    #[cfg(test)]
    BEFORE_LISTING_CONFIRMATION.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
    // One confirmation, never a retry loop. Keep the second observation even
    // on disagreement so this request returns the freshest complete listing.
    let mut second = match collect_workspace_files_once(root, retained, owned_paths) {
        Ok(second) => second,
        Err(error) => {
            // A refused receipt may cost a re-list, but cannot fail setup (#13475).
            let mut first = first;
            first.ignore_inputs = Err(ignore_inputs::unavailable(
                root,
                format!("confirmation listing failed: {error}"),
            ));
            return Ok(first);
        }
    };
    if let Ok(after) = &second.ignore_inputs {
        let same_matcher = match (
            first
                .matcher
                .as_ref()
                .expect("one-pass listing captures its matcher"),
            second
                .matcher
                .as_ref()
                .expect("one-pass listing captures its matcher"),
        ) {
            (Ok(left), Ok(right)) => {
                left.root == right.root && left.rules_digest == right.rules_digest
            }
            (Err(error), _) | (_, Err(error)) => {
                // Retain the complete first error even if the second matcher
                // succeeds. A second matcher error also remains in its field.
                let error = error.clone();
                second.ignore_inputs = Err(ignore_inputs::unavailable(root, error.to_string()));
                second.matcher = Some(Err(error));
                return Ok(second);
            }
        };
        let same_listing = first.files == second.files
            && first.omissions.iter().collect::<BTreeSet<_>>()
                == second.omissions.iter().collect::<BTreeSet<_>>()
            && first.symlinks.canonical_root == second.symlinks.canonical_root
            && first.symlinks.links.iter().collect::<BTreeSet<_>>()
                == second.symlinks.links.iter().collect::<BTreeSet<_>>()
            && same_matcher;
        // The two walks' input identities (each from its own matcher, receipt
        // and enumeration) must be present and equal. Identity, not witness:
        // an environment that is ineligible for a witness (GIT_CONFIG_COUNT)
        // still confirms when both passes saw identical inputs. Either side
        // without an identity leaves the second listing unconfirmed.
        if !same_listing
            || !before.same_inputs(after)
            || !same_witness(first.identity_digest(), second.identity_digest())
        {
            second.ignore_inputs = Err(ignore_inputs::unavailable(
                root,
                "workspace listing or ignore input identities changed during confirmation",
            ));
        }
    }
    Ok(second)
}

fn collect_workspace_files_once(
    root: &Path,
    retained: Option<&IgnoreRulesSnapshot>,
    owned_paths: &AnalyzerOwnedPaths,
) -> io::Result<WorkspaceFileListing> {
    #[cfg(test)]
    if let Some(error) = FAIL_LISTING_COLLECTION.with(|failure| {
        let mut failure = failure.borrow_mut();
        match failure.as_mut() {
            Some((remaining, _)) if *remaining > 1 => {
                *remaining -= 1;
                None
            }
            Some(_) => failure.take().map(|(_, error)| error),
            None => None,
        }
    }) {
        return Err(io::Error::other(error));
    }
    let mut listing = collect_workspace_listing(root, owned_paths)?;
    // Include unreadable link paths in rule discovery; they can be the only
    // entry beneath a directory with a .bifrostignore. Apply this same captured
    // matcher to their OWN paths, never their targets (#12889).
    let mut matcher_files = listing.files.clone();
    matcher_files.extend(
        listing
            .symlinks
            .links
            .iter()
            .map(|link| ProjectFile::new(root, &link.path)),
    );
    #[cfg(windows)]
    matcher_files.extend(
        listing
            .omissions
            .iter()
            .filter(|omission| {
                first_reserved_prefix(&omission.path).as_deref() == Some(omission.path.as_path())
            })
            .map(|omission| ProjectFile::new(root, &omission.path)),
    );
    let directories = ignore_rule_directories(root, &matcher_files);
    let matcher = match retained.filter(|snapshot| {
        // A visited directory need not have contributed any previously listed
        // files. Its receipt can be unchanged while new files require rules
        // the old matcher never compiled, or its last listed file disappears.
        // Match fresh compilation's exact directory set and retry failures.
        snapshot
            .matcher
            .as_ref()
            .is_ok_and(|matcher| directories == matcher.directories)
            && snapshot.inputs_valid()
            && match (&snapshot.ignore_inputs, &listing.ignore_inputs) {
                // Newly discovered directories can add rule inputs even when
                // every previously sampled input is unchanged.
                (Ok(before), Ok(after)) => before.same_inputs(after),
                _ => false,
            }
    }) {
        Some(snapshot) => snapshot.matcher.clone(),
        None => capture_ignore_matcher(root, &matcher_files),
    };
    if let Ok(matcher) = &matcher {
        listing.omissions.retain(|omission| {
            #[cfg(windows)]
            if reserved_omission_ignored(
                matcher,
                omission,
                listing.reserved_directories.get(&omission.path) == Some(&true),
            ) {
                return false;
            }
            !matches!(
                omission.reason,
                WorkspaceFileOmissionReason::UnreadableSymlink
                    | WorkspaceFileOmissionReason::DanglingSymlink
            ) || !matcher.is_ignored_path(&omission.path)
        });
    }
    // Receipt refusal is a performance fallback. Preserve its full typed error
    // in ignore_inputs for callers; it is not a CLI stderr diagnostic.
    listing.matcher = Some(matcher);
    Ok(listing)
}

#[cfg(test)]
thread_local! {
    static AFTER_GIT_CONFIG_LIST: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    static AFTER_GIT_INPUT_REPOSITORY_DISCOVERY: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    static AFTER_GIT_LISTING_REPOSITORY_DISCOVERY: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    static AFTER_WALK_IGNORE_INPUT_SAMPLE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    static BEFORE_IGNORE_INPUT_CAPTURE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    static FAIL_LISTING_COLLECTION: std::cell::RefCell<Option<(usize, String)>> = const { std::cell::RefCell::new(None) };
    static FORCE_LISTING_CONFIRMATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static BEFORE_LISTING_CONFIRMATION: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    pub(crate) static BEFORE_IGNORE_MATCHER_PUBLICATION: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

/// Read rules against the directory whose handle admitted the enumeration.
fn held_gitignore(dir: &ContainedRoot, path: &Path) -> io::Result<Gitignore> {
    read_held_gitignore(dir, path, dir.root())
}

fn read_held_gitignore(
    dir: &ContainedRoot,
    path: &Path,
    rule_root: &Path,
) -> io::Result<Gitignore> {
    let mut builder = GitignoreBuilder::new(rule_root);
    // Git ignores symlinked or non-regular `.gitignore` / `info/exclude` files
    // rather than following them or aborting enumeration.
    match dir.symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return builder.build().map_err(io::Error::other);
        }
        Ok(_) => {}
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return builder.build().map_err(io::Error::other);
        }
        Err(error) => return Err(error),
    }
    match dir.read(path) {
        Ok(bytes) => {
            let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
            for raw_line in bytes.split(|byte| *byte == b'\n') {
                let raw_line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
                let Ok(line) = std::str::from_utf8(raw_line) else {
                    // Non-UTF-8 ignore lines cannot match admitted UTF-8 paths
                    // and must not abort construction.
                    continue;
                };
                builder
                    .add_line(Some(dir.root().join(path)), line)
                    .map_err(io::Error::other)?;
            }
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) || contained_read::NonRegularFile::is(&error) => {}
        Err(error) => return Err(error),
    }
    builder.build().map_err(io::Error::other)
}

fn held_ignore_matches(rules: &[Gitignore], path: &Path, directory: bool) -> bool {
    rules
        .iter()
        .rev()
        .find_map(|rule| match rule.matched(path, directory) {
            ignore::Match::Ignore(_) => Some(true),
            ignore::Match::Whitelist(_) => Some(false),
            ignore::Match::None => None,
        })
        .unwrap_or(false)
}

struct HeldGitDirs {
    git: ContainedRoot,
    common: Option<ContainedRoot>,
}

impl HeldGitDirs {
    fn exclude_dir(&self) -> &ContainedRoot {
        self.common.as_ref().unwrap_or(&self.git)
    }
}

fn parse_git_path_line(bytes: &[u8], label: &str) -> io::Result<PathBuf> {
    let line = bytes.split(|byte| *byte == b'\n').next().unwrap_or(bytes);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("empty {label}"),
        ));
    }
    Ok(gitblob::bytes_to_path(line))
}

fn parse_gitfile_target(bytes: &[u8]) -> io::Result<PathBuf> {
    let line = bytes.split(|byte| *byte == b'\n').next().unwrap_or(bytes);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let rest = line.strip_prefix(b"gitdir:").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid .git gitfile: missing `gitdir:` prefix",
        )
    })?;
    let trimmed = rest
        .iter()
        .position(|byte| !matches!(*byte, b' ' | b'\t'))
        .map(|start| &rest[start..])
        .unwrap_or_default();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid .git gitfile: empty gitdir target",
        ));
    }
    Ok(gitblob::bytes_to_path(trimmed))
}

fn is_non_symlink_regular_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file())
}

fn is_non_symlink_directory(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_dir())
}

fn is_valid_primary_gitdir_no_follow(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir.join("commondir")).is_err()
        && is_non_symlink_regular_file(&dir.join("HEAD"))
        && is_non_symlink_directory(&dir.join("objects"))
        && is_non_symlink_directory(&dir.join("refs"))
}

fn ensure_real_dir_no_symlinks(path: &Path) -> io::Result<()> {
    let mut current = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            std::path::Component::RootDir => current.push(component.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                return Err(contained_read::refuse(Path::new(".git")));
            }
            std::path::Component::Normal(segment) => {
                current.push(segment);
                if !is_non_symlink_directory(&current) {
                    return Err(contained_read::refuse(Path::new(".git")));
                }
            }
        }
    }
    if current.as_os_str().is_empty() || !is_non_symlink_directory(&current) {
        return Err(contained_read::refuse(Path::new(".git")));
    }
    Ok(())
}

fn resolve_real_dir_no_symlinks(base: &Path, target: &Path) -> io::Result<PathBuf> {
    let mut current = if target.is_absolute() {
        PathBuf::new()
    } else {
        ensure_real_dir_no_symlinks(base)?;
        base.to_path_buf()
    };
    for component in target.components() {
        match component {
            std::path::Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            std::path::Component::RootDir => current.push(component.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !current.pop() {
                    return Err(contained_read::refuse(Path::new(".git")));
                }
            }
            std::path::Component::Normal(segment) => {
                current.push(segment);
                if !is_non_symlink_directory(&current) {
                    return Err(contained_read::refuse(Path::new(".git")));
                }
            }
        }
    }
    ensure_real_dir_no_symlinks(&current)?;
    Ok(current)
}

fn resolve_real_file_no_symlinks(base: &Path, target: &Path) -> io::Result<PathBuf> {
    let parent = target
        .parent()
        .ok_or_else(|| contained_read::refuse(Path::new(".git")))?;
    let file_name = target
        .file_name()
        .ok_or_else(|| contained_read::refuse(Path::new(".git")))?;
    let resolved_parent = if parent.as_os_str().is_empty() {
        ensure_real_dir_no_symlinks(base)?;
        base.to_path_buf()
    } else {
        resolve_real_dir_no_symlinks(base, parent)?
    };
    let candidate = resolved_parent.join(file_name);
    if !is_non_symlink_regular_file(&candidate) {
        return Err(contained_read::refuse(Path::new(".git")));
    }
    Ok(candidate)
}

fn read_small_file_no_symlinks(path: &Path) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let file = crate::host_input::open_regular_file_without_symlinks(path)?;
    let mut raw = Vec::new();
    file.take(64 * 1024).read_to_end(&mut raw)?;
    Ok(raw)
}

fn read_submodule_core_worktree(config_bytes: &[u8]) -> Option<PathBuf> {
    // Parse a private copy so libgit2 never reads an unvalidated checkout path.
    let scratch = tempfile::tempdir().ok()?;
    let config_path = scratch.path().join("config");
    std::fs::write(&config_path, config_bytes).ok()?;
    let config = git2::Config::open(&config_path).ok()?;
    let value = config.get_path("core.worktree").ok()?;
    (!value.as_os_str().is_empty()).then_some(value)
}

/// Authenticate a regular `.git` gitfile pointer before opening any Git
/// metadata directory outside the checkout:
/// - Every traversed path component must be a real directory/file (no symlinks).
/// - Linked worktrees must prove a reciprocal `gitdir/gitdir -> <root>/.git`
///   backlink and a `gitdir/commondir` primary Git directory whose
///   `worktrees/<name>` directly equals `gitdir`.
/// - Initialized submodules must point to a valid primary Git directory whose
///   `config` carries a reciprocal `core.worktree` resolving back to `root`.
///
/// Any crafted or unverified pointer is refused.
fn authenticate_held_gitfile(root: &ContainedRoot) -> io::Result<HeldGitDirs> {
    let bytes = root.read(Path::new(".git"))?;
    let target = parse_gitfile_target(&bytes)?;
    let canonical_root = root.root();
    let dot_git = canonical_root.join(".git");
    let gitdir = resolve_real_dir_no_symlinks(canonical_root, &target)?;

    // Case 1: linked Git worktree (reciprocal `gitdir` backlink + `commondir`).
    if is_non_symlink_regular_file(&gitdir.join("HEAD"))
        && is_non_symlink_regular_file(&gitdir.join("gitdir"))
        && is_non_symlink_regular_file(&gitdir.join("commondir"))
    {
        let backlink_bytes = read_small_file_no_symlinks(&gitdir.join("gitdir"))
            .map_err(|_| contained_read::refuse(Path::new(".git")))?;
        let backlink_target = parse_git_path_line(&backlink_bytes, "git worktree backlink")
            .map_err(|_| contained_read::refuse(Path::new(".git")))?;
        let resolved_backlink = resolve_real_file_no_symlinks(&gitdir, &backlink_target)?;
        if resolved_backlink != dot_git {
            return Err(contained_read::refuse(Path::new(".git")));
        }

        let common_bytes = read_small_file_no_symlinks(&gitdir.join("commondir"))
            .map_err(|_| contained_read::refuse(Path::new(".git")))?;
        let common_target = parse_git_path_line(&common_bytes, "git commondir")
            .map_err(|_| contained_read::refuse(Path::new(".git")))?;
        let commondir = resolve_real_dir_no_symlinks(&gitdir, &common_target)?;
        if gitdir.parent() != Some(commondir.join("worktrees").as_path())
            || !is_valid_primary_gitdir_no_follow(&commondir)
        {
            return Err(contained_read::refuse(Path::new(".git")));
        }
        return Ok(HeldGitDirs {
            git: ContainedRoot::open(&gitdir)?,
            common: Some(ContainedRoot::open(&commondir)?),
        });
    }

    // Case 2: initialized Git submodule (valid primary gitdir + reciprocal
    // `core.worktree` pointing back to `canonical_root`).
    if is_valid_primary_gitdir_no_follow(&gitdir)
        && is_non_symlink_regular_file(&gitdir.join("config"))
    {
        let config_bytes = read_small_file_no_symlinks(&gitdir.join("config"))
            .map_err(|_| contained_read::refuse(Path::new(".git")))?;
        let Some(worktree) = read_submodule_core_worktree(&config_bytes) else {
            return Err(contained_read::refuse(Path::new(".git")));
        };
        let resolved_worktree = resolve_real_dir_no_symlinks(&gitdir, &worktree)?;
        if resolved_worktree != canonical_root {
            return Err(contained_read::refuse(Path::new(".git")));
        }
        return Ok(HeldGitDirs {
            git: ContainedRoot::open(&gitdir)?,
            common: None,
        });
    }

    Err(contained_read::refuse(Path::new(".git")))
}

fn held_git_dir(root: &ContainedRoot) -> io::Result<Option<HeldGitDirs>> {
    match root.probe_child_component(std::ffi::OsStr::new(".git")) {
        ChildComponentProbe::Absent => Ok(None),
        ChildComponentProbe::Directory(git) => Ok(Some(HeldGitDirs { git, common: None })),
        ChildComponentProbe::NonDirectory {
            is_regular: true,
            is_symlink: false,
        } => authenticate_held_gitfile(root).map(Some),
        ChildComponentProbe::Indeterminate(error) => Err(error),
        _ => Err(contained_read::refuse(Path::new(".git"))),
    }
}

fn held_index(git: &ContainedRoot) -> io::Result<HashSet<PathBuf>> {
    let bytes = match git.read(Path::new("index")) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(HashSet::new()),
        Err(error) => return Err(error),
    };
    // libgit2's index reader takes a filename. Give it a private copy of the
    // bytes acquired through the checkout instead of a checkout pathname.
    let scratch = tempfile::tempdir()?;
    let index_path = scratch.path().join("index");
    std::fs::write(&index_path, bytes)?;
    let index = git2::Index::open(&index_path).map_err(io::Error::other)?;
    Ok(index
        .iter()
        .map(|entry| gitblob::bytes_to_path(&entry.path))
        .collect())
}

fn held_git_inputs(root: &ContainedRoot) -> io::Result<(HashSet<PathBuf>, Vec<Gitignore>)> {
    match held_git_dir(root)? {
        Some(dirs) => Ok((
            held_index(&dirs.git)?,
            vec![read_held_gitignore(
                dirs.exclude_dir(),
                Path::new("info/exclude"),
                root.root(),
            )?],
        )),
        None => Ok((HashSet::new(), Vec::new())),
    }
}

fn collect_held_listing(
    root: &ContainedRoot,
    nested: &HashSet<DirectoryIdentity>,
    owned_paths: &AnalyzerOwnedPaths,
) -> io::Result<WorkspaceFileListing> {
    #[cfg(any(test, feature = "test-support"))]
    super::project_reads::count_project_io(super::project_reads::ProjectIo::Walk);
    let canonical_root = root.root().canonicalize()?.normalize();
    struct Frame {
        dir: ContainedRoot,
        entries: cap_std::fs::ReadDir,
        relative: PathBuf,
        git_ignored: bool,
    }
    impl Frame {
        fn open(dir: ContainedRoot, relative: PathBuf, git_ignored: bool) -> io::Result<Self> {
            let entries = dir.read_dir_held()?;
            Ok(Self {
                dir,
                entries,
                relative,
                git_ignored,
            })
        }
    }

    let (tracked, mut rules) = held_git_inputs(root)?;
    let tracked_dirs = tracked
        .iter()
        .flat_map(|path| path.ancestors().skip(1))
        .collect::<HashSet<_>>();
    rules.push(held_gitignore(root, Path::new(".gitignore"))?);
    let mut pending = vec![Frame::open(
        root.open_sub_dir(Path::new(""))?,
        PathBuf::new(),
        false,
    )?];
    let mut files = BTreeSet::new();
    let mut omissions = Vec::new();
    let mut rule_candidates = BTreeSet::new();
    let mut served_links = Vec::new();
    #[cfg(windows)]
    let mut reserved_directories = HashMap::new();
    while let Some(frame) = pending.last_mut() {
        let Some(entry) = frame.entries.next().transpose()? else {
            pending.pop();
            rules.pop();
            continue;
        };
        let name = entry.file_name();
        let rel = frame.relative.join(&name);
        if name == ".git" || owned_paths.contains(&root.root().join(&rel)) {
            continue;
        }
        #[cfg(windows)]
        if contained_read::windows_reserved_component(&name) {
            let ty = entry.file_type();
            let ignored = |is_dir| {
                frame.git_ignored || held_ignore_matches(&rules, &root.root().join(&rel), is_dir)
            };
            let ignored = match &ty {
                Ok(ty) => ignored(ty.is_dir()),
                Err(_) => ignored(false) && ignored(true),
            };
            if !ignored || tracked.contains(&rel) || tracked_dirs.contains(rel.as_path()) {
                let omission =
                    reserved_listing_omission(rel, ty.as_ref().is_ok_and(|ty| ty.is_file()));
                record_reserved_directory(
                    &mut reserved_directories,
                    &omission,
                    ty.as_ref().is_ok_and(|ty| ty.is_dir()),
                );
                omissions.push(omission);
            }
            continue;
        }
        let ty = entry.file_type()?;
        // An undecodable entry is recorded before the ignore check. The held
        // ignore rules skip non-UTF-8 lines, so a byte-valued exception such
        // as `!pkg\xff/` that re-includes this entry cannot be read, and an
        // ignore verdict for it is not trustworthy. Recording the row fails
        // closed.
        if name.to_str().is_none() {
            let reason = if ty.is_dir() {
                WorkspaceFileOmissionReason::NonUtf8Directory
            } else if ty.is_file() {
                WorkspaceFileOmissionReason::NonUtf8Name
            } else if ty.is_symlink() {
                match workspace_path_kind_for_root(root, &rel) {
                    WorkspacePathKind::File => WorkspaceFileOmissionReason::Symlink,
                    WorkspacePathKind::Directory => WorkspaceFileOmissionReason::SymlinkToDirectory,
                    WorkspacePathKind::Absent => WorkspaceFileOmissionReason::DanglingSymlink,
                    _ => WorkspaceFileOmissionReason::UnreadableSymlink,
                }
            } else {
                WorkspaceFileOmissionReason::NonRegular
            };
            omissions.push(WorkspaceFileOmission {
                link_target: if ty.is_symlink() {
                    checked_live_link_target(root, &rel, reason)
                } else {
                    None
                },
                path: rel,
                reason,
                bounded: None,
            });
            continue;
        }
        let git_ignored =
            frame.git_ignored || held_ignore_matches(&rules, &root.root().join(&rel), ty.is_dir());
        if git_ignored && !tracked.contains(&rel) && !tracked_dirs.contains(rel.as_path()) {
            continue;
        }
        if ty.is_dir() {
            let child = frame.dir.open_child_dir(&name)?;
            if nested.contains(&child.directory_identity()) {
                continue;
            }
            rules.push(held_gitignore(&child, Path::new(".gitignore"))?);
            rule_candidates.insert(ProjectFile::new(
                root.root(),
                rel.join(BIFROST_IGNORE_FILE_NAME),
            ));
            pending.push(Frame::open(child, rel, git_ignored)?);
        } else if ty.is_file() {
            files.insert(ProjectFile::new(root.root(), rel));
        } else {
            let reason = if ty.is_symlink() {
                match workspace_path_kind_for_root(root, &rel) {
                    WorkspacePathKind::File if tracked.contains(&rel) => {
                        served_links.push(classify_symlink_with_owned(
                            &canonical_root,
                            &canonical_root.join(&rel),
                            rel.clone(),
                            owned_paths,
                        ));
                        files.insert(ProjectFile::new(root.root(), rel));
                        continue;
                    }
                    WorkspacePathKind::File => WorkspaceFileOmissionReason::Symlink,
                    WorkspacePathKind::Directory => WorkspaceFileOmissionReason::SymlinkToDirectory,
                    WorkspacePathKind::Absent => WorkspaceFileOmissionReason::DanglingSymlink,
                    _ => WorkspaceFileOmissionReason::UnreadableSymlink,
                }
            } else {
                WorkspaceFileOmissionReason::NonRegular
            };
            omissions.push(WorkspaceFileOmission {
                link_target: if ty.is_symlink() {
                    checked_live_link_target(root, &rel, reason)
                } else {
                    None
                },
                path: rel,
                reason,
                bounded: None,
            });
        }
    }
    rule_candidates.extend(files.iter().cloned());
    #[cfg(windows)]
    rule_candidates.extend(
        omissions
            .iter()
            .filter(|omission| {
                first_reserved_prefix(&omission.path).as_deref() == Some(omission.path.as_path())
            })
            .map(|omission| ProjectFile::new(root.root(), &omission.path)),
    );
    let matcher = BifrostIgnoreMatcher::build_held(root, &rule_candidates)
        .map(Arc::new)
        .map_err(|cause| {
            IgnoreObservationError::new(root.root(), IgnoreObservationOperation::Matcher, cause)
        });
    #[cfg(windows)]
    if let Ok(matcher) = &matcher {
        omissions.retain(|omission| {
            !reserved_omission_ignored(
                matcher,
                omission,
                reserved_directories.get(&omission.path) == Some(&true),
            )
        });
    }
    omissions.sort_unstable();
    Ok(WorkspaceFileListing {
        files,
        omissions,
        alias_dependencies: AliasDependencies::from_links(root.root(), &served_links),
        symlinks: SymlinkTargets::default(),
        #[cfg(windows)]
        reserved_directories,
        enumeration: WorkspaceEnumeration::Walk,
        ignore_inputs: Err(ignore_inputs::unavailable(
            root.root(),
            "held listing inputs require reacquisition",
        )),
        matcher: Some(matcher),
    })
}

fn collect_workspace_listing(
    root: &Path,
    owned_paths: &AnalyzerOwnedPaths,
) -> io::Result<WorkspaceFileListing> {
    // Before Git reads any rules, or WalkBuilder constructs its ignore layers.
    let started = SystemTime::now();
    #[cfg(any(test, feature = "test-support"))]
    super::project_reads::count_project_io(super::project_reads::ProjectIo::Walk);
    #[cfg(any(test, feature = "test-support"))]
    super::project_reads::count_workspace_walk(root);
    let _scope = crate::profiling::scope("project::collect_workspace_files");
    let mut fallback_inputs = None;
    if let Some(repo) = crate::gitblob::discover(root) {
        #[cfg(test)]
        AFTER_GIT_LISTING_REPOSITORY_DISCOVERY.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
        let workdir = repo
            .workdir()
            .ok_or_else(|| io::Error::other("repository has no working directory"))?;
        let canonical_root = root.canonicalize()?.normalize();
        let canonical_workdir = workdir.canonicalize()?.normalize();
        // An ancestor repository can own this root. The `strip_prefix` filter
        // in `git_workspace_listing` already discards everything outside it,
        // so scoping the enumeration to the subtree yields the same listing at
        // a cost proportional to the workspace instead of the ancestor
        // repository.
        // Capture fixed inputs before native Git status applies them. Path-only
        // Git enumerations do not need this receipt or its config subprocesses.
        let pre_inputs = ignore_inputs::git_pre_inputs(root);
        #[cfg(test)]
        AFTER_WALK_IGNORE_INPUT_SAMPLE.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
        let scan = crate::gitblob::working_tree_listing_with_inputs(
            &repo,
            crate::gitblob::subtree_pathspec(&canonical_workdir, &canonical_root).as_deref(),
            Some(owned_paths),
            // The receipt's effective configuration already names the filter
            // drivers status must neutralize; do not scan it twice.
            pre_inputs.as_ref().ok(),
        )
        .map_err(io::Error::other)?;
        #[cfg(test)]
        BEFORE_IGNORE_INPUT_CAPTURE.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
        if let Some(listing) = git_workspace_listing(
            root,
            owned_paths,
            &canonical_root,
            &canonical_workdir,
            scan.paths,
            scan.non_utf8,
        ) {
            let mut listing = listing;
            listing.ignore_inputs = ignore_inputs::git_receipt(
                root,
                pre_inputs.map(|pre_inputs| pre_inputs.inputs),
                scan.directories,
                started,
                scan.index_receipt
                    .and_then(|index| index.for_repository(&repo)),
            );
            return Ok(listing);
        }
        // The empty Git result selected this Walk fallback. Its index and
        // Git inputs still determine whether that choice remains valid.
        fallback_inputs = Some(ignore_inputs::git_listing_inputs(
            root,
            pre_inputs.map(|pre_inputs| pre_inputs.inputs),
            scan.directories,
            scan.index_receipt
                .and_then(|index| index.for_repository(&repo)),
        ));
        // An ancestor repository can discover this root while its ignore rules
        // hide the complete subtree. In that case, Git cannot represent the
        // explicitly selected workspace. Walk the selected root instead.
    }

    let initial_inputs = fallback_inputs
        .unwrap_or_else(|| Ok(ignore_inputs::IgnoreInputs::default()))
        .and_then(|mut inputs| {
            ignore_inputs::walk_globals(root, &mut inputs)?;
            Ok(inputs)
        });
    #[cfg(test)]
    AFTER_WALK_IGNORE_INPUT_SAMPLE.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
    let walk_inputs = Arc::new(Mutex::new(initial_inputs));
    let canonical_root = root.canonicalize()?.normalize();
    let traversal =
        WorkspaceEnumeration::Walk.candidate_walk(root, owned_paths.clone(), |_| true)?;
    // The shared traversal prunes analyzer-owned paths and .git, while keeping
    // the fallback's selected-root ignore boundary. Parallelism is unchanged.
    let walker = traversal.builder.build_parallel();

    // Each visitor thread streams its entries over the channel; a dedicated
    // collector thread merges them into the ordered `BTreeSet` concurrently with
    // the walk. We pay the ordering cost once, on the receiver side, instead of
    // contending a shared sorted set across every walker thread -- and draining
    // as we go keeps the peak memory to roughly one copy rather than buffering
    // the whole channel before building the set. The first walk error wins and
    // is surfaced after the traversal completes.
    enum Walked {
        File(ProjectFile),
        Omission(WorkspaceFileOmission),
        #[cfg(windows)]
        Reserved(WorkspaceFileOmission, bool),
        Symlink(SymlinkRecord),
    }
    let (tx, rx) = std::sync::mpsc::channel::<Walked>();
    let collector_root = canonical_root.clone();
    let collector = std::thread::spawn(move || {
        let mut files = BTreeSet::new();
        let mut omissions = Vec::new();
        let mut links = Vec::new();
        #[cfg(windows)]
        let mut reserved_directories = HashMap::new();
        for item in rx {
            match item {
                Walked::File(file) => {
                    files.insert(file);
                }
                Walked::Omission(omission) => omissions.push(omission),
                #[cfg(windows)]
                Walked::Reserved(omission, is_directory) => {
                    record_reserved_directory(&mut reserved_directories, &omission, is_directory);
                    omissions.push(omission);
                }
                Walked::Symlink(record) => {
                    omissions.push(record.omission());
                    links.push(record);
                }
            }
        }
        WorkspaceFileListing {
            files,
            omissions,
            // The parallel walk does not serve symlinks as files.
            alias_dependencies: AliasDependencies::default(),
            symlinks: SymlinkTargets::new(collector_root.clone(), links),
            #[cfg(windows)]
            reserved_directories,
            enumeration: WorkspaceEnumeration::Walk,
            ignore_inputs: Err(ignore_inputs::unavailable(
                &collector_root,
                "walk inputs not captured yet",
            )),
            matcher: None,
        }
    });
    let first_error: Arc<Mutex<Option<io::Error>>> = Arc::new(Mutex::new(None));
    walker.run(|| {
        let tx = tx.clone();
        let canonical_root = canonical_root.clone();
        let first_error = Arc::clone(&first_error);
        let walk_inputs = Arc::clone(&walk_inputs);
        Box::new(move |result| {
            let entry = match result {
                Ok(entry) => entry,
                Err(err) => {
                    let mut source = &err;
                    let path = loop {
                        match source {
                            ignore::Error::WithPath { path, .. } => break path.as_path(),
                            ignore::Error::Loop { child, .. } => break child.as_path(),
                            ignore::Error::WithLineNumber { err, .. }
                            | ignore::Error::WithDepth { err, .. } => source = err,
                            _ => break root,
                        }
                    };
                    let path = path.strip_prefix(root).unwrap_or_else(|_| Path::new(""));
                    #[cfg(windows)]
                    if let Some(prefix) = first_reserved_prefix(path) {
                        let _ = tx.send(Walked::Reserved(
                            reserved_listing_omission(prefix, false),
                            false,
                        ));
                        return WalkState::Continue;
                    }
                    let _ = tx.send(Walked::Omission(WorkspaceFileOmission {
                        link_target: None,
                        path: path.to_path_buf(),
                        reason: WorkspaceFileOmissionReason::WalkError,
                        bounded: None,
                    }));
                    let mut slot = first_error.lock().expect("walk error lock poisoned");
                    if slot.is_none() {
                        *slot = Some(io::Error::other(err.to_string()));
                    }
                    // Keep walking the rest of the tree; the captured error is
                    // returned to the caller once the traversal finishes.
                    return WalkState::Continue;
                }
            };
            #[cfg(windows)]
            if entry.path() != root && contained_read::windows_reserved_component(entry.file_name())
            {
                let rel = entry
                    .path()
                    .strip_prefix(root)
                    .expect("walker returned a path outside the project root");
                let _ = tx.send(Walked::Reserved(
                    reserved_listing_omission(
                        rel.to_path_buf(),
                        entry.file_type().is_some_and(|ty| ty.is_file()),
                    ),
                    entry.file_type().is_some_and(|ty| ty.is_dir()),
                ));
                return WalkState::Skip;
            }
            if entry.file_type().is_some_and(|kind| kind.is_dir()) {
                let mut slot = walk_inputs.lock().expect("walk input lock poisoned");
                if let Ok(inputs) = slot.as_mut() {
                    let captured = (|| {
                        if entry.path() != root && entry.path().join(".git").exists() {
                            return Err(io::Error::other("nested repository in fallback walk"));
                        }
                        inputs.record(entry.path().join(".gitignore"))?;
                        inputs.record(entry.path().join(".bifrostignore"))
                    })();
                    if let Err(error) = captured {
                        *slot = Err(error);
                    }
                }
            }
            if entry
                .file_type()
                .is_some_and(|file_type| file_type.is_file())
            {
                let rel = entry
                    .path()
                    .strip_prefix(root)
                    .expect("walker returned a path outside the project root");
                // Receiver is dropped only after the walk returns, so a send
                // failure is impossible here; ignore the result to stay panic-free.
                let _ = tx.send(Walked::File(ProjectFile::new(
                    root.to_path_buf(),
                    rel.to_path_buf(),
                )));
                if rel.file_name().is_some_and(|name| name.to_str().is_none()) {
                    let _ = tx.send(Walked::Omission(WorkspaceFileOmission {
                        link_target: None,
                        path: rel.to_path_buf(),
                        reason: WorkspaceFileOmissionReason::NonUtf8Name,
                        bounded: None,
                    }));
                }
            } else if let Some(file_type) = entry.file_type()
                && !file_type.is_dir()
            {
                let rel = entry
                    .path()
                    .strip_prefix(root)
                    .expect("walker returned a path outside the project root");
                let _ = tx.send(if file_type.is_symlink() {
                    Walked::Symlink(classify_symlink_with_owned(
                        &canonical_root,
                        entry.path(),
                        rel.to_path_buf(),
                        owned_paths,
                    ))
                } else {
                    Walked::Omission(WorkspaceFileOmission {
                        link_target: None,
                        path: rel.to_path_buf(),
                        reason: WorkspaceFileOmissionReason::NonRegular,
                        bounded: None,
                    })
                });
            }
            WalkState::Continue
        })
    });
    // Drop our retained sender so the collector's iterator terminates once every
    // walker thread's clone has also been dropped.
    drop(tx);

    let mut listing = collector.join().expect("file-collector thread panicked");
    traversal.check()?;
    #[cfg(test)]
    BEFORE_IGNORE_INPUT_CAPTURE.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
    listing.ignore_inputs = Arc::try_unwrap(walk_inputs)
        .expect("walk visitors finished")
        .into_inner()
        .expect("walk input lock poisoned")
        .and_then(|inputs| inputs.finish(started))
        .map_err(|error| ignore_inputs::InputReceiptUnavailable::new(root, error));

    if let Some(error) = first_error.lock().expect("walk error lock poisoned").take() {
        return Err(io::Error::other(PartialWorkspaceListing {
            files: listing.files,
            error,
        }));
    }
    Ok(listing)
}

/// The error of a workspace walk that failed under part of the tree, carrying
/// the files the rest of the walk enumerated. A caller that can report an
/// incomplete answer recovers them with [`PartialWorkspaceListing::files_of`];
/// every other caller sees an ordinary listing error.
#[derive(Debug)]
pub struct PartialWorkspaceListing {
    pub files: BTreeSet<ProjectFile>,
    pub error: io::Error,
}

impl PartialWorkspaceListing {
    pub fn files_of(err: &io::Error) -> Option<&BTreeSet<ProjectFile>> {
        err.get_ref()?
            .downcast_ref::<Self>()
            .map(|partial| &partial.files)
    }
}

impl std::fmt::Display for PartialWorkspaceListing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for PartialWorkspaceListing {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

fn detect_languages(root: &Path) -> io::Result<BTreeSet<Language>> {
    Ok(detect_languages_in_files(&collect_workspace_files(root)?))
}

fn detect_languages_in_files(files: &BTreeSet<ProjectFile>) -> BTreeSet<Language> {
    let mut languages = BTreeSet::new();
    for file in files {
        let language = workspace_language_for_file(file);
        if language != Language::None {
            languages.insert(language);
        }
    }
    languages
}

/// Cargo auto-discovery directories whose immediate children can own main.rs.
pub const RUST_TARGET_LAYOUT_DIRECTORIES: [&str; 4] = ["tests", "examples", "benches", "src/bin"];

/// Whether a workspace path has one of Cargo's directory-target layouts.
pub fn is_rust_target_layout_main(path: &Path) -> bool {
    path.file_name().is_some_and(|name| name == "main.rs")
        && path.parent().and_then(Path::parent).is_some_and(|parent| {
            RUST_TARGET_LAYOUT_DIRECTORIES
                .iter()
                .any(|kind| parent.ends_with(kind))
        })
}

/// Hold the process-wide lock through restoration so guarded tests also run
/// safely together under the in-process test runner. Never invoke git config
/// --global; restore these variables before removing the temporary home.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct IgnoreTestEnvironment {
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    _lock: std::sync::MutexGuard<'static, ()>,
}
#[cfg(any(test, feature = "test-support"))]
impl IgnoreTestEnvironment {
    pub fn new(home: &Path) -> Self {
        static IGNORE_ENV_LOCK: Mutex<()> = Mutex::new(());
        let lock = IGNORE_ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::fs::create_dir_all(home.join("xdg/git")).unwrap();
        let mut saved = Vec::new();
        let mut environment = vec![
            ("HOME", home.to_path_buf()),
            ("XDG_CONFIG_HOME", home.join("xdg")),
            ("GIT_CONFIG_GLOBAL", home.join(".gitconfig")),
            ("GIT_CONFIG_SYSTEM", home.join("system-config")),
            ("GIT_CONFIG_NOSYSTEM", PathBuf::from("0")),
        ];
        // The ignore crate resolves global ignores through std::env::home_dir,
        // which reads USERPROFILE on Windows rather than HOME.
        if cfg!(windows) {
            environment.push(("USERPROFILE", home.to_path_buf()));
        }
        for (name, value) in environment {
            saved.push((name, std::env::var_os(name)));
            unsafe {
                std::env::set_var(name, value);
            }
        }
        Self { saved, _lock: lock }
    }
}
#[cfg(any(test, feature = "test-support"))]
impl Drop for IgnoreTestEnvironment {
    fn drop(&mut self) {
        for (name, value) in &self.saved {
            unsafe {
                match value {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }
    }
}

/// Re-run the calling test in a child process whose temporary root is a
/// symlink, reproducing macOS's `/var` -> `/private/var` TMPDIR.
///
/// Product project roots are canonical, but `tempfile` keeps the raw `TMPDIR`
/// spelling. A fixture that compares its raw temp path with a project root
/// passes on Linux, where `/tmp` is not a symlink, and fails on macOS
/// (#14279). The parent process creates a real temp root and a symlink to it,
/// then runs `test_name` again with `TMPDIR` pointing at the symlink.
///
/// Returns `true` in the process that must run the test body. Non-Unix
/// systems run the body directly.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn rerun_test_with_symlinked_tempdir(test_name: &str, child_env: &str) -> bool {
    #[cfg(not(unix))]
    {
        let _ = (test_name, child_env);
        true
    }
    #[cfg(unix)]
    {
        if std::env::var_os(child_env).is_some() {
            return true;
        }
        let temp = tempfile::tempdir().unwrap();
        let real_tmp = temp.path().join("real-tmp");
        std::fs::create_dir(&real_tmp).unwrap();
        let linked_tmp = temp.path().join("linked-tmp");
        std::os::unix::fs::symlink(&real_tmp, &linked_tmp).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test_name, "--nocapture"])
            .env(child_env, "1")
            .env("TMPDIR", &linked_tmp)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{test_name} under a symlinked TMPDIR failed\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }
}

/// Open a path with the access a timestamp-only handle needs.
///
/// Unix lets the owner set timestamps through a read-only handle; Windows
/// needs FILE_WRITE_ATTRIBUTES (with FILE_FLAG_BACKUP_SEMANTICS for
/// directories). Opening for write would fail on read-only files such as git
/// loose objects (#13358).
#[cfg(any(test, feature = "test-support"))]
fn open_for_timestamp(path: &Path) -> std::fs::File {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.access_mode(0x100).custom_flags(0x02000000);
    }
    options.open(path).unwrap()
}

/// Establish old ignore-input timestamps inside an owned temporary parent.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn age_ignore_test_inputs(root: &Path) {
    // Callers own root's temporary parent and every child below it.
    let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
    let mut pending = vec![root.parent().unwrap().to_path_buf()];
    while let Some(path) = pending.pop() {
        for entry in std::fs::read_dir(&path).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file() && entry.metadata().unwrap().modified().unwrap() != old {
                open_for_timestamp(&entry.path()).set_modified(old).unwrap();
            }
        }
        if std::fs::metadata(&path).unwrap().modified().unwrap() != old {
            open_for_timestamp(&path).set_modified(old).unwrap();
        }
    }
    // Unix ctime cannot be backdated; establish a quiet capture window.
    std::thread::sleep(std::time::Duration::from_millis(2100));
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn construction_alias_map_is_released_with_seed() {
        use super::*;
        use std::os::unix::fs::symlink;

        /// The retained bytes of the unconsumed seed's aliases; a consumed or
        /// invalidated seed retains none.
        fn seed_alias_bytes(project: &FilesystemProject) -> usize {
            project
                .initial_listing
                .lock()
                .unwrap()
                .listing
                .as_ref()
                .map_or(AliasDependencies::default().retained_bytes(), |seed| {
                    seed.aliases().retained_bytes()
                })
        }

        fn project_with_tracked_alias(root: &Path) -> FilesystemProject {
            std::fs::create_dir_all(root.join("dir")).unwrap();
            std::fs::write(root.join("dir/target.py"), "target").unwrap();
            symlink("dir/target.py", root.join("alias.py")).unwrap();
            let repo = git2::Repository::init(root).unwrap();
            let mut index = repo.index().unwrap();
            index.add_path(Path::new("alias.py")).unwrap();
            index.add_path(Path::new("dir/target.py")).unwrap();
            index.write().unwrap();
            FilesystemProject::new(root).unwrap()
        }

        let consumed_root = tempfile::tempdir().unwrap();
        let consumed = project_with_tracked_alias(consumed_root.path());
        {
            assert!(seed_alias_bytes(&consumed) > AliasDependencies::default().retained_bytes());
        }
        let listing = consumed.all_files_with_omissions().unwrap();
        assert_eq!(
            seed_alias_bytes(&consumed),
            AliasDependencies::default().retained_bytes()
        );
        assert!(listing.aliases().retained_bytes() > AliasDependencies::default().retained_bytes());

        let invalidated_root = tempfile::tempdir().unwrap();
        let invalidated = project_with_tracked_alias(invalidated_root.path());
        assert!(seed_alias_bytes(&invalidated) > AliasDependencies::default().retained_bytes());
        invalidated.invalidate_cached_file_listing();
        assert_eq!(
            seed_alias_bytes(&invalidated),
            AliasDependencies::default().retained_bytes()
        );
    }

    #[cfg(unix)]
    #[test]
    fn served_alias_dependency_matrix() {
        use super::*;
        use std::os::unix::fs::symlink;

        for route in ["git", "held", "fallback"] {
            for case in [
                "edit",
                "delete",
                "retarget",
                "direct_retarget",
                "alias_parent_swap",
                "held_symlink_anchor",
                "link_delete",
                "ancestor",
                "ignored",
                "case",
                "ignored_case",
                "unrelated",
            ] {
                if case == "ignored_case" && route != "held" {
                    continue;
                }
                // The held route cannot resolve a directory below its unowned common
                // root (#18667); that refusal happens without any links.
                if case == "alias_parent_swap" && route == "held" {
                    continue;
                }
                // The held route cannot resolve a case-variant watcher update
                // below its unowned common root (#18667): only a
                // case-insensitive filesystem reaches this branch, and the
                // event spelling is absent from the fresh listing, so
                // resolution starts at that root. `ignored_case` keeps the
                // route covered through an owned common root.
                if case == "case" && route == "held" {
                    continue;
                }
                if case == "held_symlink_anchor" && route != "held" {
                    continue;
                }
                if route == "fallback" && case == "direct_retarget" {
                    continue;
                }
                let temp = tempfile::tempdir().unwrap();
                let top = temp.path().canonicalize().unwrap();
                let real_anchor = top.join("real-anchor");
                std::fs::create_dir(&real_anchor).unwrap();
                let root = if case == "held_symlink_anchor" {
                    symlink(&real_anchor, top.join("linked-anchor")).unwrap();
                    top.join("linked-anchor")
                } else {
                    top.join("first")
                };
                if case != "held_symlink_anchor" {
                    std::fs::create_dir(&root).unwrap();
                }
                std::fs::create_dir(root.join("dir")).unwrap();
                std::fs::write(root.join("dir/target.py"), "before").unwrap();
                std::fs::write(root.join("other.py"), "other").unwrap();
                if matches!(case, "case" | "ignored_case") && !root.join("dir/TARGET.py").exists() {
                    continue;
                }
                if matches!(case, "ignored" | "ignored_case") {
                    std::fs::write(root.join(".gitignore"), "dir/target.py\n").unwrap();
                }
                if case == "alias_parent_swap" {
                    std::fs::create_dir(root.join("links")).unwrap();
                    symlink("../dir/target.py", root.join("links/alias.py")).unwrap();
                } else if matches!(case, "retarget" | "link_delete") {
                    symlink("dir/target.py", root.join("bridge.py")).unwrap();
                    symlink("bridge.py", root.join("alias.py")).unwrap();
                } else {
                    symlink("dir/target.py", root.join("alias.py")).unwrap();
                }
                if route != "fallback" {
                    let repo = git2::Repository::init(&root).unwrap();
                    let mut index = repo.index().unwrap();
                    index
                        .add_path(Path::new(if case == "alias_parent_swap" {
                            "links/alias.py"
                        } else {
                            "alias.py"
                        }))
                        .unwrap();
                    if matches!(case, "retarget" | "link_delete") {
                        index.add_path(Path::new("bridge.py")).unwrap();
                    }
                    if !matches!(case, "ignored" | "ignored_case") {
                        index.add_path(Path::new("dir/target.py")).unwrap();
                    }
                    index.add_path(Path::new("other.py")).unwrap();
                    index.write().unwrap();
                }
                let project: Box<dyn Project> = if route == "held" {
                    if case == "held_symlink_anchor" {
                        Box::new(MultiRootProject::new([root.clone()]).unwrap())
                    } else {
                        let other = if matches!(case, "ignored" | "ignored_case") {
                            // #18667: sibling roots refuse ignored-file updates at
                            // their unowned common root.
                            top.clone()
                        } else {
                            let other = top.join("second");
                            std::fs::create_dir(&other).unwrap();
                            other
                        };
                        Box::new(MultiRootProject::new([root.clone(), other]).unwrap())
                    }
                } else {
                    Box::new(FilesystemProject::new(&root).unwrap())
                };
                let previous = project.all_files_with_omissions().unwrap();
                let alias = ProjectFile::new(
                    project.root(),
                    root.join(if case == "alias_parent_swap" {
                        "links/alias.py"
                    } else {
                        "alias.py"
                    })
                    .strip_prefix(project.root())
                    .unwrap(),
                );
                assert_eq!(
                    previous.files().contains(&alias),
                    route != "fallback",
                    "{route}/{case}"
                );
                let changed_path = match case {
                    "delete" => {
                        std::fs::remove_file(root.join("dir/target.py")).unwrap();
                        "dir/target.py"
                    }
                    "retarget" => {
                        std::fs::remove_file(root.join("bridge.py")).unwrap();
                        symlink("other.py", root.join("bridge.py")).unwrap();
                        "bridge.py"
                    }
                    "direct_retarget" => {
                        std::fs::remove_file(root.join("alias.py")).unwrap();
                        symlink("other.py", root.join("alias.py")).unwrap();
                        "alias.py"
                    }
                    "alias_parent_swap" => {
                        std::fs::remove_file(root.join("links/alias.py")).unwrap();
                        std::fs::remove_dir(root.join("links")).unwrap();
                        std::fs::create_dir(root.join("links")).unwrap();
                        symlink("../other.py", root.join("links/alias.py")).unwrap();
                        "links"
                    }
                    "link_delete" => {
                        std::fs::remove_file(root.join("bridge.py")).unwrap();
                        "bridge.py"
                    }
                    "ancestor" => {
                        std::fs::rename(root.join("dir"), root.join("old-dir")).unwrap();
                        std::fs::write(root.join("dir"), "replacement").unwrap();
                        "dir"
                    }
                    "unrelated" => {
                        std::fs::remove_file(root.join("other.py")).unwrap();
                        "other.py"
                    }
                    "case" => {
                        std::fs::write(root.join("dir/TARGET.py"), "after").unwrap();
                        "dir/TARGET.py"
                    }
                    "ignored_case" => "dir/TARGET.py",
                    _ => {
                        std::fs::write(root.join("dir/target.py"), "after").unwrap();
                        "dir/target.py"
                    }
                };
                let event = root.join(changed_path);
                let changed = BTreeSet::from([ProjectFile::new(
                    project.root(),
                    event.strip_prefix(project.root()).unwrap(),
                )]);
                project.invalidate_cached_file_listing();
                let mut fresh = project.all_files_with_ignore_observation().unwrap();
                let resolved = resolve_observed_update_paths_with_refresh(
                    project.as_ref(),
                    &changed,
                    &previous,
                    &mut fresh,
                    &|_| false,
                )
                .unwrap_or_else(|error| panic!("{route}/{case}: {error:?}"));
                // #18691: change this known-limitation expectation when
                // ignored, case-variant watcher events expand the tracked alias.
                assert_eq!(
                    resolved.contains(&alias),
                    route != "fallback" && case != "unrelated" && case != "ignored_case",
                    "{route}/{case}: {resolved:?}"
                );
                if case == "direct_retarget" {
                    // Membership stayed fixed, but the next generation's
                    // dependency must follow the new target only.
                    let next = fresh.listing.clone();
                    for (path, expected) in [("other.py", true), ("dir/target.py", false)] {
                        std::fs::write(root.join(path), "changed").unwrap();
                        let event = root.join(path);
                        let changed = BTreeSet::from([ProjectFile::new(
                            project.root(),
                            event.strip_prefix(project.root()).unwrap(),
                        )]);
                        let mut observed = project.all_files_with_ignore_observation().unwrap();
                        let resolved = resolve_observed_update_paths_with_refresh(
                            project.as_ref(),
                            &changed,
                            &next,
                            &mut observed,
                            &|_| false,
                        )
                        .unwrap();
                        assert_eq!(
                            resolved.contains(&alias),
                            expected,
                            "{route}/{path}: {resolved:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn exact_absence_window_expires_without_changing_live_probe_semantics() {
        use super::{
            ExactAbsenceAuthority, FileSetProject, FilesystemProject, Project, ProjectPathAbsence,
        };
        use std::path::Path;

        let root = tempfile::tempdir().unwrap();
        let ordinary = FilesystemProject::new(root.path()).unwrap();
        assert!(ordinary.exact_absence_authority().is_none());
        let files = FileSetProject::new(root.path(), Vec::<std::path::PathBuf>::new());
        assert!(files.exact_absence_authority().is_none());

        let (project, guard) = ordinary.with_exact_absence_window();
        let authority = project.exact_absence_authority().unwrap();
        let retained = project.exact_absence_authority().unwrap();
        assert!(authority.same_window(&retained));
        assert!(!authority.same_window(&ExactAbsenceAuthority::immutable()));
        let missing = Path::new("missing");
        assert_eq!(
            project.probe_exact_path_absence(missing),
            ProjectPathAbsence::ProvenAbsent
        );
        std::fs::write(root.path().join(missing), "new").unwrap();
        assert_eq!(
            project.probe_exact_path_absence(missing),
            ProjectPathAbsence::PresentOrUnproven
        );
        drop(guard);
        assert!(!retained.is_live());
        assert!(project.exact_absence_authority().is_none());
        let (next, _next_guard) = ExactAbsenceAuthority::scoped();
        assert!(!retained.same_window(&next));
    }

    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn reserved_omission_ignore_uses_actual_directory_semantics() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let matcher = BifrostIgnoreMatcher::build_with(root, &BTreeSet::new(), |_| {
            Ok(Some("/NUL\n!/NUL/\n/NUL/__bifrost_child__\n".to_owned()))
        })
        .unwrap();
        let omission = WorkspaceFileOmission {
            link_target: None,
            path: PathBuf::from("NUL"),
            reason: WorkspaceFileOmissionReason::WalkError,
            bounded: None,
        };
        assert!(matcher.is_ignored_path(&omission.path));
        assert!(!matcher.is_ignored_directory_path(&omission.path));
        assert!(matcher.is_ignored_path(Path::new("NUL/__bifrost_child__")));
        assert!(!matcher.is_ignored_path(Path::new("NUL/caller.ts")));
        assert!(!reserved_omission_ignored(&matcher, &omission, false));
        let directory_only = BifrostIgnoreMatcher::build_with(root, &BTreeSet::new(), |_| {
            Ok(Some("/NUL/\n".to_owned()))
        })
        .unwrap();
        assert!(!reserved_omission_ignored(
            &directory_only,
            &omission,
            false
        ));
        assert!(reserved_omission_ignored(&directory_only, &omission, true));
        let both = BifrostIgnoreMatcher::build_with(root, &BTreeSet::new(), |_| {
            Ok(Some("/NUL\n".to_owned()))
        })
        .unwrap();
        assert!(reserved_omission_ignored(&both, &omission, false));
        assert!(!reserved_omission_ignored(
            &both,
            &WorkspaceFileOmission {
                reason: WorkspaceFileOmissionReason::NonUtf8GitPath,
                ..omission.clone()
            },
            true,
        ));
        assert!(reserved_omission_ignored(
            &matcher,
            &WorkspaceFileOmission {
                reason: WorkspaceFileOmissionReason::NotSupplied,
                ..omission
            },
            false,
        ));
    }

    #[test]
    fn ignore_matcher_normalizes_root_spelling_before_compiling_rules() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        std::fs::create_dir(root.join("child")).unwrap();
        // Not a normalized spelling, standing in for the verbatim form that
        // Windows canonicalization returns. `ProjectFile` collapses it, so the
        // compiled rules must keep the same spelling or the `ignore` crate
        // cannot strip the root from a candidate's absolute path.
        let spelled_root = root.join("child").join("..");
        let matcher = BifrostIgnoreMatcher::build_with(&spelled_root, &BTreeSet::new(), |_| {
            Ok(Some("/NUL/\n".to_owned()))
        })
        .unwrap();
        assert_eq!(matcher.root, root);
        let omission = WorkspaceFileOmission {
            link_target: None,
            path: PathBuf::from("NUL"),
            reason: WorkspaceFileOmissionReason::WalkError,
            bounded: None,
        };
        assert!(!reserved_omission_ignored(&matcher, &omission, false));
        assert!(reserved_omission_ignored(&matcher, &omission, true));
    }

    #[cfg(windows)]
    #[test]
    fn known_reserved_directory_uses_directory_ignore_in_live_listings() {
        let temp = tempfile::tempdir().unwrap();
        // canonicalize yields an extended-length Windows path, allowing NTFS
        // to create the literal name without resolving the Win32 device.
        let root = temp.path().canonicalize().unwrap();
        let directory = root.join("NUL");
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(root.join(".bifrostignore"), "/NUL/\n").unwrap();
        let owned = AnalyzerOwnedPaths::lexical_namespace(&root);
        let git = git_workspace_listing(
            &root,
            &owned,
            &root,
            &root,
            ["NUL/caller.ts".to_owned()],
            [],
        )
        .unwrap();
        assert_eq!(git.reserved_directories.get(Path::new("NUL")), Some(&true));
        let matcher = BifrostIgnoreMatcher::build(&root, &BTreeSet::new()).unwrap();
        assert!(reserved_omission_ignored(&matcher, &git.omissions[0], true));
        let held = collect_held_listing(
            &ContainedRoot::open(&root).unwrap(),
            &HashSet::new(),
            &owned,
        )
        .unwrap();
        assert!(
            !held
                .omissions
                .iter()
                .any(|item| item.path == Path::new("NUL"))
        );
        let raw_walk = collect_workspace_listing(&root, &owned).unwrap();
        assert_eq!(
            raw_walk.reserved_directories.get(Path::new("NUL")),
            Some(&true)
        );
        let walk = collect_workspace_files_once(&root, None, &owned).unwrap();
        assert!(
            !walk
                .omissions
                .iter()
                .any(|item| item.path == Path::new("NUL"))
        );
        std::fs::remove_dir(directory).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn git_reserved_candidates_without_directory_evidence_are_omitted() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let listing = git_workspace_listing(
            &root,
            &AnalyzerOwnedPaths::lexical_namespace(&root),
            &root,
            &root,
            ["NUL.rs", "COM1/one.rs", "COM1/two.rs"].map(String::from),
            [],
        )
        .expect("reserved candidates still select the Git listing");
        assert!(listing.files.is_empty());
        assert_eq!(
            listing.omissions,
            ["COM1", "NUL.rs"].map(|path| WorkspaceFileOmission {
                link_target: None,
                path: PathBuf::from(path),
                reason: WorkspaceFileOmissionReason::WalkError,
                bounded: None,
            })
        );
    }

    #[test]
    fn git_reserved_parent_enumeration_is_reused_for_siblings_and_descendants() {
        let mut entries = HashMap::new();
        let mut calls = HashMap::<PathBuf, usize>::new();
        use WorkspaceFileOmissionReason::{NotSupplied, WalkError};
        for (candidate, prefix, reason, directory) in [
            ("NUL/a.ts", "NUL", WalkError, false),
            ("NUL", "NUL", NotSupplied, false),
            ("NUL/b.ts", "NUL", WalkError, false),
            ("COM1/a.ts", "COM1", WalkError, false),
            ("COM1/b.ts", "COM1", WalkError, false),
            ("AUX/a.ts", "AUX", WalkError, true),
            ("AUX/b.ts", "AUX", WalkError, true),
            ("PRN/a.ts", "PRN", WalkError, false),
            ("sub/COM1", "sub/COM1", NotSupplied, false),
            ("sub/NUL/a.ts", "sub/NUL", WalkError, true),
            ("gone/COM1/a.ts", "gone/COM1", WalkError, false),
            ("gone/NUL/b.ts", "gone/NUL", WalkError, false),
        ] {
            let (omission, is_directory) =
                git_reserved_listing_omission(Path::new(candidate), &mut entries, |parent| {
                    *calls.entry(parent.to_path_buf()).or_default() += 1;
                    if parent.as_os_str().is_empty() {
                        HashMap::from([
                            ("NUL".into(), ReservedEntryKind::File),
                            ("AUX".into(), ReservedEntryKind::Directory),
                            ("PRN".into(), ReservedEntryKind::Unknown),
                        ])
                    } else if parent == Path::new("sub") {
                        HashMap::from([
                            ("COM1".into(), ReservedEntryKind::File),
                            ("NUL".into(), ReservedEntryKind::Directory),
                        ])
                    } else {
                        // Failed parent enumeration and absent names are both
                        // unknown and must remain cached as such.
                        HashMap::new()
                    }
                })
                .unwrap();
            assert_eq!(omission.path, Path::new(prefix));
            assert_eq!(omission.reason, reason);
            assert_eq!(is_directory, directory);
        }
        assert_eq!(calls.len(), 3);
        assert!(calls.values().all(|count| *count == 1));
    }

    #[test]
    #[hardwon("#14310: inserting a Git-visible path retained stale Walk-fallback members")]
    fn point_insertion_reconsiders_git_walk_fallback() {
        for repository_location in ["none", "workspace", "ancestor"] {
            let temp = tempfile::tempdir().unwrap();
            let _environment = IgnoreTestEnvironment::new(&temp.path().join("home"));
            let root = temp.path().join("workspace");
            std::fs::create_dir(&root).unwrap();
            let root = root.canonicalize().unwrap();
            let git_backed = repository_location != "none";
            if git_backed {
                let repository_root = if repository_location == "ancestor" {
                    root.parent().unwrap()
                } else {
                    root.as_path()
                };
                let repo = git2::Repository::init(repository_root).unwrap();
                let excludes = temp.path().join("repository-excludes");
                std::fs::write(&excludes, "Hidden.java\n").unwrap();
                repo.config()
                    .unwrap()
                    .set_str("core.excludesFile", excludes.to_str().unwrap())
                    .unwrap();
            }
            let hidden = ProjectFile::new(&root, "Hidden.java");
            let visible = ProjectFile::new(&root, "Visible.java");
            std::fs::write(hidden.abs_path(), "class Hidden {}\n").unwrap();
            age_ignore_test_inputs(&root);
            let cache = WorkspaceFileListingCache::new(root.clone());
            assert!(cache.files().unwrap().contains(&hidden));
            let walks = cache.walk_count();
            std::fs::write(visible.abs_path(), "class Visible {}\n").unwrap();
            age_ignore_test_inputs(&root);
            if !cache.update_path(&visible, true) {
                cache.invalidate();
            }
            let updated = cache.files().unwrap();
            let fresh = collect_workspace_files_with_omissions(&root).unwrap();
            assert_eq!(
                *updated, fresh.files,
                "repository_location={repository_location}"
            );
            assert!(updated.contains(&visible));
            assert_eq!(updated.contains(&hidden), !git_backed);
            if !git_backed {
                assert_eq!(
                    cache.walk_count(),
                    walks,
                    "plain Walk insertion re-enumerated"
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "#13313: a retained ignore matcher was reused after an unreported .bifrostignore edit"
    )]
    fn uncached_walk_checks_retained_ignore_receipt() {
        use super::super::project_reads::measure_project_io;

        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        // These tests drive the rule owner's walk and its publication.
        let _owner = ListingPublication::enter();
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        std::fs::write(root.join("visible.rs"), "fn f() {}\n").unwrap();
        let rules = root.join(".bifrostignore");
        std::fs::write(&rules, "# empty\n").unwrap();
        std::fs::create_dir(root.join("nested")).unwrap();
        std::fs::write(root.join("nested/.bifrostignore"), "# empty\n").unwrap();
        std::fs::write(root.join("nested/keep.rs"), "fn keep() {}\n").unwrap();
        age_ignore_test_inputs(&root);
        let (project, construction_io) =
            measure_project_io(|| FilesystemProject::new(&root).unwrap());
        assert_eq!(construction_io.rule_reads, 2);
        let retained = || {
            let slot = project.bifrost_ignore.lock().unwrap();
            slot.snapshot
                .as_ref()
                .unwrap()
                .matcher
                .as_ref()
                .unwrap()
                .clone()
        };
        let first = retained();
        assert!(
            project
                .bifrost_ignore
                .lock()
                .unwrap()
                .snapshot
                .as_ref()
                .unwrap()
                .inputs_valid()
        );
        project.all_files_with_omissions().unwrap();
        assert!(Arc::ptr_eq(&first, &retained()), "seed reuses matcher");
        let matcher_slot = Arc::clone(&project.bifrost_ignore);
        BEFORE_IGNORE_INPUT_CAPTURE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                assert!(
                    matcher_slot.try_lock().is_ok(),
                    "walk must not hold matcher lock"
                );
            }));
        });
        let (_, unchanged_io) = measure_project_io(|| project.all_files_with_omissions().unwrap());
        assert_eq!(unchanged_io.rule_reads, 0);
        assert!(
            Arc::ptr_eq(&first, &retained()),
            "uncached walk reuses matcher"
        );
        let visible = ProjectFile::new(&root, "visible.rs");
        assert!(!retained().is_ignored(&visible));
        std::fs::write(&rules, "visible.rs\n").unwrap();
        let (_, edited_io) = measure_project_io(|| project.all_files_with_omissions().unwrap());
        assert_eq!(edited_io.rule_reads, 2);
        assert!(!Arc::ptr_eq(&first, &retained()));
        assert!(retained().is_ignored(&visible));
    }

    #[test]
    #[hardwon(
        "#13313: retained matcher reuse missed changed rule-directory sets and retained transient failures"
    )]
    fn uncached_walk_matches_rule_directories_and_retries_failures() {
        let temp = quiet_proxy_test_directory("retained-rule-directories");
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        // These tests drive the rule owner's walk and its publication.
        let _owner = ListingPublication::enter();
        let root = temp.path().join("repo");
        std::fs::create_dir_all(root.join("hidden")).unwrap();
        std::fs::write(root.join(".gitignore"), "hidden/*\n!hidden/*.rs\n").unwrap();
        std::fs::write(root.join("hidden/.bifrostignore"), "*.rs\n").unwrap();
        std::fs::write(root.join("hidden/ignored.txt"), "ignored\n").unwrap();
        age_ignore_test_inputs(&root);
        let project = FilesystemProject::new(&root).unwrap();
        project.all_files_with_omissions().unwrap();
        let before = project
            .bifrost_ignore
            .lock()
            .unwrap()
            .snapshot
            .clone()
            .unwrap();
        assert!(before.inputs_valid(), "{:?}", before.ignore_inputs);
        assert!(
            !before
                .matcher
                .as_ref()
                .unwrap()
                .directories
                .contains(&root.join("hidden"))
        );
        std::fs::write(root.join("hidden/new.rs"), "fn hidden() {}\n").unwrap();
        age_ignore_test_inputs(&root);
        assert!(
            before.inputs_valid(),
            "previously sampled inputs did not change"
        );
        assert!(project.analyzable_files(Language::Rust).unwrap().is_empty());
        {
            let mut slot = project.bifrost_ignore.lock().unwrap();
            let snapshot = slot.snapshot.as_mut().unwrap();
            assert!(
                before
                    .ignore_inputs
                    .as_ref()
                    .unwrap()
                    .same_inputs(snapshot.ignore_inputs.as_ref().unwrap())
            );
            assert!(snapshot.inputs_valid());
            snapshot.matcher = Err(IgnoreObservationError::new(
                &root,
                IgnoreObservationOperation::Matcher,
                io::Error::other("transient rule read failure"),
            ));
        }
        assert!(project.analyzable_files(Language::Rust).unwrap().is_empty());
        assert!(
            project
                .bifrost_ignore
                .lock()
                .unwrap()
                .snapshot
                .as_ref()
                .unwrap()
                .matcher
                .is_ok()
        );
        std::fs::remove_file(root.join("hidden/new.rs")).unwrap();
        age_ignore_test_inputs(&root);
        project.all_files_with_omissions().unwrap();
        assert_eq!(
            project
                .cached_bifrost_ignore_matcher()
                .unwrap()
                .unwrap()
                .rules_digest(),
            BifrostIgnoreMatcher::empty_rules_digest(),
            "the last listed file leaving a directory also removes its rules",
        );
    }

    #[test]
    #[hardwon(
        "#13313: a completed uncached walk restored a matcher cleared by concurrent invalidation"
    )]
    fn uncached_walk_preserves_intervening_invalidation() {
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        // These tests drive the rule owner's walk and its publication.
        let _owner = ListingPublication::enter();
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        std::fs::write(root.join("visible.rs"), "fn f() {}\n").unwrap();
        std::fs::write(root.join(".bifrostignore"), "# empty\n").unwrap();
        age_ignore_test_inputs(&root);
        let project = FilesystemProject::new(&root).unwrap();
        project.all_files_with_omissions().unwrap();
        let writer = project.clone();
        BEFORE_IGNORE_MATCHER_PUBLICATION.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::write(writer.root.join(".bifrostignore"), "visible.rs\n").unwrap();
                writer.invalidate_cached_file_listing();
            }));
        });
        project.all_files_with_omissions().unwrap();
        assert!(project.bifrost_ignore.lock().unwrap().snapshot.is_none());
        assert!(project.is_bifrostignored(Path::new("visible.rs")).unwrap());
    }

    #[test]
    #[hardwon("#13313: a newer uncached walk consumed older rules after losing a publication race")]
    fn uncached_walk_rebuilds_after_competing_publication() {
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        // These tests drive the rule owner's walk and its publication.
        let _owner = ListingPublication::enter();
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        std::fs::write(root.join("visible.rs"), "fn f() {}\n").unwrap();
        std::fs::write(root.join(".bifrostignore"), "# empty\n").unwrap();
        age_ignore_test_inputs(&root);
        let project = FilesystemProject::new(&root).unwrap();
        project.all_files_with_omissions().unwrap();
        let (old_ready_tx, old_ready_rx) = std::sync::mpsc::sync_channel(0);
        let (publish_old_tx, publish_old_rx) = std::sync::mpsc::sync_channel(0);
        let (old_published_tx, old_published_rx) = std::sync::mpsc::sync_channel(0);
        let (filter_old_tx, filter_old_rx) = std::sync::mpsc::sync_channel(0);
        std::thread::scope(|threads| {
            let old_project = &project;
            let old = threads.spawn(move || {
                let _owner = ListingPublication::enter();
                BEFORE_IGNORE_MATCHER_PUBLICATION.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move || {
                        old_ready_tx.send(()).unwrap();
                        publish_old_rx.recv().unwrap();
                    }));
                });
                let (files, _, _) = old_project.all_files_with_omissions().unwrap().into_parts();
                old_published_tx.send(()).unwrap();
                filter_old_rx.recv().unwrap();
                old_project.analyzable_files_from(&files, Language::Rust)
            });
            old_ready_rx.recv().unwrap();
            std::fs::write(root.join(".bifrostignore"), "visible.rs\n").unwrap();
            BEFORE_IGNORE_MATCHER_PUBLICATION.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    publish_old_tx.send(()).unwrap();
                    old_published_rx.recv().unwrap();
                }));
            });
            // This walk captures new rules, but lets the older walk publish
            // first. Its losing publication must clear those older rules.
            let newer = project.analyzable_files(Language::Rust);
            filter_old_tx.send(()).unwrap();
            let older = old.join().unwrap();
            assert!(newer.unwrap().is_empty());
            assert!(
                older.unwrap().is_empty(),
                "the prior winner also sees current rules"
            );
        });
        assert!(project.is_bifrostignored(Path::new("visible.rs")).unwrap());
    }

    #[test]
    #[hardwon(
        "#13313: a subset query after a publication race poisoned the retained workspace matcher"
    )]
    fn subset_ignore_query_after_publication_race_stays_local() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        for directory in ["a", "b"] {
            std::fs::create_dir(root.join(directory)).unwrap();
            std::fs::write(root.join(directory).join(".bifrostignore"), "*.rs\n").unwrap();
            std::fs::write(root.join(directory).join("hidden.rs"), "fn hidden() {}\n").unwrap();
        }
        let project = FilesystemProject::new(&root).unwrap();
        project.all_files_with_omissions().unwrap();
        let invalidator = project.clone();
        BEFORE_IGNORE_MATCHER_PUBLICATION.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                invalidator.invalidate_cached_file_listing();
            }));
        });
        project.all_files_with_omissions().unwrap();
        // FilesystemProject canonicalizes its root. Build the subset from that
        // root so a platform symlink (for example /var -> /private/var on
        // macOS) cannot hide the directory that holds a/.bifrostignore.
        let subset = BTreeSet::from([ProjectFile::new(project.root_path(), "a/hidden.rs")]);
        assert!(
            project
                .analyzable_files_from(&subset, Language::Rust)
                .unwrap()
                .is_empty()
        );
        assert!(project.is_bifrostignored(Path::new("b/hidden.rs")).unwrap());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13425: a cold subset matcher digest was recorded as the whole-workspace ignore rules"
    )]
    // Hard-won: #13425: a cold subset matcher digest was recorded as the whole-workspace ignore rules
    fn cold_subset_ignore_digest_is_the_whole_workspace_digest() {
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        for (path, content) in [
            (".bifrostignore", "ignored.py\n"),
            ("sub/.bifrostignore", "other.py\n"),
            ("a.py", "x = 1\n"),
            ("sub/b.py", "x = 1\n"),
            ("deep/c.py", "x = 1\n"),
        ] {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        age_ignore_test_inputs(&root);
        let subset = BTreeSet::from([ProjectFile::new(&root, "a.py")]);

        let warm = FilesystemProject::new(&root).unwrap();
        let whole = warm.ignore_rules_digest().unwrap();
        // Fixture precondition: the subset really compiles to other rules.
        let subset_only = BifrostIgnoreMatcher::build(&root, &subset).unwrap();
        assert_ne!(subset_only.rules_digest(), whole);

        let cold = FilesystemProject::new(&root).unwrap();
        cold.invalidate_cached_file_listing();
        let IgnoreRulesEvidence::Known(observed) = cold
            .ignore_observation_for_files(&subset)
            .unwrap()
            .rules_evidence
        else {
            panic!("the filesystem owner must certify its captured matcher");
        };
        assert_eq!(observed, whole);
        cold.invalidate_cached_file_listing();
        cold.analyzable_files_from(&subset, Language::Python)
            .unwrap();
        assert_eq!(cold.ignore_rules_digest().unwrap(), whole);
    }

    #[cfg(unix)]
    #[test]
    fn invalidated_digest_keeps_symlink_only_directory_rules() {
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        std::fs::write(root.join("a.py"), "x = 1\n").unwrap();
        std::fs::create_dir(root.join("link")).unwrap();
        std::fs::write(root.join("link/.bifrostignore"), "z.py\n").unwrap();
        std::os::unix::fs::symlink(root.join("missing.py"), root.join("link/dangling.py")).unwrap();
        age_ignore_test_inputs(&root);

        let fresh = FilesystemProject::new(&root).unwrap();
        let expected = fresh.ignore_rules_digest().unwrap();
        let project = FilesystemProject::new(&root).unwrap();
        project.invalidate_cached_file_listing();
        assert_eq!(project.ignore_rules_digest().unwrap(), expected);
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#13313: an omitted symlink entered the construction seed listing receipt")]
    fn uncached_seed_receipt_omits_symlink_paths() {
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        std::fs::write(root.join("visible.rs"), "fn f() {}\n").unwrap();
        std::os::unix::fs::symlink(root.join("missing.rs"), root.join("linked.rs")).unwrap();
        age_ignore_test_inputs(&root);
        let project = FilesystemProject::new(&root).unwrap();
        let (files, omissions, _) = project.all_files_with_omissions().unwrap().into_parts();
        assert!(!files.contains(&ProjectFile::new(&root, "linked.rs")));
        assert!(
            omissions
                .iter()
                .any(|omission| omission.path == Path::new("linked.rs"))
        );
        let seed = project
            .bifrost_ignore
            .lock()
            .unwrap()
            .snapshot
            .as_ref()
            .unwrap()
            .receipt
            .clone();
        project.all_files_with_omissions().unwrap();
        let slot = project.bifrost_ignore.lock().unwrap();
        let receipt = &slot.snapshot.as_ref().unwrap().receipt;
        assert_eq!(seed.listing, receipt.listing);
        assert_eq!(seed.inventory, receipt.inventory);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13429: a non-git workspace applied an unrelated ancestor .gitignore"
    )]
    fn non_git_workspace_ignores_only_workspace_rules() {
        let temp = quiet_proxy_test_directory("recent-parent");
        let parent = temp.path().canonicalize().unwrap();
        let _env = IgnoreTestEnvironment::new(&parent.join("home"));
        write_file(&parent, ".gitignore", "*\n");
        write_file(&parent, ".bifrostignore", "*\n");
        let root = parent.join("workspace");
        write_file(&root, ".gitignore", "hidden.rs\n");
        write_file(&root, ".bifrostignore", "analysis-hidden.rs\n");
        for file in [
            "visible.rs",
            "hidden.rs",
            "analysis-hidden.rs",
            "sub/visible.rs",
            "sub/hidden.rs",
        ] {
            write_file(&root, file, "fn f() {}\n");
        }
        age_ignore_test_inputs(&root);
        assert!(crate::gitblob::discover(&root).is_none());
        let project = FilesystemProject::new(&root).unwrap();
        let files = project.all_files().unwrap();
        assert!(files.contains(&ProjectFile::new(&root, "visible.rs")));
        assert!(files.contains(&ProjectFile::new(&root, "analysis-hidden.rs")));
        assert!(!files.contains(&ProjectFile::new(&root, "hidden.rs")));
        assert!(!files.contains(&ProjectFile::new(&root, "sub/hidden.rs")));
        assert!(!project.is_bifrostignored(Path::new("visible.rs")).unwrap());
        assert!(
            project
                .is_bifrostignored(Path::new("analysis-hidden.rs"))
                .unwrap()
        );
        let entries = disk_directory_entries(&project, Path::new("sub")).unwrap();
        assert_eq!(
            entries,
            BTreeSet::from([ProjectFile::new(&root, "sub/visible.rs")])
        );
    }

    #[test]
    fn subdirectory_workspace_retains_repository_ignore_inputs() {
        let temp = quiet_proxy_test_directory("recent-parent");
        let parent = temp.path().canonicalize().unwrap();
        let _env = IgnoreTestEnvironment::new(&parent.join("home"));
        // Neither discovery nor the receipt may promote this unrelated file.
        write_file(&parent, ".gitignore", "*\n");
        let repo_root = parent.join("repo");
        git2::Repository::init(&repo_root).unwrap();
        write_file(&repo_root, ".gitignore", "hidden.rs\n");
        let root = repo_root.join("packages/app");
        write_file(&root, "visible.rs", "fn f() {}\n");
        write_file(&root, "hidden.rs", "fn f() {}\n");
        age_ignore_test_inputs(&repo_root);
        let cache = WorkspaceFileListingCache::new(root.clone());
        let first = cache.files().unwrap();
        assert!(first.contains(&ProjectFile::new(&root, "visible.rs")));
        assert!(!first.contains(&ProjectFile::new(&root, "hidden.rs")));
        {
            let cached = cache.cached.lock().unwrap();
            let receipt = cached.as_ref().unwrap().ignore_inputs.as_ref().unwrap();
            assert!(receipt.valid().unwrap());
            write_file(&parent, ".gitignore", "unrelated\n");
            write_file(&repo_root, ".bifrostignore", "*\n");
            assert!(receipt.valid().unwrap());
            write_file(&repo_root, ".gitignore", "visible.rs\n");
            assert!(!receipt.valid().unwrap());
        }
        receipt_update(&cache);
        assert_eq!(cache.walk_count(), 2);
        let refreshed = cache.files().unwrap();
        assert!(!refreshed.contains(&ProjectFile::new(&root, "visible.rs")));
        assert!(refreshed.contains(&ProjectFile::new(&root, "hidden.rs")));
    }

    #[test]
    fn worktree_git_file_preserves_repository_ignore_rules() {
        let temp = quiet_proxy_test_directory("recent-parent");
        let parent = temp.path().canonicalize().unwrap();
        let _env = IgnoreTestEnvironment::new(&parent.join("home"));
        write_file(&parent, ".gitignore", "*\n");
        let repo_root = parent.join("repo");
        let repo = crate::gitblob::test_repo::init_repo(&repo_root);
        write_file(&repo_root, ".gitignore", "hidden.rs\n");
        write_file(&repo_root, "tracked.rs", "fn f() {}\n");
        crate::gitblob::test_repo::commit_all(&repo, "initial");
        let worktree = parent.join("linked");
        repo.worktree("linked", &worktree, None).unwrap();
        assert!(worktree.join(".git").is_file());
        let root = worktree.join("sub");
        write_file(&root, "visible.rs", "fn f() {}\n");
        write_file(&root, "hidden.rs", "fn f() {}\n");
        age_ignore_test_inputs(&worktree);
        assert!(crate::gitblob::discover(&root).unwrap().is_worktree());
        let listing = collect_workspace_files_with_omissions(&root).unwrap();
        assert!(
            listing
                .files
                .contains(&ProjectFile::new(&root, "visible.rs"))
        );
        assert!(
            !listing
                .files
                .contains(&ProjectFile::new(&root, "hidden.rs"))
        );
        assert!(listing.ignore_inputs.is_ok(), "{:?}", listing.ignore_inputs);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12752: global exclude origins and unset defaults escaped listing validation"
    )]
    fn ignore_receipt_global_origin_and_default() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let _env = IgnoreTestEnvironment::new(&home);
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        std::fs::write(root.join("visible.rs"), "fn f() {}\n").unwrap();
        age_ignore_test_inputs(&root);
        let cache = WorkspaceFileListingCache::new(root.clone());
        {
            age_ignore_test_inputs(cache.root());
            cache.files().unwrap()
        };
        std::fs::write(home.join("xdg/git/ignore"), "visible.rs\n").unwrap();
        receipt_update(&cache);
        assert_eq!(cache.walk_count(), 2);
        let rules = home.join("rules with spaces");
        std::fs::write(&rules, "# empty\n").unwrap();
        std::fs::write(
            home.join(".gitconfig"),
            format!("[core]\nexcludesFile = {}\n", git_config_path(&rules)),
        )
        .unwrap();
        receipt_update(&cache);
        assert_eq!(
            cache.walk_count(),
            3,
            "creating the origin config invalidates an unset key"
        );
        assert!(
            cache
                .cached
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .ignore_inputs
                .is_ok()
        );
        std::fs::write(&rules, "visible.rs\n").unwrap();
        receipt_update(&cache);
        assert_eq!(cache.walk_count(), 4);
        std::fs::write(
            home.join(".gitconfig"),
            "[core]\nexcludesFile = nonexistent\n",
        )
        .unwrap();
        receipt_update(&cache);
        assert_eq!(cache.walk_count(), 5);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12752: nested repository ignore inputs were silently certified"
    )]
    fn ignore_receipt_nested_repository_is_uncertified() {
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        git2::Repository::init(root.join("nested")).unwrap();
        std::fs::write(root.join("visible.rs"), "fn f() {}\n").unwrap();
        std::fs::write(root.join("nested/file.rs"), "fn f() {}\n").unwrap();
        age_ignore_test_inputs(&root);
        let cache = WorkspaceFileListingCache::new(root.clone());
        {
            age_ignore_test_inputs(cache.root());
            cache.files().unwrap()
        };
        assert!(
            cache
                .cached
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .ignore_inputs
                .is_err()
        );
        receipt_update(&cache);
        assert_eq!(cache.walk_count(), 2);
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12752: an unreadable ignore input was mistaken for an absent candidate"
    )]
    fn ignore_receipt_unreadable_input_is_not_absent() {
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        std::fs::write(root.join("visible.rs"), "fn f() {}\n").unwrap();
        std::os::unix::fs::symlink("missing-rules", root.join(".gitignore")).unwrap();
        age_ignore_test_inputs(&root);
        let cache = WorkspaceFileListingCache::new(root.clone());
        {
            age_ignore_test_inputs(cache.root());
            cache.files().unwrap()
        };
        let slot = cache.cached.lock().unwrap();
        assert_eq!(
            slot.as_ref()
                .unwrap()
                .ignore_inputs
                .as_ref()
                .unwrap_err()
                .cause
                .kind(),
            io::ErrorKind::NotFound
        );
        drop(slot);
        receipt_update(&cache);
        receipt_update(&cache);
        assert_eq!(
            cache.walk_count(),
            3,
            "unreadable input has no receipt and retries on each update"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12752: included config origins and absent include candidates escaped stat validation"
    )]
    fn ignore_receipt_included_config_inputs() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let _env = IgnoreTestEnvironment::new(&home);
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        std::fs::write(root.join("visible.rs"), "fn f() {}\n").unwrap();
        std::fs::write(home.join(".gitconfig"), "[include]\npath = extra-config\n").unwrap();
        age_ignore_test_inputs(&root);
        let cache = WorkspaceFileListingCache::new(root.clone());
        {
            age_ignore_test_inputs(cache.root());
            cache.files().unwrap()
        };
        assert!(
            cache
                .cached
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .ignore_inputs
                .is_ok()
        );
        std::fs::write(
            home.join("extra-config"),
            "[core]\nexcludesFile = nonexistent\n",
        )
        .unwrap();
        receipt_update(&cache);
        assert_eq!(cache.walk_count(), 2);
        std::fs::write(
            home.join("extra-config"),
            "[core]\nexcludesFile = other-nonexistent\n",
        )
        .unwrap();
        receipt_update(&cache);
        assert_eq!(cache.walk_count(), 3);
        receipt_update(&cache);
        assert_eq!(cache.walk_count(), 3);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12752: subtree listings stat-ed relative excludes against the workspace instead of Git workdir"
    )]
    fn ignore_receipt_subtree_relative_global_excludes() {
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().join("repo");
        let repo = git2::Repository::init(&root).unwrap();
        let subtree = root.join("subtree");
        std::fs::create_dir_all(&subtree).unwrap();
        std::fs::write(subtree.join("visible.rs"), "fn f() {}\n").unwrap();
        std::fs::write(subtree.join("anchor.txt"), "keep Git listing nonempty\n").unwrap();
        std::fs::write(root.join("local-ignore"), "# initially visible\n").unwrap();
        repo.config()
            .unwrap()
            .set_str("core.excludesFile", "local-ignore")
            .unwrap();
        age_ignore_test_inputs(&root);
        let cache = WorkspaceFileListingCache::new(subtree.clone());
        assert!(
            cache
                .files()
                .unwrap()
                .contains(&ProjectFile::new(&subtree, "visible.rs"))
        );
        assert!(
            cache
                .cached
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .ignore_inputs
                .is_ok()
        );
        std::fs::write(root.join("local-ignore"), "visible.rs\n").unwrap();
        receipt_update(&cache);
        assert_eq!(cache.walk_count(), 2);
        assert!(
            !cache
                .files()
                .unwrap()
                .contains(&ProjectFile::new(&subtree, "visible.rs"))
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12752: a rule changed after Git read it was certified with its new stat identity"
    )]
    fn ignore_receipt_enumeration_race_retries_next_update() {
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        std::fs::write(root.join("visible.rs"), "fn f() {}\n").unwrap();
        std::fs::write(root.join("anchor.txt"), "anchor\n").unwrap();
        std::fs::write(root.join(".gitignore"), "# visible\n").unwrap();
        age_ignore_test_inputs(&root);
        let rule = root.join(".gitignore");
        BEFORE_IGNORE_INPUT_CAPTURE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::write(rule, "visible.rs\n").unwrap();
            }))
        });
        age_ignore_test_inputs(&root);
        let cache = WorkspaceFileListingCache::new(root.clone());
        assert!(
            cache
                .files()
                .unwrap()
                .contains(&ProjectFile::new(&root, "visible.rs"))
        );
        assert!(
            cache
                .cached
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .ignore_inputs
                .is_err()
        );
        receipt_update(&cache);
        assert_eq!(cache.walk_count(), 2);
        assert!(
            !cache
                .files()
                .unwrap()
                .contains(&ProjectFile::new(&root, "visible.rs"))
        );
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12752: mtime-preserving rule writes escaped receipt validation"
    )]
    fn ignore_receipt_preserved_mtime_write_invalidates() {
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        std::fs::write(root.join("visible.rs"), "fn f() {}").unwrap();
        let rule = root.join(".gitignore");
        std::fs::write(&rule, "#visible.rs\n").unwrap();
        age_ignore_test_inputs(&root);
        let cache = WorkspaceFileListingCache::new(root.clone());
        cache.files().unwrap();
        let old = std::fs::metadata(&rule).unwrap().modified().unwrap();
        std::fs::write(&rule, "visible.rs \n").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(rule)
            .unwrap()
            .set_modified(old)
            .unwrap();
        cache.revalidate_symlink_omissions(&BTreeSet::new());
        assert!(
            !cache
                .files()
                .unwrap()
                .contains(&ProjectFile::new(&root, "visible.rs"))
        );
        assert_eq!(cache.walk_count(), 2);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12752: an exclude deleted before capture appeared absent twice and certified stale membership"
    )]
    fn ignore_receipt_deleted_exclude_during_enumeration_retries() {
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().join("repo");
        let repo = git2::Repository::init(&root).unwrap();
        std::fs::write(root.join("hidden.rs"), "fn f() {}\n").unwrap();
        std::fs::write(root.join("anchor.txt"), "anchor\n").unwrap();
        let exclude = repo.commondir().join("info/exclude");
        std::fs::write(&exclude, "hidden.rs\n").unwrap();
        age_ignore_test_inputs(&root);
        BEFORE_IGNORE_INPUT_CAPTURE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::remove_file(exclude).unwrap();
            }));
        });
        let cache = WorkspaceFileListingCache::new(root.clone());
        assert!(
            !cache
                .files()
                .unwrap()
                .contains(&ProjectFile::new(&root, "hidden.rs"))
        );
        assert!(
            cache
                .cached
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .ignore_inputs
                .is_err()
        );
        receipt_update(&cache);
        assert_eq!(cache.walk_count(), 2);
        assert!(
            cache
                .files()
                .unwrap()
                .contains(&ProjectFile::new(&root, "hidden.rs"))
        );
        assert!(
            cache
                .cached
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .ignore_inputs
                .is_ok()
        );
        // Unrelated churn after capture is not part of receipt validation.
        std::fs::write(root.join(".git/info/unrelated"), "churn").unwrap();
        cache.revalidate_symlink_omissions(&BTreeSet::new());
        cache.files().unwrap();
        assert_eq!(cache.walk_count(), 2);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12752: creating an absent system config could change excludes without invalidating the listing"
    )]
    fn ignore_receipt_system_config_creation_invalidates() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let _env = IgnoreTestEnvironment::new(&home);
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        std::fs::write(root.join("visible.rs"), "fn f() {}\n").unwrap();
        std::fs::write(root.join("anchor.txt"), "anchor\n").unwrap();
        let rules = home.join("system-ignore");
        std::fs::write(&rules, "visible.rs\n").unwrap();
        age_ignore_test_inputs(&root);
        age_ignore_test_inputs(&root);
        let cache = WorkspaceFileListingCache::new(root.clone());
        cache.files().unwrap();
        assert!(
            cache
                .cached
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .ignore_inputs
                .is_ok()
        );
        std::fs::write(
            home.join("system-config"),
            format!("[core]\nexcludesFile = {}\n", git_config_path(&rules)),
        )
        .unwrap();
        receipt_update(&cache);
        assert_eq!(cache.walk_count(), 2);
        assert!(
            !cache
                .files()
                .unwrap()
                .contains(&ProjectFile::new(&root, "visible.rs"))
        );
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12752: lossy non-UTF-8 ignored directory names produced a falsely complete census"
    )]
    fn ignore_receipt_non_utf8_ignored_directory_is_uncertified() {
        use std::os::unix::ffi::OsStringExt;
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        let directory = root.join(std::ffi::OsString::from_vec(b"dir-\xff".to_vec()));
        match std::fs::create_dir(&directory) {
            Ok(()) => {}
            // APFS refuses non-UTF-8 names with EILSEQ (#10379). Such a
            // filesystem cannot hold the name this test needs, so nothing
            // remains to check there.
            Err(error) if error.raw_os_error() == Some(libc::EILSEQ) => return,
            Err(error) => panic!("non-UTF-8 directory: {error:?}"),
        }
        std::fs::write(directory.join("hidden.tmp"), "hidden").unwrap();
        std::fs::write(root.join(".gitignore"), "*.tmp\n").unwrap();
        std::fs::write(root.join("visible.rs"), "fn f() {}\n").unwrap();
        age_ignore_test_inputs(&root);
        age_ignore_test_inputs(&root);
        let cache = WorkspaceFileListingCache::new(root.clone());
        cache.files().unwrap();
        assert!(
            cache
                .cached
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .ignore_inputs
                .is_err()
        );
        receipt_update(&cache);
        assert_eq!(cache.walk_count(), 2);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13071: index-only tracking changes escaped explicit updates"
    )]
    fn ignore_receipt_index_membership_explicit_update() {
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        std::fs::write(root.join(".gitignore"), "*.rs\n").unwrap();
        std::fs::write(root.join("ignored.rs"), "fn f() {}\n").unwrap();
        let cache = WorkspaceFileListingCache::new(root.clone());
        receipt_update(&cache);
        let file = ProjectFile::new(&root, "ignored.rs");
        assert!(!cache.files().unwrap().contains(&file));
        for (args, listed) in [
            (vec!["add", "-f", "ignored.rs"], true),
            (vec!["rm", "--cached", "ignored.rs"], false),
        ] {
            let output = std::process::Command::new("git")
                .current_dir(&root)
                .args(args)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let walks = cache.walk_count();
            receipt_update(&cache);
            assert_eq!(cache.files().unwrap().contains(&file), listed);
            assert_eq!(cache.walk_count(), walks + 1);
        }
    }

    fn index_membership_snapshots(root: &Path) -> (Vec<u8>, Vec<u8>) {
        let repo = git2::Repository::init(root).unwrap();
        write_file(root, ".gitignore", "*.rs\n");
        write_file(root, "first.rs", "fn first() {}\n");
        write_file(root, "other.rs", "fn other() {}\n");
        write_file(
            root,
            "anchor.txt",
            "keep the native listing representable\n",
        );
        let mut index = repo.index().unwrap();
        // Both snapshots come from the real writer, including valid checksums.
        let [first, other] = ["first.rs", "other.rs"].map(|name| {
            index.clear().unwrap();
            index.add_path(Path::new(name)).unwrap();
            index.write().unwrap();
            std::fs::read(index.path().unwrap()).unwrap()
        });
        assert_eq!(first.len(), other.len());
        std::fs::write(index.path().unwrap(), &first).unwrap();
        (first, other)
    }

    fn overwrite_index_same_identity(
        path: &Path,
        bytes: &[u8],
        expected: &crate::content_digest::FileIdentity,
    ) {
        assert_eq!(std::fs::metadata(path).unwrap().len(), bytes.len() as u64);
        std::fs::write(path, bytes).unwrap();
        let mut observed = crate::content_digest::stat_identity(path).unwrap().unwrap();
        // The isolated coarse-index hook models aliasing of BOTH timestamps.
        // Everything else, including the inode and size, must actually agree.
        observed.mtime_ns = expected.mtime_ns;
        observed.ctime_ns = expected.ctime_ns;
        assert_eq!(&observed, expected);
    }

    #[test]
    #[hardwon("#13071: a racy initial index receipt certified a same-tick membership rewrite")]
    fn ignore_receipt_racy_index_capture_is_uncertified() {
        struct ResetCaptureHook;
        impl Drop for ResetCaptureHook {
            fn drop(&mut self) {
                BEFORE_IGNORE_INPUT_CAPTURE.with(|hook| *hook.borrow_mut() = None);
            }
        }
        let _reset_hook = ResetCaptureHook;
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().canonicalize().unwrap().normalize().join("repo");
        let (first, other) = index_membership_snapshots(&root);
        let index_path = root.join(".git/index");
        age_ignore_test_inputs(&root);
        std::fs::write(&index_path, &first).unwrap();
        let coarse = ignore_inputs::coarse_index_for_test(&index_path);
        let captured = crate::content_digest::stat_identity(&index_path)
            .unwrap()
            .unwrap();
        let rewrite_path = index_path.clone();
        BEFORE_IGNORE_INPUT_CAPTURE.with(|hook| {
            let mut hook = hook.borrow_mut();
            assert!(hook.is_none());
            *hook = Some(Box::new(move || {
                overwrite_index_same_identity(&rewrite_path, &other, &captured);
            }));
        });
        let listing = collect_workspace_files_with_omissions(&root).unwrap();
        assert!(listing.files.contains(&ProjectFile::new(&root, "first.rs")));
        assert!(!listing.files.contains(&ProjectFile::new(&root, "other.rs")));
        let error = listing.ignore_inputs.unwrap_err();
        assert_eq!(error.kind, ignore_inputs::InputReceiptCause::Transient);
        assert!(
            error.cause.to_string().contains("racy index timestamp"),
            "{error}"
        );
        drop(coarse);
        age_ignore_test_inputs(&root);
        let stable = collect_workspace_files_with_omissions(&root).unwrap();
        assert!(stable.ignore_inputs.is_ok(), "{:?}", stable.ignore_inputs);
        assert!(!stable.files.contains(&ProjectFile::new(&root, "first.rs")));
        assert!(stable.files.contains(&ProjectFile::new(&root, "other.rs")));
    }

    #[test]
    #[hardwon(
        "#13071: an equal-membership refresh promoted a racy index stat into a trusted anchor"
    )]
    fn ignore_receipt_racy_index_refresh_keeps_certifiable_anchor() {
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().canonicalize().unwrap().normalize().join("repo");
        let (first, other) = index_membership_snapshots(&root);
        let index_path = root.join(".git/index");
        let cache = WorkspaceFileListingCache::new(root.clone());
        receipt_update(&cache);
        let walks = cache.walk_count();
        let first_file = ProjectFile::new(&root, "first.rs");
        let other_file = ProjectFile::new(&root, "other.rs");
        assert!(cache.files().unwrap().contains(&first_file));
        std::fs::write(&index_path, &first).unwrap();
        let _coarse = ignore_inputs::coarse_index_for_test(&index_path);
        let refreshed = crate::content_digest::stat_identity(&index_path)
            .unwrap()
            .unwrap();
        // No receipt_update here: it ages all inputs before validating and
        // would hide the recent equal-membership refresh that caused the bug.
        for _ in 0..2 {
            cache.revalidate_symlink_omissions(&BTreeSet::new());
            assert!(cache.files().unwrap().contains(&first_file));
            assert_eq!(cache.walk_count(), walks, "equal membership needs no walk");
        }
        overwrite_index_same_identity(&index_path, &other, &refreshed);
        // Aging the already observed stat must not bless its now-stale digest.
        std::thread::sleep(Duration::from_millis(2100));
        cache.revalidate_symlink_omissions(&BTreeSet::new());
        let files = cache.files().unwrap();
        assert!(!files.contains(&first_file));
        assert!(files.contains(&other_file));
        assert_eq!(cache.walk_count(), walks + 1);
        cache.revalidate_symlink_omissions(&BTreeSet::new());
        assert!(cache.files().unwrap().contains(&other_file));
        assert_eq!(cache.walk_count(), walks + 1);
    }

    #[test]
    fn ignore_receipt_index_stat_only_refresh() {
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().join("repo");
        let repo = git2::Repository::init(&root).unwrap();
        std::fs::write(root.join("main.rs"), "fn f() {}\n").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("main.rs")).unwrap();
        index.write().unwrap();
        let cache = WorkspaceFileListingCache::new(root.clone());
        receipt_update(&cache);
        let walks = cache.walk_count();
        let mut entry = index.get_path(Path::new("main.rs"), 0).unwrap();
        entry.mtime = git2::IndexTime::new(1, 0);
        index.add(&entry).unwrap();
        index.write().unwrap();
        receipt_update(&cache);
        assert_eq!(cache.walk_count(), walks);
        receipt_update(&cache);
        assert_eq!(cache.walk_count(), walks);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13071: an includeIf config was a transient receipt cause, so every index event walked"
    )]
    fn ignore_receipt_conditional_include_is_structural() {
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        std::fs::write(root.join("main.rs"), "fn f() {}\n").unwrap();
        let output = std::process::Command::new("git")
            .current_dir(&root)
            .args([
                "config",
                "includeIf.hasconfig:remote.*.url:x.path",
                "other.config",
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let cache = WorkspaceFileListingCache::new(root.clone());
        receipt_update(&cache);
        assert!(cache.files().is_ok());
        assert!(
            cache.receipt_structurally_unknown(),
            "a conditional include persists until the config changes"
        );
    }

    fn run_git(root: &Path, args: &[&str]) -> bool {
        std::process::Command::new("git")
            .current_dir(root)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(args)
            .output()
            .unwrap()
            .status
            .success()
    }

    fn forward(path: &Path) -> String {
        path.to_str().unwrap().replace('\\', "/")
    }

    fn conditional_include_active(root: &Path) -> bool {
        let output = ignore_inputs::git(root, &["config", "--get", "user.name"]).unwrap();
        assert!(matches!(output.status.code(), Some(0 | 1)), "{output:?}");
        output.stdout == b"included\n"
    }

    /// A repository at `<home>/work/repo` whose global config holds one
    /// conditional include of `<home>/inc.cfg`.
    fn includeif_repo(temp: &Path, condition: &str) -> (PathBuf, PathBuf, IgnoreTestEnvironment) {
        use crate::path_normalization::NormalizePath;
        let home = temp.canonicalize().unwrap().normalize().join("home");
        let env = IgnoreTestEnvironment::new(&home);
        let root = home.join("work/repo");
        std::fs::create_dir_all(&root).unwrap();
        assert!(run_git(&root, &["init", "-q", "-b", "main"]));
        write_file(&root, "visible.rs", "fn f() {}\n");
        write_file(&home, "inc.cfg", "[user]\n\tname = included\n");
        let condition = condition.replace("{home}", &forward(&home));
        write_file(
            &home,
            ".gitconfig",
            &format!(
                "[includeIf \"{condition}\"]\n\tpath = {}\n",
                forward(&home.join("inc.cfg"))
            ),
        );
        age_ignore_test_inputs(&root);
        (home, root, env)
    }

    #[test]
    #[hardwon("#15466: every warm listing re-ran four git config subprocesses")]
    fn git_pre_input_cache_reuses_only_settled_unchanged_receipts() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap().normalize().join("home");
        let _environment = IgnoreTestEnvironment::new(&home);
        let root = home.join("repo");
        std::fs::create_dir_all(&root).unwrap();
        assert!(run_git(&root, &["init", "-q", "-b", "main"]));
        write_file(&root, "visible.rs", "fn f() {}\n");
        write_file(&home, ".gitconfig", "");
        // Without aging, the capture's inputs are inside its racy window.
        age_ignore_test_inputs(&root);

        // The hook fires only when a capture enumerates the config again.
        let recaptures = Arc::new(AtomicUsize::new(0));
        let pre_inputs_counting_captures = |root: &Path| {
            let counter = Arc::clone(&recaptures);
            AFTER_GIT_CONFIG_LIST.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    counter.fetch_add(1, Ordering::SeqCst);
                }));
            });
            let pre_inputs = ignore_inputs::git_pre_inputs(root).unwrap();
            AFTER_GIT_CONFIG_LIST.with(|hook| *hook.borrow_mut() = None);
            pre_inputs
        };

        let first = pre_inputs_counting_captures(&root);
        assert_eq!(recaptures.load(Ordering::SeqCst), 1);

        // Index refreshes rewrite `.git`, and HOME changes for unrelated
        // reasons. Both are directory proxies for absent candidates such as
        // `.git/commondir`, so a reused receipt must not report them as
        // changes during its listing's capture.
        write_file(&root.join(".git"), "scratch", "x");
        write_file(&home, "unrelated", "x");
        let started = SystemTime::now();
        let second = pre_inputs_counting_captures(&root);
        assert_eq!(
            recaptures.load(Ordering::SeqCst),
            1,
            "unchanged settled inputs must reuse the cached pre-input receipt"
        );
        second.inputs.clone().finish(started).unwrap();
        assert_eq!(
            first.inputs.recorded_inputs_for_tests(),
            second.inputs.recorded_inputs_for_tests()
        );

        // A new core.excludesFile changes the global config input, so the
        // cached receipt can no longer certify the listing's inputs.
        let rules = home.join("rules");
        write_file(
            &home,
            ".gitconfig",
            &format!("[core]\n\texcludesFile = {}\n", forward(&rules)),
        );
        let third = pre_inputs_counting_captures(&root);
        assert_eq!(recaptures.load(Ordering::SeqCst), 2);
        assert!(
            third
                .inputs
                .recorded_inputs_for_tests()
                .iter()
                .any(|(path, _)| path == &rules),
            "a changed config must recapture the new excludes file: {:?}",
            third.inputs.recorded_inputs_for_tests()
        );

        // That capture saw a config written within its racy window, where a
        // same-tick rewrite keeps the stat identity. It is never reused.
        pre_inputs_counting_captures(&root);
        assert_eq!(recaptures.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn git_pre_input_filter_drivers_match_git_config_scan() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap().normalize().join("home");
        let _environment = IgnoreTestEnvironment::new(&home);
        let root = home.join("repo");
        std::fs::create_dir_all(&root).unwrap();
        assert!(run_git(&root, &["init", "-q", "-b", "main"]));
        assert!(run_git(&root, &["config", "filter.lfs.clean", "cat"]));
        assert!(run_git(&root, &["config", "filter.lfs.required", "true"]));
        assert!(run_git(&root, &["config", "filter.a.b.smudge", "cat"]));
        // `--list` also carries keys the hardening ignores; only the four
        // driver variables name a driver.
        assert!(run_git(&root, &["config", "filter.other.description", "x"]));
        write_file(&root, "visible.rs", "fn f() {}\n");

        let pre = ignore_inputs::git_pre_inputs(&root).unwrap();
        assert_eq!(
            pre.filter_drivers,
            crate::gitblob::git_filter_drivers(&root).unwrap()
        );
        assert_eq!(pre.filter_drivers, ["a.b", "lfs"]);
    }

    #[test]
    fn ignore_receipt_includeif_condition_kinds() {
        // (condition, certified). Git evaluates the condition; Bifrost only
        // decides whether it can witness what the condition depends on.
        for (condition, certified) in [
            ("gitdir:{home}/work/", true),
            ("gitdir:{home}/other/", true),
            ("gitdir:{home}/work", true),
            ("gitdir/i:{home}/WORK/", true),
            ("gitdir:./nowhere/", true),
            ("onbranch:main", true),
            ("onbranch:feature/", true),
            ("GITDIR:{home}/work/", false),
            ("ONBRANCH:main", false),
            ("hasconfig:remote.*.url:https://example.com/**", false),
            ("unknown:x", false),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let (home, root, _env) = includeif_repo(temp.path(), condition);
            let listing =
                collect_workspace_listing(&root, &AnalyzerOwnedPaths::new(&root)).unwrap();
            match (&listing.ignore_inputs, certified) {
                (Ok(inputs), true) => {
                    assert!(inputs.valid().unwrap(), "{condition}");
                    // The candidate file is recorded whether or not Git
                    // activated it.
                    write_file(&home, "inc.cfg", "[user]\n\tname = changed\n");
                    assert!(!inputs.valid().unwrap(), "{condition}");
                }
                (Err(error), false) => assert_eq!(
                    error.kind,
                    ignore_inputs::InputReceiptCause::Structural,
                    "{condition}: {error}"
                ),
                (other, _) => panic!("{condition}: unexpected {other:?}"),
            }
        }
    }

    #[test]
    fn ignore_receipt_includeif_onbranch_witnesses_head() {
        let temp = tempfile::tempdir().unwrap();
        let (_home, root, _env) = includeif_repo(temp.path(), "onbranch:main");
        let listing = collect_workspace_listing(&root, &AnalyzerOwnedPaths::new(&root)).unwrap();
        let inputs = listing.ignore_inputs.as_ref().unwrap();
        assert!(inputs.valid().unwrap());
        assert!(run_git(
            &root,
            &["symbolic-ref", "HEAD", "refs/heads/other"]
        ));
        assert!(!inputs.valid().unwrap(), "a branch switch changes onbranch");
        age_ignore_test_inputs(&root);
        let listing = collect_workspace_listing(&root, &AnalyzerOwnedPaths::new(&root)).unwrap();
        assert!(listing.ignore_inputs.as_ref().unwrap().valid().unwrap());
        // A detached HEAD never matches; it is still a different HEAD.
        assert!(run_git(
            &root,
            &["commit", "-q", "--allow-empty", "-m", "x"]
        ));
        age_ignore_test_inputs(&root);
        let listing = collect_workspace_listing(&root, &AnalyzerOwnedPaths::new(&root)).unwrap();
        let inputs = listing.ignore_inputs.as_ref().unwrap();
        assert!(run_git(&root, &["checkout", "-q", "--detach"]));
        assert!(!inputs.valid().unwrap());
    }

    #[test]
    #[hardwon("#13173: an intermediate symbolic reference changed onbranch without changing HEAD")]
    fn ignore_receipt_includeif_onbranch_symbolic_chains_are_structural() {
        for (initial, other) in [("main", "other"), ("other", "main")] {
            let temp = tempfile::tempdir().unwrap();
            let (_home, root, _env) = includeif_repo(temp.path(), "onbranch:main");
            assert!(run_git(
                &root,
                &["commit", "-q", "--allow-empty", "-m", "x"]
            ));
            assert!(run_git(&root, &["branch", "other"]));
            assert!(run_git(
                &root,
                &[
                    "symbolic-ref",
                    "refs/heads/alias",
                    &format!("refs/heads/{initial}")
                ]
            ));
            assert!(run_git(
                &root,
                &["symbolic-ref", "HEAD", "refs/heads/alias"]
            ));
            age_ignore_test_inputs(&root);
            assert_eq!(conditional_include_active(&root), initial == "main");
            let head = std::fs::read(root.join(".git/HEAD")).unwrap();
            let error = ignore_inputs::InputReceiptUnavailable::new(
                &root,
                ignore_inputs::git_pre_inputs(&root).unwrap_err(),
            );
            assert_eq!(error.kind, ignore_inputs::InputReceiptCause::Structural);
            assert!(run_git(
                &root,
                &[
                    "symbolic-ref",
                    "refs/heads/alias",
                    &format!("refs/heads/{other}")
                ]
            ));
            assert_eq!(std::fs::read(root.join(".git/HEAD")).unwrap(), head);
            assert_eq!(conditional_include_active(&root), other == "main");
        }
    }

    #[test]
    #[hardwon(
        "#13173: a direct or absent branch ref became symbolic without invalidating onbranch"
    )]
    fn ignore_receipt_includeif_onbranch_branch_ref_transitions() {
        for storage in ["loose", "packed", "unborn"] {
            for (initial, other) in [("main", "other"), ("other", "main")] {
                let temp = tempfile::tempdir().unwrap();
                let (_home, root, _env) = includeif_repo(temp.path(), "onbranch:main");
                if storage != "unborn" {
                    assert!(run_git(
                        &root,
                        &["commit", "-q", "--allow-empty", "-m", "x"]
                    ));
                    assert!(run_git(&root, &["branch", "other"]));
                }
                assert!(run_git(
                    &root,
                    &["symbolic-ref", "HEAD", &format!("refs/heads/{initial}")]
                ));
                if storage == "packed" {
                    assert!(run_git(&root, &["pack-refs", "--all", "--prune"]));
                }
                age_ignore_test_inputs(&root);
                let listing = collect_workspace_files_with_omissions(&root).unwrap();
                let inputs = listing.ignore_inputs.as_ref().unwrap();
                assert!(inputs.valid().unwrap());
                assert_eq!(conditional_include_active(&root), initial == "main");
                let head = std::fs::read(root.join(".git/HEAD")).unwrap();
                let index = crate::content_digest::stat_identity(&root.join(".git/index")).unwrap();
                assert!(run_git(
                    &root,
                    &[
                        "symbolic-ref",
                        &format!("refs/heads/{initial}"),
                        &format!("refs/heads/{other}")
                    ]
                ));
                assert_eq!(std::fs::read(root.join(".git/HEAD")).unwrap(), head);
                assert_eq!(
                    crate::content_digest::stat_identity(&root.join(".git/index")).unwrap(),
                    index
                );
                assert_eq!(conditional_include_active(&root), other == "main");
                assert!(!inputs.valid().unwrap(), "{storage}: {initial} -> {other}");
                let error = ignore_inputs::InputReceiptUnavailable::new(
                    &root,
                    ignore_inputs::git_pre_inputs(&root).unwrap_err(),
                );
                assert_eq!(error.kind, ignore_inputs::InputReceiptCause::Structural);
            }
        }
    }

    #[test]
    fn ignore_receipt_includeif_gitdir_ignores_branch_switch() {
        let temp = tempfile::tempdir().unwrap();
        let (_home, root, _env) = includeif_repo(temp.path(), "gitdir:{home}/work/");
        assert!(run_git(
            &root,
            &["commit", "-q", "--allow-empty", "-m", "x"]
        ));
        age_ignore_test_inputs(&root);
        let listing = collect_workspace_listing(&root, &AnalyzerOwnedPaths::new(&root)).unwrap();
        let inputs = listing.ignore_inputs.as_ref().unwrap();
        assert!(run_git(&root, &["checkout", "-q", "-b", "other"]));
        assert!(
            inputs.valid().unwrap(),
            "HEAD is not an input without onbranch"
        );
    }

    #[test]
    fn ignore_receipt_includeif_reftable_onbranch_is_structural() {
        let temp = tempfile::tempdir().unwrap();
        let (_home, root, _env) = includeif_repo(temp.path(), "onbranch:main");
        std::fs::remove_dir_all(root.join(".git")).unwrap();
        if !run_git(
            &root,
            &["init", "-q", "--ref-format=reftable", "-b", "main"],
        ) {
            return; // Git older than 2.45
        }
        age_ignore_test_inputs(&root);
        // libgit2 cannot open reftable repositories, so discovery fails before
        // the onbranch reftable check; the fallback is uncertified either way.
        assert!(ignore_inputs::git_pre_inputs(&root).is_err());
    }

    #[test]
    fn ignore_receipt_includeif_cycle_is_structural() {
        let temp = tempfile::tempdir().unwrap();
        let (home, root, _env) = includeif_repo(temp.path(), "gitdir:{home}/work/");
        write_file(
            &home,
            "inc.cfg",
            &format!("[include]\n\tpath = {}\n", forward(&home.join("inc.cfg"))),
        );
        age_ignore_test_inputs(&root);
        // Active global include cycles fail libgit2 discovery before git_pre_inputs.
        assert!(ignore_inputs::git_pre_inputs(&root).is_err());

        // A cycle in config.worktree passes libgit2 discovery and reaches git config
        // (exit 128 -> Structural).
        write_file(&home, "inc.cfg", "[user]\n\tname = ok\n");
        assert!(run_git(
            &root,
            &["config", "extensions.worktreeConfig", "true"]
        ));
        let wt_cfg = root.join(".git/config.worktree");
        std::fs::write(
            &wt_cfg,
            format!("[include]\n\tpath = {}\n", forward(&wt_cfg)),
        )
        .unwrap();
        age_ignore_test_inputs(&root);
        let error = ignore_inputs::InputReceiptUnavailable::new(
            &root,
            ignore_inputs::git_pre_inputs(&root).unwrap_err(),
        );
        assert_eq!(
            error.kind,
            ignore_inputs::InputReceiptCause::Structural,
            "{error}"
        );
    }

    #[test]
    fn ignore_receipt_includeif_unreadable_include_is_structural() {
        for (condition, active) in [
            ("gitdir:{home}/work/", true),
            ("gitdir:{home}/nowhere/", false),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let (home, root, _env) = includeif_repo(temp.path(), condition);
            let inc = home.join("inc.cfg");
            let check_structural = |active: bool, label: &str| {
                age_ignore_test_inputs(&root);
                let error = if active {
                    // When active, git status itself refuses the broken config;
                    // git_pre_inputs still classifies the receipt error structurally.
                    ignore_inputs::InputReceiptUnavailable::new(
                        &root,
                        ignore_inputs::git_pre_inputs(&root).unwrap_err(),
                    )
                } else {
                    collect_workspace_listing(&root, &AnalyzerOwnedPaths::new(&root))
                        .unwrap()
                        .ignore_inputs
                        .unwrap_err()
                };
                assert_eq!(
                    error.kind,
                    ignore_inputs::InputReceiptCause::Structural,
                    "{label} ({condition}): {error}"
                );
            };
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&inc, std::fs::Permissions::from_mode(0o000)).unwrap();
                if std::fs::File::open(&inc).is_err() {
                    check_structural(active, "chmod 000");
                } else {
                    // Root can read a 000-mode file. Linux CI runs this suite
                    // as a non-root user and exercises this case there; the
                    // symlink loop below covers the discovery path as root.
                    eprintln!(
                        "skipping chmod 000 include case: the test process can read a 000-mode file"
                    );
                }
                std::fs::set_permissions(&inc, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            // Also verify a deterministic non-NotFound read error under root/Windows.
            std::fs::remove_file(&inc).unwrap();
            std::fs::create_dir(&inc).unwrap();
            check_structural(active, "directory include");
            #[cfg(unix)]
            {
                // A self-referential include is a non-NotFound read error that
                // root cannot bypass, so the discovery failure is exercised
                // when the chmod 000 case above is skipped.
                std::fs::remove_dir(&inc).unwrap();
                std::os::unix::fs::symlink(&inc, &inc).unwrap();
                check_structural(active, "symlink loop include");
                std::fs::remove_file(&inc).unwrap();
            }
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#13173: probing an inactive conditional include blocked indefinitely on a FIFO")]
    fn ignore_receipt_includeif_inactive_fifo_is_structural() {
        const CHILD: &str = "BIFROST_TEST_INACTIVE_INCLUDE_FIFO_CHILD";
        if std::env::var_os(CHILD).is_none() {
            // Bound the child so the pre-fix blocking open cannot hang this
            // regression or leave an abandoned reader thread behind.
            let output = crate::process::run_bounded_process(
                &crate::process::BoundedProcessRequest {
                    program: std::env::current_exe().unwrap().into_os_string(),
                    args: [
                        "--exact",
                        "analyzer::project::tests::ignore_receipt_includeif_inactive_fifo_is_structural",
                        "--nocapture",
                    ]
                    .map(Into::into)
                    .to_vec(),
                    env: vec![(CHILD.into(), "1".into())],
                    clear_env: false,
                    cwd: std::env::current_dir().unwrap(),
                    stdin: None,
                    timeout: Duration::from_secs(30),
                    stdout_limit: usize::MAX,
                    stderr_limit: usize::MAX,
                    description: "inactive include FIFO receipt regression child".into(),
                },
                || false,
            )
            .unwrap();
            assert!(output.status.success(), "{output:?}");
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let (home, root, _env) = includeif_repo(temp.path(), "gitdir:{home}/nowhere/");
        let include = home.join("inc.cfg");
        std::fs::remove_file(&include).unwrap();
        let output = std::process::Command::new("mkfifo")
            .arg(include)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(!conditional_include_active(&root));
        let error = ignore_inputs::InputReceiptUnavailable::new(
            &root,
            ignore_inputs::git_pre_inputs(&root).unwrap_err(),
        );
        assert_eq!(error.kind, ignore_inputs::InputReceiptCause::Structural);
        assert!(
            error.cause.to_string().contains("not a regular file"),
            "{error}"
        );
    }

    #[test]
    #[hardwon("#13173: onbranch receipts missed linked-worktree gitfile repository selection")]
    fn ignore_receipt_includeif_linked_worktree_records_gitfile() {
        for condition in [
            "gitdir:{home}/work/repo/.git/worktrees/linked_match",
            "onbranch:wt1",
        ] {
            let temp = tempfile::tempdir().unwrap();
            let (home, root, _env) = includeif_repo(temp.path(), condition);
            assert!(run_git(&root, &["add", "visible.rs"]));
            assert!(run_git(&root, &["commit", "-q", "-m", "x"]));
            let linked = home.join("linked_match");
            let other = home.join("linked_other");
            assert!(run_git(
                &root,
                &[
                    "worktree",
                    "add",
                    "-q",
                    "-B",
                    "wt1",
                    linked.to_str().unwrap()
                ]
            ));
            assert!(run_git(
                &root,
                &[
                    "worktree",
                    "add",
                    "-q",
                    "-B",
                    "wt2",
                    other.to_str().unwrap()
                ]
            ));
            let match_gitfile = std::fs::read(linked.join(".git")).unwrap();
            let nonmatch_gitfile = std::fs::read(other.join(".git")).unwrap();
            let match_backlink = root.join(".git/worktrees/linked_match/gitdir");
            let other_backlink = root.join(".git/worktrees/linked_other/gitdir");
            let linked_dot_git = std::fs::read(&match_backlink).unwrap();
            age_ignore_test_inputs(&linked);
            // Repointing the gitfile changes which worktree matches.
            let listing =
                collect_workspace_listing(&linked, &AnalyzerOwnedPaths::new(&linked)).unwrap();
            let inputs = listing.ignore_inputs.as_ref().unwrap();
            assert!(inputs.valid().unwrap());
            assert!(conditional_include_active(&linked));
            std::fs::write(&other_backlink, &linked_dot_git).unwrap();
            std::fs::write(linked.join(".git"), &nonmatch_gitfile).unwrap();
            assert!(!conditional_include_active(&linked));
            assert!(
                !inputs.valid().unwrap(),
                "repointing .git from a match to a non-match invalidates {condition}"
            );
            // The inactive condition must also be witnessed before it matches.
            age_ignore_test_inputs(&linked);
            let listing =
                collect_workspace_listing(&linked, &AnalyzerOwnedPaths::new(&linked)).unwrap();
            let inputs = listing.ignore_inputs.as_ref().unwrap();
            assert!(inputs.valid().unwrap());
            std::fs::write(&match_backlink, &linked_dot_git).unwrap();
            std::fs::write(linked.join(".git"), &match_gitfile).unwrap();
            assert!(conditional_include_active(&linked));
            assert!(
                !inputs.valid().unwrap(),
                "repointing .git from a non-match to a match invalidates {condition}"
            );
            if condition == "onbranch:wt1" {
                // Branch refs belong to the common directory, not the selected
                // linked worktree's private HEAD/index directory.
                age_ignore_test_inputs(&linked);
                let listing = collect_workspace_files_with_omissions(&linked).unwrap();
                let inputs = listing.ignore_inputs.as_ref().unwrap();
                assert!(inputs.valid().unwrap());
                assert!(run_git(
                    &root,
                    &["symbolic-ref", "refs/heads/wt1", "refs/heads/wt2"]
                ));
                assert!(!conditional_include_active(&linked));
                assert!(!inputs.valid().unwrap());
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn ignore_receipt_includeif_gitdir_realpath_witness() {
        let temp = tempfile::tempdir().unwrap();
        let (home, root, _env) = includeif_repo(temp.path(), "gitdir:{home}/work/");
        let real = home.join("real");
        std::fs::rename(home.join("work"), &real).unwrap();
        std::os::unix::fs::symlink(&real, home.join("work")).unwrap();
        age_ignore_test_inputs(&root);
        let listing = collect_workspace_listing(&root, &AnalyzerOwnedPaths::new(&root)).unwrap();
        let inputs = listing.ignore_inputs.as_ref().unwrap();
        assert!(inputs.valid().unwrap());
        let other = home.join("other");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::rename(&real, other.join("repo-parent")).unwrap();
        std::fs::create_dir_all(other.join("repo-parent")).unwrap();
        std::fs::remove_file(home.join("work")).unwrap();
        std::os::unix::fs::symlink(other.join("repo-parent"), home.join("work")).unwrap();
        assert!(
            !inputs.valid().unwrap(),
            "retargeted ancestor changes the realpath"
        );
    }

    #[cfg(unix)]
    struct ConditionalWorktrees {
        home: PathBuf,
        main: PathBuf,
        root: PathBuf,
        other_gitdir: PathBuf,
        new_selector: PathBuf,
        _environment: IgnoreTestEnvironment,
    }

    #[cfg(unix)]
    fn conditional_worktrees(temp: &Path) -> ConditionalWorktrees {
        let (home, main, environment) = includeif_repo(temp, "onbranch:wt1");
        assert!(run_git(&main, &["add", "visible.rs"]));
        assert!(run_git(&main, &["commit", "-q", "-m", "x"]));
        let root = home.join("selected");
        let other = home.join("alternate");
        for (branch, path) in [("wt1", &root), ("wt2", &other)] {
            assert!(run_git(
                &main,
                &[
                    "worktree",
                    "add",
                    "-q",
                    "-B",
                    branch,
                    path.to_str().unwrap()
                ]
            ));
            write_file(path, ".gitignore", "first.rs\nother.rs\n");
            write_file(path, "first.rs", "fn first() {}\n");
            write_file(path, "other.rs", "fn other() {}\n");
            write_file(path, "hidden.rs", "fn hidden() {}\n");
            let repo = git2::Repository::discover(path).unwrap();
            let mut index = repo.index().unwrap();
            index
                .add_path(Path::new(if branch == "wt1" {
                    "first.rs"
                } else {
                    "other.rs"
                }))
                .unwrap();
            index.write().unwrap();
        }
        write_file(
            &home,
            "inc.cfg",
            &format!(
                "[user]\n\tname = included\n[core]\n\texcludesFile = {}\n",
                forward(&home.join("rules"))
            ),
        );
        write_file(&home, "rules", "hidden.rs\n");
        let old_gitdir = git2::Repository::discover(&root)
            .unwrap()
            .path()
            .to_path_buf();
        let other_gitdir = git2::Repository::discover(&other)
            .unwrap()
            .path()
            .to_path_buf();
        // Both private repositories now select the same physical workdir,
        // while retaining different HEADs and actual index memberships.
        std::fs::write(
            other_gitdir.join("gitdir"),
            std::fs::read(old_gitdir.join("gitdir")).unwrap(),
        )
        .unwrap();
        let old_selector = home.join("old-selector");
        let new_selector = home.join("new-selector");
        std::fs::write(&old_selector, std::fs::read(root.join(".git")).unwrap()).unwrap();
        std::fs::write(&new_selector, std::fs::read(other.join(".git")).unwrap()).unwrap();
        std::fs::remove_file(root.join(".git")).unwrap();
        std::os::unix::fs::symlink(old_selector, root.join(".git")).unwrap();
        ConditionalWorktrees {
            home,
            main,
            root,
            other_gitdir,
            new_selector,
            _environment: environment,
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#13173: a directory alias inside an unchanged regular gitfile left the cached listing on its old repository"
    )]
    fn ignore_receipt_includeif_gitfile_directory_alias_updates_cached_listing() {
        for nested in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let fixture = conditional_worktrees(temp.path());
            let old_repo = git2::Repository::discover(&fixture.root).unwrap();
            let old_gitdir = old_repo.path().to_path_buf();
            let choice = fixture.home.join("choice");
            std::os::unix::fs::symlink(&old_gitdir, &choice).unwrap();
            let gitfile = fixture.root.join(".git");
            std::fs::remove_file(&gitfile).unwrap();
            std::fs::write(&gitfile, format!("gitdir: {}\n", forward(&choice))).unwrap();
            assert!(std::fs::symlink_metadata(&gitfile).unwrap().is_file());
            let workspace = if nested {
                fixture.root.join("nested")
            } else {
                fixture.root.clone()
            };
            write_file(&workspace, "anchor.txt", "keep the subtree represented\n");
            write_file(&workspace, "hidden.rs", "fn hidden() {}\n");
            let cache = WorkspaceFileListingCache::new(workspace.clone());
            receipt_update(&cache);
            let hidden = ProjectFile::new(&workspace, "hidden.rs");
            assert!(conditional_include_active(&fixture.root));
            assert!(!cache.files().unwrap().contains(&hidden));
            let inputs = cache
                .cached
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .ignore_inputs
                .clone()
                .unwrap();
            assert!(inputs.valid().unwrap());
            let gitfile_bytes = std::fs::read(&gitfile).unwrap();
            let gitfile_identity = crate::content_digest::stat_identity(&gitfile).unwrap();
            assert_eq!(
                old_gitdir,
                git2::Repository::discover(&workspace).unwrap().path()
            );
            let tracked = || {
                let output = ignore_inputs::git(
                    &fixture.root,
                    &["ls-files", "--cached", "--", "first.rs", "other.rs"],
                )
                .unwrap();
                assert!(output.status.success(), "{output:?}");
                output.stdout
            };
            assert_eq!(tracked(), b"first.rs\n");
            std::fs::remove_file(&choice).unwrap();
            std::os::unix::fs::symlink(&fixture.other_gitdir, &choice).unwrap();
            assert_eq!(std::fs::read(&gitfile).unwrap(), gitfile_bytes);
            assert_eq!(
                crate::content_digest::stat_identity(&gitfile).unwrap(),
                gitfile_identity
            );
            // The old receipt's complete file-identity census still agrees;
            // only the opaque directory alias inside the gitfile changed.
            inputs.assert_recorded_file_identities_unchanged();
            let selected = git2::Repository::discover(&workspace).unwrap();
            assert_eq!(selected.path(), fixture.other_gitdir);
            assert_eq!(selected.workdir(), Some(fixture.root.as_path()));
            assert!(!conditional_include_active(&fixture.root));
            assert_eq!(tracked(), b"other.rs\n");
            cache.revalidate_symlink_omissions(&BTreeSet::new());
            let files = cache.files().unwrap();
            assert!(
                files.contains(&hidden),
                "cached engine must follow gitfile alias, nested={nested}"
            );
            if !nested {
                assert!(!files.contains(&ProjectFile::new(&workspace, "first.rs")));
                assert!(files.contains(&ProjectFile::new(&workspace, "other.rs")));
            }
            // Keep the actual product assertion ahead of the internal guard
            // assertion, so removing only warm rediscovery proves stale output.
            assert!(!inputs.valid().unwrap());
            inputs.assert_recorded_file_identities_unchanged();
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#13173: canonicalizing the requested root erased a same-repository subtree alias dependency"
    )]
    fn ignore_receipt_includeif_requested_root_alias_updates_cached_listing() {
        let temp = tempfile::tempdir().unwrap();
        let (home, root, _environment) = includeif_repo(temp.path(), "onbranch:main");
        let left = root.join("left");
        let right = root.join("right");
        write_file(&left, "first.rs", "fn first() {}\n");
        write_file(&right, "other.rs", "fn other() {}\n");
        let requested = home.join("requested");
        std::os::unix::fs::symlink(&left, &requested).unwrap();
        let cache = WorkspaceFileListingCache::new(requested.clone());
        receipt_update(&cache);
        let first = ProjectFile::new(&requested, "first.rs");
        let other = ProjectFile::new(&requested, "other.rs");
        assert!(cache.files().unwrap().contains(&first));
        let inputs = cache
            .cached
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .ignore_inputs
            .clone()
            .unwrap();
        assert!(inputs.valid().unwrap());
        let before = git2::Repository::discover(&requested).unwrap();
        std::fs::remove_file(&requested).unwrap();
        std::os::unix::fs::symlink(&right, &requested).unwrap();
        let after = git2::Repository::discover(&requested).unwrap();
        assert_eq!(before.path(), after.path());
        assert_eq!(before.commondir(), after.commondir());
        assert_eq!(before.workdir(), after.workdir());
        inputs.assert_recorded_file_identities_unchanged();
        cache.revalidate_symlink_omissions(&BTreeSet::new());
        let files = cache.files().unwrap();
        assert!(
            files.contains(&other),
            "cached engine must follow the requested subtree alias"
        );
        assert!(!files.contains(&first));
        assert!(!inputs.valid().unwrap());
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#13173: late gitfile sampling certified different repository selections for inputs and index"
    )]
    fn ignore_receipt_includeif_repository_selection_capture_is_consistent() {
        struct ResetDiscoveryHooks;
        impl Drop for ResetDiscoveryHooks {
            fn drop(&mut self) {
                AFTER_GIT_INPUT_REPOSITORY_DISCOVERY.with(|hook| *hook.borrow_mut() = None);
                AFTER_GIT_LISTING_REPOSITORY_DISCOVERY.with(|hook| *hook.borrow_mut() = None);
            }
        }
        let _reset_hooks = ResetDiscoveryHooks;
        for stage in ["input", "listing"] {
            let temp = tempfile::tempdir().unwrap();
            let fixture = conditional_worktrees(temp.path());
            let workspace = if stage == "input" {
                fixture.root.clone()
            } else {
                fixture.root.join("nested")
            };
            write_file(
                &workspace,
                "anchor.txt",
                "keep the native listing representable\n",
            );
            write_file(&workspace, "hidden.rs", "fn hidden() {}\n");
            age_ignore_test_inputs(&fixture.root);
            assert!(conditional_include_active(&fixture.root));
            let tracked = || {
                let output = ignore_inputs::git(
                    &fixture.root,
                    &["ls-files", "--cached", "--", "first.rs", "other.rs"],
                )
                .unwrap();
                assert!(output.status.success(), "{output:?}");
                output.stdout
            };
            assert_eq!(tracked(), b"first.rs\n");
            let link = fixture.root.join(".git");
            let selector = fixture.new_selector.clone();
            let hook = if stage == "input" {
                &AFTER_GIT_INPUT_REPOSITORY_DISCOVERY
            } else {
                &AFTER_GIT_LISTING_REPOSITORY_DISCOVERY
            };
            hook.with(|slot| {
                let mut slot = slot.borrow_mut();
                assert!(slot.is_none());
                *slot = Some(Box::new(move || {
                    std::fs::remove_file(&link).unwrap();
                    std::os::unix::fs::symlink(selector, link).unwrap();
                    // The target files predate the request. Age the symlink
                    // parent proxy too, exposing ordering rather than recency.
                    std::thread::sleep(Duration::from_millis(2100));
                }));
            });
            let listing = collect_workspace_files_with_omissions(&workspace).unwrap();
            assert!(!conditional_include_active(&fixture.root));
            assert_eq!(tracked(), b"other.rs\n");
            let error = listing.ignore_inputs.unwrap_err();
            assert_eq!(error.kind, ignore_inputs::InputReceiptCause::Transient);
            assert!(
                error
                    .cause
                    .to_string()
                    .contains("repository selection changed"),
                "{stage}: {error}"
            );
            let stable = collect_workspace_files_with_omissions(&workspace).unwrap();
            let inputs = stable.ignore_inputs.as_ref().unwrap();
            assert!(inputs.valid().unwrap());
            assert!(
                stable
                    .files
                    .contains(&ProjectFile::new(&workspace, "hidden.rs"))
            );
            assert_eq!(
                git2::Repository::discover(&fixture.root).unwrap().path(),
                fixture.other_gitdir
            );
            if stage == "input" {
                assert!(run_git(
                    &fixture.root,
                    &["symbolic-ref", "HEAD", "refs/heads/wt1"]
                ));
                assert!(conditional_include_active(&fixture.root));
            } else {
                let repo = git2::Repository::discover(&fixture.root).unwrap();
                let mut index = repo.index().unwrap();
                index.remove_path(Path::new("other.rs")).unwrap();
                index.add_path(Path::new("first.rs")).unwrap();
                index.write().unwrap();
                assert_eq!(tracked(), b"first.rs\n");
            }
            assert!(
                !inputs.valid().unwrap(),
                "the newly selected {stage} owner is witnessed"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#13173: a linked commondir selector redirected refs without changing private HEAD or index"
    )]
    fn ignore_receipt_includeif_commondir_redirect_updates_cached_listing() {
        let temp = tempfile::tempdir().unwrap();
        let fixture = conditional_worktrees(temp.path());
        let alternate = fixture.home.join("alternate-common");
        assert!(run_git(
            &fixture.main,
            &[
                "clone",
                "-q",
                "--shared",
                "--no-checkout",
                fixture.main.to_str().unwrap(),
                alternate.to_str().unwrap()
            ]
        ));
        let main_repo = git2::Repository::discover(&fixture.main).unwrap();
        let alternate_repo = git2::Repository::discover(&alternate).unwrap();
        std::fs::write(
            alternate_repo.path().join("config"),
            std::fs::read(main_repo.path().join("config")).unwrap(),
        )
        .unwrap();
        let oid = main_repo.head().unwrap().target().unwrap();
        alternate_repo
            .reference("refs/heads/wt2", oid, true, "fixture")
            .unwrap();
        alternate_repo
            .reference_symbolic("refs/heads/wt1", "refs/heads/wt2", true, "fixture")
            .unwrap();
        let private = git2::Repository::discover(&fixture.root)
            .unwrap()
            .path()
            .to_path_buf();
        let cache = WorkspaceFileListingCache::new(fixture.root.clone());
        receipt_update(&cache);
        let hidden = ProjectFile::new(&fixture.root, "hidden.rs");
        assert!(conditional_include_active(&fixture.root));
        assert!(!cache.files().unwrap().contains(&hidden));
        let paths = [private.join("HEAD"), private.join("index")];
        let before = paths
            .each_ref()
            .map(|path| crate::content_digest::stat_identity(path).unwrap());
        // Write a controlled selector value obtained from libgit2, without
        // interpreting raw reference or gitfile syntax in the producer.
        std::fs::write(
            private.join("commondir"),
            format!("{}\n", forward(alternate_repo.path())),
        )
        .unwrap();
        assert_eq!(
            before,
            paths
                .each_ref()
                .map(|path| crate::content_digest::stat_identity(path).unwrap())
        );
        assert!(!conditional_include_active(&fixture.root));
        cache.revalidate_symlink_omissions(&BTreeSet::new());
        assert!(cache.files().unwrap().contains(&hidden));
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#13173: legacy HEAD and branch symlinks changed onbranch while followed identities stayed equal"
    )]
    fn ignore_receipt_includeif_legacy_reference_symlinks_update_cached_listing() {
        for placement in ["HEAD-alias", "HEAD", "refs/heads/alias"] {
            let temp = tempfile::tempdir().unwrap();
            let (home, root, _env) = includeif_repo(temp.path(), "onbranch:main");
            assert!(run_git(
                &root,
                &["commit", "-q", "--allow-empty", "-m", "x"]
            ));
            let gitdir = root.join(".git");
            let main = gitdir.join("refs/heads/main");
            let other = gitdir.join("refs/heads/other");
            std::fs::hard_link(&main, &other).unwrap();
            let link = gitdir.join(if placement == "HEAD-alias" {
                "HEAD"
            } else {
                placement
            });
            if placement.starts_with("HEAD") {
                std::fs::remove_file(&link).unwrap();
                if placement == "HEAD-alias" {
                    std::os::unix::fs::symlink("main", gitdir.join("refs/heads/alias")).unwrap();
                }
            } else {
                // Make qualified legacy branch symlinks valid both as Git
                // ref names and as filesystem paths. All targets share an OID
                // and a real inode; no ref text is parsed by the fixture.
                let physical = gitdir.join("refs/heads/refs/heads");
                std::fs::create_dir_all(&physical).unwrap();
                for name in ["main", "other"] {
                    std::fs::hard_link(&main, physical.join(name)).unwrap();
                }
                assert!(run_git(
                    &root,
                    &["symbolic-ref", "HEAD", "refs/heads/alias"]
                ));
            }
            std::os::unix::fs::symlink("refs/heads/main", &link).unwrap();
            write_file(
                &home,
                "inc.cfg",
                &format!(
                    "[user]\n\tname = included\n[core]\n\texcludesFile = {}\n",
                    forward(&home.join("rules"))
                ),
            );
            write_file(&home, "rules", "hidden.rs\n");
            write_file(&root, "hidden.rs", "fn hidden() {}\n");
            let cache = WorkspaceFileListingCache::new(root.clone());
            receipt_update(&cache);
            let hidden = ProjectFile::new(&root, "hidden.rs");
            assert!(conditional_include_active(&root));
            assert!(!cache.files().unwrap().contains(&hidden));
            let receipt = cache
                .cached
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .ignore_inputs
                .clone();
            let paths = [
                gitdir.join("HEAD"),
                main,
                other,
                gitdir.join("index"),
                link.clone(),
            ];
            let before = paths
                .each_ref()
                .map(|path| crate::content_digest::stat_identity(path).unwrap());
            let canonical_before = std::fs::canonicalize(&link).unwrap();
            std::fs::remove_file(&link).unwrap();
            let target = if placement == "HEAD-alias" {
                "refs/heads/alias"
            } else {
                "refs/heads/other"
            };
            std::os::unix::fs::symlink(target, &link).unwrap();
            assert_eq!(
                before,
                paths
                    .each_ref()
                    .map(|path| crate::content_digest::stat_identity(path).unwrap())
            );
            if placement == "HEAD-alias" {
                assert_eq!(std::fs::canonicalize(&link).unwrap(), canonical_before);
            }
            assert!(!conditional_include_active(&root));
            cache.revalidate_symlink_omissions(&BTreeSet::new());
            assert!(
                cache.files().unwrap().contains(&hidden),
                "cached engine selection must follow {placement}"
            );
            // Check product output first: removing only the refusal must fail
            // on stale cached visibility, not an internal certificate assertion.
            let error = receipt.unwrap_err();
            assert_eq!(error.kind, ignore_inputs::InputReceiptCause::Structural);
            assert!(
                error
                    .cause
                    .to_string()
                    .contains("filesystem-symlink reference"),
                "{error}"
            );
            if placement == "refs/heads/alias" {
                std::fs::remove_file(&link).unwrap();
                std::os::unix::fs::symlink("missing", &link).unwrap();
                let error = ignore_inputs::InputReceiptUnavailable::new(
                    &root,
                    ignore_inputs::git_pre_inputs(&root).unwrap_err(),
                );
                assert_eq!(error.kind, ignore_inputs::InputReceiptCause::Structural);
                assert!(
                    error
                        .cause
                        .to_string()
                        .contains("filesystem-symlink reference"),
                    "{error}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#13173: packed-ref errors changed onbranch inputs without invalidating the receipt")]
    fn ignore_receipt_includeif_packed_ref_errors_invalidate() {
        for storage in ["packed", "unborn"] {
            let temp = tempfile::tempdir().unwrap();
            let (_home, root, _env) = includeif_repo(temp.path(), "onbranch:main");
            if storage == "packed" {
                assert!(run_git(
                    &root,
                    &["commit", "-q", "--allow-empty", "-m", "x"]
                ));
                assert!(run_git(&root, &["pack-refs", "--all", "--prune"]));
            }
            age_ignore_test_inputs(&root);
            let listing = collect_workspace_files_with_omissions(&root).unwrap();
            let inputs = listing.ignore_inputs.as_ref().unwrap();
            assert!(inputs.valid().unwrap(), "{storage}");
            let head = std::fs::read(root.join(".git/HEAD")).unwrap();
            write_file(&root, ".git/packed-refs", "invalid packed refs\n");
            assert_eq!(std::fs::read(root.join(".git/HEAD")).unwrap(), head);
            assert!(!run_git(&root, &["config", "--get", "user.name"]));
            assert!(
                !inputs.valid().unwrap(),
                "{storage}: packed-ref error must invalidate"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#13173: relative gitdir conditions lost canonical config origins across symlink retargets"
    )]
    fn ignore_receipt_includeif_relative_gitdir_origin_witness() {
        for condition in ["gitdir:./repo/", "gitdir/i:./REPO/"] {
            let temp = tempfile::tempdir().unwrap();
            let (home, root, _env) = includeif_repo(temp.path(), condition);
            let work = home.join("work");
            let other = home.join("other");
            std::fs::create_dir_all(&other).unwrap();
            let config = work.join("shared.cfg");
            std::fs::rename(home.join(".gitconfig"), &config).unwrap();
            std::fs::hard_link(&config, other.join("shared.cfg")).unwrap();
            let link = home.join("config-link");
            std::os::unix::fs::symlink(&work, &link).unwrap();
            let origin = link.join("shared.cfg");
            write_file(
                &home,
                ".gitconfig",
                &format!("[include]\n\tpath = {}\n", forward(&origin)),
            );
            write_file(
                &home,
                "inc.cfg",
                &format!(
                    "[core]\n\texcludesFile = {}\n",
                    forward(&home.join("rules"))
                ),
            );
            write_file(&home, "rules", "hidden.rs\n");
            write_file(&root, "hidden.rs", "fn hidden() {}\n");
            let hidden = ProjectFile::new(&root, "hidden.rs");
            let paths = [
                origin.clone(),
                home.join(".gitconfig"),
                home.join("inc.cfg"),
                home.join("rules"),
                root.join(".git/config"),
                root.join(".git/HEAD"),
            ];
            let git_hidden = || {
                let output = std::process::Command::new("git")
                    .current_dir(&root)
                    .args([
                        "ls-files",
                        "--others",
                        "--exclude-standard",
                        "--",
                        "hidden.rs",
                    ])
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{output:?}");
                output.stdout
            };
            // Capture both an active and an inactive relative condition.
            for (target, was_hidden) in [(&other, true), (&work, false)] {
                age_ignore_test_inputs(&root);
                let listing =
                    collect_workspace_listing(&root, &AnalyzerOwnedPaths::new(&root)).unwrap();
                let inputs = listing.ignore_inputs.as_ref().unwrap();
                assert!(inputs.valid().unwrap());
                assert_eq!(listing.files.contains(&hidden), !was_hidden);
                assert_eq!(git_hidden().is_empty(), was_hidden);
                let states = paths
                    .each_ref()
                    .map(|path| crate::content_digest::stat_identity(path).unwrap());
                let repository_location = root.join(".git").canonicalize().unwrap();
                std::fs::remove_file(&link).unwrap();
                std::os::unix::fs::symlink(target, &link).unwrap();
                assert_eq!(
                    states,
                    paths
                        .each_ref()
                        .map(|path| crate::content_digest::stat_identity(path).unwrap()),
                    "hardlinked config files preserve the recorded identities"
                );
                assert_eq!(
                    root.join(".git").canonicalize().unwrap(),
                    repository_location
                );
                assert_eq!(git_hidden().is_empty(), !was_hidden);
                assert!(
                    !inputs.valid().unwrap(),
                    "the config origin's canonical location changed: {condition}"
                );
                let refreshed =
                    collect_workspace_listing(&root, &AnalyzerOwnedPaths::new(&root)).unwrap();
                assert_eq!(refreshed.files.contains(&hidden), was_hidden);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#13173: a relative config origin activated unsampled nested conditions during capture"
    )]
    fn ignore_receipt_includeif_changed_condition_closure_is_uncertified() {
        // The hook is thread-local and consumed once. Also clear it on an
        // early return or panic before config enumeration reaches the hook.
        struct ResetConfigHook;
        impl Drop for ResetConfigHook {
            fn drop(&mut self) {
                AFTER_GIT_CONFIG_LIST.with(|hook| *hook.borrow_mut() = None);
            }
        }
        let _reset_hook = ResetConfigHook;
        let temp = tempfile::tempdir().unwrap();
        let (home, root, _env) = includeif_repo(temp.path(), "gitdir:./repo/");
        let work = home.join("work");
        let other = temp.path().join("other");
        let outer_parent = temp.path().join("outer-switch");
        let nested_parent = temp.path().join("nested-switch");
        for path in [&other, &outer_parent, &nested_parent] {
            std::fs::create_dir_all(path).unwrap();
        }
        // These symlink parents are outside home and the repository, so no
        // earlier absent config/rule candidate samples their directory stats.
        let outer_link = outer_parent.join("link");
        let nested_link = nested_parent.join("link");
        std::os::unix::fs::symlink(&other, &outer_link).unwrap();
        std::os::unix::fs::symlink(&work, &nested_link).unwrap();
        let outer_origin = outer_link.join("outer.cfg");
        let nested_origin = nested_link.join("nested.cfg");
        write_file(
            &work,
            "outer.cfg",
            &format!(
                "[includeIf \"gitdir:./repo/\"]\n\tpath = {}\n",
                forward(&nested_origin)
            ),
        );
        write_file(
            &work,
            "nested.cfg",
            &format!(
                "[includeIf \"gitdir:./repo/\"]\n\tpath = {}\n",
                forward(&home.join("inc.cfg"))
            ),
        );
        for name in ["outer.cfg", "nested.cfg"] {
            std::fs::hard_link(work.join(name), other.join(name)).unwrap();
        }
        write_file(
            &home,
            ".gitconfig",
            &format!("[include]\n\tpath = {}\n", forward(&outer_origin)),
        );
        write_file(
            &home,
            "inc.cfg",
            &format!(
                "[core]\n\texcludesFile = {}\n",
                forward(&home.join("rules"))
            ),
        );
        write_file(&home, "rules", "hidden.rs\n");
        write_file(&root, "hidden.rs", "fn hidden() {}\n");
        let hidden = ProjectFile::new(&root, "hidden.rs");
        let git_hides = || {
            let output =
                ignore_inputs::git(&root, &["check-ignore", "--quiet", "--", "hidden.rs"]).unwrap();
            assert!(matches!(output.status.code(), Some(0 | 1)), "{output:?}");
            output.status.success()
        };
        age_ignore_test_inputs(&root);
        assert!(!git_hides(), "the outer condition starts inactive");
        let activate_link = outer_link.clone();
        let activate_work = work.clone();
        AFTER_GIT_CONFIG_LIST.with(|hook| {
            let mut hook = hook.borrow_mut();
            assert!(hook.is_none());
            *hook = Some(Box::new(move || {
                std::fs::remove_file(&activate_link).unwrap();
                std::os::unix::fs::symlink(activate_work, activate_link).unwrap();
                // Model descheduling between config enumeration and its first
                // origin sample: the changed proxy ages out of confirmation.
                std::thread::sleep(Duration::from_millis(2100));
            }));
        });
        let listing = collect_workspace_files_with_omissions(&root).unwrap();
        assert!(git_hides());
        assert!(!listing.files.contains(&hidden));
        let error = listing.ignore_inputs.unwrap_err();
        assert_eq!(error.kind, ignore_inputs::InputReceiptCause::Transient);
        assert!(
            error
                .cause
                .to_string()
                .contains("Git config inputs changed during capture"),
            "{error}"
        );

        // A stable recapture witnesses the now-visible nested condition, even
        // though its files still have the original hardlinked identities.
        let stable = collect_workspace_files_with_omissions(&root).unwrap();
        assert_eq!(stable.files.contains(&hidden), !git_hides());
        let inputs = stable.ignore_inputs.as_ref().unwrap();
        assert!(inputs.valid().unwrap());
        let paths = [
            outer_origin.clone(),
            nested_origin.clone(),
            home.join(".gitconfig"),
            home.join("inc.cfg"),
            home.join("rules"),
            root.join(".git/config"),
            root.join(".git/HEAD"),
        ];
        let states = paths
            .each_ref()
            .map(|path| crate::content_digest::stat_identity(path).unwrap());
        let outer_location = outer_origin.canonicalize().unwrap();
        let repository_location = root.join(".git").canonicalize().unwrap();
        std::fs::remove_file(&nested_link).unwrap();
        std::os::unix::fs::symlink(&other, &nested_link).unwrap();
        assert_eq!(
            states,
            paths
                .each_ref()
                .map(|path| crate::content_digest::stat_identity(path).unwrap())
        );
        assert_eq!(outer_origin.canonicalize().unwrap(), outer_location);
        assert_eq!(
            root.join(".git").canonicalize().unwrap(),
            repository_location
        );
        assert!(!git_hides(), "only the nested condition became inactive");
        assert!(!inputs.valid().unwrap());
        let refreshed = collect_workspace_files_with_omissions(&root).unwrap();
        assert_eq!(refreshed.files.contains(&hidden), !git_hides());
    }

    #[test]
    fn ignore_receipt_includeif_warm_reuse_and_index_event() {
        let temp = tempfile::tempdir().unwrap();
        let (_home, root, _env) = includeif_repo(temp.path(), "gitdir:{home}/work/");
        write_file(&root, ".gitignore", "*.rs\n");
        write_file(&root, "ignored.rs", "fn f() {}\n");
        let cache = WorkspaceFileListingCache::new(root.clone());
        receipt_update(&cache);
        assert!(!cache.receipt_structurally_unknown());
        let walks = cache.walk_count();
        receipt_update(&cache);
        assert_eq!(cache.walk_count(), walks, "certified receipt is reused");
        let file = ProjectFile::new(&root, "ignored.rs");
        assert!(run_git(&root, &["add", "-f", "ignored.rs"]));
        receipt_update(&cache);
        assert!(cache.files().unwrap().contains(&file));
        assert_eq!(cache.walk_count(), walks + 1);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13071: unsupported split indexes must not certify unchanged membership"
    )]
    fn ignore_receipt_split_index_retries_listing() {
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        std::fs::write(root.join("main.rs"), "fn f() {}\n").unwrap();
        for args in [
            vec!["add", "main.rs"],
            vec!["update-index", "--split-index"],
        ] {
            let output = std::process::Command::new("git")
                .current_dir(&root)
                .args(args)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
        }
        let cache = WorkspaceFileListingCache::new(root);
        assert!(cache.files().is_err());
        let walks = cache.walk_count();
        cache.revalidate_symlink_omissions(&BTreeSet::new());
        assert!(cache.files().is_err());
        assert!(cache.walk_count() > walks);
    }

    // nextest isolates each test in a process; these variables are restored
    // before the temporary home is removed. Never invoke git config --global.

    fn capture_with_pre_known_change(
        change: impl FnOnce(PathBuf) + 'static,
    ) -> WorkspaceFileListing {
        let temp = tempfile::tempdir().unwrap();
        // Symlinked temp roots (macOS /var) keep the parent proxy by design.
        // Normalize the canonical root: on Windows it is verbatim (`\\?\C:\`),
        // and Git for Windows cannot open HOME or GIT_CONFIG_* paths with
        // that prefix, so git status fails before the capture is observed.
        let home = temp.path().canonicalize().unwrap().normalize().join("home");
        let _env = IgnoreTestEnvironment::new(&home);
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        write_file(&root, "visible.rs", "fn f() {}\n");
        write_file(&home, "system-config", "");
        write_file(&home, "ignore", "*.tmp\n");
        write_file(
            &home,
            ".gitconfig",
            &format!(
                "[core]\nexcludesFile = {}\n",
                git_config_path(&home.join("ignore"))
            ),
        );
        age_ignore_test_inputs(&root);
        BEFORE_IGNORE_INPUT_CAPTURE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || change(home)));
        });
        collect_workspace_listing(&root, &AnalyzerOwnedPaths::new(&root)).unwrap()
    }

    fn quiet_proxy_test_directory(case: &str) -> TempDir {
        // Certification needs stable ancestors too. Parallel tests churn the
        // default temp directory; use the existing quiet receipt-test tree.
        #[cfg(unix)]
        let base = PathBuf::from("/var/tmp/bifrost-ignore-receipt-tests/13309");
        #[cfg(windows)]
        let base = std::env::temp_dir()
            .parent()
            .expect("temporary directory has a parent")
            .join("bifrost-ignore-receipt-tests/13309");
        // Initialize every case before any capture so another case starting
        // does not change an ancestor shared with an active walk.
        for name in [
            "recent-parent",
            "parent-churn",
            "ancestor-change",
            "restored-mtime",
            "transient-rule",
            "harmless-rule",
            "retained-rule-directories",
        ] {
            std::fs::create_dir_all(base.join(name)).unwrap();
        }
        tempfile::Builder::new()
            .prefix("bifrost-receipt-test-")
            .tempdir_in(base.join(case))
            .unwrap()
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13309: churn in a workspace's parent directory refused the ignore-input receipt and printed to stderr"
    )]
    fn ignore_receipt_recent_stable_parent_certifies() {
        let temp = quiet_proxy_test_directory("recent-parent");
        let parent = temp.path().canonicalize().unwrap();
        let _env = IgnoreTestEnvironment::new(&parent.join("home"));
        let root = parent.join("workspace");
        write_file(&root, "visible.rs", "fn f() {}\n");
        age_ignore_test_inputs(&root);
        // Churn ends immediately before the pre-walk sample: recent is safe
        // when stable, whereas the previous two-second cutoff refused this.
        let sibling = parent.join("sibling");
        std::thread::spawn(move || {
            for _ in 0..100 {
                std::fs::write(&sibling, "churn").unwrap();
                std::fs::remove_file(&sibling).unwrap();
            }
        })
        .join()
        .unwrap();
        let modified = std::fs::metadata(&parent).unwrap().modified().unwrap();
        assert!(modified.elapsed().unwrap() < Duration::from_secs(2));
        let listing = collect_workspace_files_with_omissions(&root).unwrap();
        assert!(listing.ignore_inputs.is_ok(), "{:?}", listing.ignore_inputs);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13429: a busy parent directory above the workspace refused the ignore receipt"
    )]
    fn ignore_receipt_busy_parent_during_capture_certifies() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path().canonicalize().unwrap();
        let _env = IgnoreTestEnvironment::new(&parent.join("home"));
        let root = parent.join("workspace");
        write_file(&root, "visible.rs", "fn f() {}\n");
        age_ignore_test_inputs(&root);
        let stop = Arc::new(AtomicBool::new(false));
        let cycles = Arc::new(AtomicUsize::new(0));
        let worker_stop = Arc::clone(&stop);
        let worker_cycles = Arc::clone(&cycles);
        let sibling = parent.join("sibling");
        let worker = std::thread::spawn(move || {
            while !worker_stop.load(Ordering::SeqCst) {
                std::fs::write(&sibling, "churn").unwrap();
                std::fs::remove_file(&sibling).unwrap();
                worker_cycles.fetch_add(1, Ordering::SeqCst);
            }
        });
        while cycles.load(Ordering::SeqCst) == 0 {
            std::thread::yield_now();
        }
        BEFORE_IGNORE_INPUT_CAPTURE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                let before = cycles.load(Ordering::SeqCst);
                // Cross even coarse timestamp ticks after the pre-walk sample.
                std::thread::sleep(Duration::from_millis(2100));
                assert!(cycles.load(Ordering::SeqCst) > before);
            }));
        });
        let result = collect_workspace_files_with_omissions(&root);
        stop.store(true, Ordering::SeqCst);
        worker.join().unwrap();
        let listing = result.unwrap();
        assert!(listing.ignore_inputs.is_ok(), "{:?}", listing.ignore_inputs);
        assert!(
            listing
                .files
                .contains(&ProjectFile::new(&root, "visible.rs"))
        );
    }

    fn capture_transient_ancestor_rule(case: &str, rule: &'static str) -> WorkspaceFileListing {
        let temp = quiet_proxy_test_directory(case);
        // Normalize the canonical root: on Windows it is verbatim (`\\?\C:\`),
        // while the product's pre-known .gitignore chain uses the ordinary
        // spelling.
        let fixture = temp.path().canonicalize().unwrap().normalize();
        let _env = IgnoreTestEnvironment::new(&fixture.join("home"));
        let repository_root = fixture.join("repo");
        git2::Repository::init(&repository_root).unwrap();
        let parent = repository_root.join("middle");
        let root = parent.join("workspace");
        write_file(&root, "visible.rs", "fn f() {}\n");
        // Keep the native Git listing representable while visible.rs is ignored.
        write_file(&root, "anchor.txt", "anchor\n");
        age_ignore_test_inputs(&repository_root);
        let sibling = parent.join("recent-churn");
        std::fs::write(&sibling, "churn").unwrap();
        std::fs::remove_file(sibling).unwrap();
        let modified =
            filetime::FileTime::from_last_modification_time(&std::fs::metadata(&parent).unwrap());
        let _coarse_tick = ignore_inputs::coarse_proxy_for_test(&parent);
        let ignore = parent.join(".gitignore");
        let delete_ignore = ignore.clone();
        AFTER_WALK_IGNORE_INPUT_SAMPLE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::write(ignore, rule).unwrap();
            }));
        });
        BEFORE_IGNORE_INPUT_CAPTURE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::remove_file(delete_ignore).unwrap();
                filetime::set_file_mtime(parent, modified).unwrap();
            }));
        });
        collect_workspace_files_with_omissions(&root).unwrap()
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13475: a failed confirming listing failed setup although the first listing was complete"
    )]
    fn failed_confirmation_returns_first_complete_listing_uncertified() {
        let temp = quiet_proxy_test_directory("recent-parent");
        let parent = temp.path().canonicalize().unwrap();
        let _env = IgnoreTestEnvironment::new(&parent.join("home"));
        let root = parent.join("workspace");
        write_file(&root, "visible.rs", "fn f() {}\n");
        age_ignore_test_inputs(&root);
        let expected_files =
            collect_workspace_files_once(&root, None, &AnalyzerOwnedPaths::new(&root))
                .unwrap()
                .files;

        // Racy-proxy eligibility depends on filesystem timestamp precision and
        // which pre-known paths remain in scope. Force the one confirmation
        // branch directly so this regression stays deterministic.
        FORCE_LISTING_CONFIRMATION.with(|force| force.set(true));
        FAIL_LISTING_COLLECTION.with(|failure| {
            *failure.borrow_mut() = Some((2, "injected confirmation failure".to_owned()));
        });
        let listing = collect_workspace_files_with_omissions(&root).unwrap();
        assert_eq!(listing.files, expected_files);
        let error = listing.ignore_inputs.unwrap_err();
        assert!(
            error.to_string().contains("injected confirmation failure"),
            "{error}"
        );

        FAIL_LISTING_COLLECTION.with(|failure| {
            *failure.borrow_mut() = Some((1, "injected first listing failure".to_owned()));
        });
        let error = collect_workspace_files_with_omissions(&root).unwrap_err();
        assert!(
            error.to_string().contains("injected first listing failure"),
            "{error}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13309: a transient ancestor ignore rule read during capture was certified on a coarse-ctime filesystem"
    )]
    fn ignore_receipt_transient_ancestor_rule_returns_second_listing_uncertified() {
        let listing = capture_transient_ancestor_rule("transient-rule", "visible.rs\n");
        assert!(
            listing
                .files
                .iter()
                .any(|file| file.rel_path() == Path::new("visible.rs")),
            "missing visible.rs; receipt={:?}",
            listing.ignore_inputs
        );
        let error = listing.ignore_inputs.unwrap_err();
        assert!(
            error.to_string().contains("changed during confirmation"),
            "{error}"
        );
    }

    #[test]
    fn ignore_receipt_harmless_transient_ancestor_rule_can_certify() {
        let listing = capture_transient_ancestor_rule("harmless-rule", "does-not-exist\n");
        assert!(
            listing
                .files
                .iter()
                .any(|file| file.rel_path() == Path::new("visible.rs")),
            "missing visible.rs; receipt={:?}",
            listing.ignore_inputs
        );
        assert!(listing.ignore_inputs.is_ok(), "{:?}", listing.ignore_inputs);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13309: a transient global exclude read during capture escaped confirmation"
    )]
    fn ignore_receipt_transient_configured_global_rule_is_uncertified() {
        let temp = quiet_proxy_test_directory("transient-rule");
        // Normalize the canonical root: on Windows it is verbatim (`\\?\C:\`),
        // which the forward-slash config spelling below cannot express.
        let fixture = temp.path().canonicalize().unwrap().normalize();
        let home = fixture.join("home");
        let _env = IgnoreTestEnvironment::new(&home);
        let ignore = home.join("global-ignore");
        write_file(
            &home,
            ".gitconfig",
            &format!("[core]\nexcludesFile = {}\n", git_config_path(&ignore)),
        );
        let root = fixture.join("workspace");
        write_file(&root, "visible.rs", "fn f() {}\n");
        age_ignore_test_inputs(&root);
        write_file(&home, "recent-churn", "churn");
        let modified =
            filetime::FileTime::from_last_modification_time(&std::fs::metadata(&home).unwrap());
        let _coarse_tick = ignore_inputs::coarse_proxy_for_test(&home);
        let delete_ignore = ignore.clone();
        AFTER_WALK_IGNORE_INPUT_SAMPLE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::write(ignore, "visible.rs\n").unwrap();
            }));
        });
        BEFORE_IGNORE_INPUT_CAPTURE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::remove_file(delete_ignore).unwrap();
                filetime::set_file_mtime(home, modified).unwrap();
            }));
        });
        let listing = collect_workspace_files_with_omissions(&root).unwrap();
        assert!(
            listing
                .files
                .contains(&ProjectFile::new(&root, "visible.rs")),
            "missing visible.rs; receipt={:?}",
            listing.ignore_inputs
        );
        let error = listing.ignore_inputs.unwrap_err();
        assert!(
            error.to_string().contains("changed during confirmation"),
            "{error}"
        );
    }

    #[test]
    fn ignore_receipt_workspace_ignore_created_deleted_during_walk_refuses() {
        let temp = quiet_proxy_test_directory("ancestor-change");
        let parent = temp.path().canonicalize().unwrap();
        let _env = IgnoreTestEnvironment::new(&parent.join("home"));
        let root = parent.join("workspace");
        write_file(&root, "visible.rs", "fn f() {}\n");
        age_ignore_test_inputs(&root);
        let changed_root = root.clone();
        BEFORE_IGNORE_INPUT_CAPTURE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                // The hook is between the pre-walk sample and finish.
                std::thread::sleep(Duration::from_millis(2100));
                let ignore = changed_root.join(".gitignore");
                std::fs::write(&ignore, "*.rs\n").unwrap();
                std::fs::remove_file(ignore).unwrap();
            }));
        });
        assert!(
            collect_workspace_files_with_omissions(&root)
                .unwrap()
                .ignore_inputs
                .is_err()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13309: a same-tick candidate creation hidden by an unchanged proxy mtime must still invalidate"
    )]
    fn ignore_receipt_candidate_creation_with_restored_proxy_mtime_invalidates() {
        let temp = quiet_proxy_test_directory("restored-mtime");
        let parent = temp.path().canonicalize().unwrap();
        let _env = IgnoreTestEnvironment::new(&parent.join("home"));
        let root = parent.join("workspace");
        write_file(&root, "visible.rs", "fn f() {}\n");
        age_ignore_test_inputs(&root);
        let receipt = collect_workspace_files_with_omissions(&root)
            .unwrap()
            .ignore_inputs
            .unwrap();
        let before =
            filetime::FileTime::from_last_modification_time(&std::fs::metadata(&root).unwrap());
        std::fs::write(root.join(".gitignore"), "*.rs\n").unwrap();
        filetime::set_file_mtime(&root, before).unwrap();
        assert_eq!(
            filetime::FileTime::from_last_modification_time(&std::fs::metadata(&root).unwrap()),
            before
        );
        assert!(!receipt.valid().unwrap());
    }

    #[test]
    fn ignore_receipt_pre_known_config_modified_during_capture() {
        let listing = capture_with_pre_known_change(|home| {
            std::fs::write(home.join(".gitconfig"), "[core]\nexcludesFile = other\n").unwrap();
        });
        assert!(listing.ignore_inputs.is_err());
    }

    #[test]
    fn ignore_receipt_pre_known_config_replaced_during_capture() {
        let listing = capture_with_pre_known_change(|home| {
            let config = home.join(".gitconfig");
            std::fs::copy(&config, home.join("replacement")).unwrap();
            std::fs::rename(home.join("replacement"), config).unwrap();
        });
        assert!(listing.ignore_inputs.is_err());
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12752: a symlinked config redirected and restored during capture was certified"
    )]
    fn ignore_receipt_symlinked_config_redirected_during_capture() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap().join("home");
        let _env = IgnoreTestEnvironment::new(&home);
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        write_file(&root, "visible.rs", "fn f() {}\n");
        write_file(&home, "system-config", "");
        write_file(&home, "ignore", "*.tmp\n");
        write_file(
            &home,
            "real-config",
            &format!(
                "[core]\nexcludesFile = {}\n",
                git_config_path(&home.join("ignore"))
            ),
        );
        write_file(&home, "other-config", "[core]\nexcludesFile = other\n");
        let config = home.join(".gitconfig");
        std::os::unix::fs::symlink(home.join("real-config"), &config).unwrap();
        age_ignore_test_inputs(&root);
        // Redirect the link and restore it after the reader ran: the final
        // file's identity is unchanged, so only the link's directory shows it.
        BEFORE_IGNORE_INPUT_CAPTURE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::remove_file(&config).unwrap();
                std::os::unix::fs::symlink(home.join("other-config"), &config).unwrap();
                std::fs::remove_file(&config).unwrap();
                std::os::unix::fs::symlink(home.join("real-config"), &config).unwrap();
            }));
        });
        let listing = collect_workspace_listing(&root, &AnalyzerOwnedPaths::new(&root)).unwrap();
        assert!(listing.ignore_inputs.is_err());
    }

    #[test]
    fn ignore_receipt_pre_known_config_renamed_aside_and_back_during_capture() {
        // The original inode returns, but rename moves its ctime, which the
        // identity compares.
        let listing = capture_with_pre_known_change(|home| {
            let config = home.join(".gitconfig");
            std::fs::rename(&config, home.join("aside")).unwrap();
            std::fs::write(&config, "[core]\nexcludesFile = other\n").unwrap();
            std::fs::rename(home.join("aside"), &config).unwrap();
        });
        assert!(listing.ignore_inputs.is_err());
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12752: an excludes file reached through a redirected ancestor symlink was certified"
    )]
    fn ignore_receipt_ancestor_symlink_redirected_during_capture() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap().join("home");
        let _env = IgnoreTestEnvironment::new(&home);
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        write_file(&root, "visible.rs", "fn f() {}\n");
        write_file(&home, "system-config", "");
        write_file(&home.join("real"), "ignore", "*.tmp\n");
        write_file(&home.join("other"), "ignore", "*.rs\n");
        let links = home.join("links");
        std::os::unix::fs::symlink(home.join("real"), &links).unwrap();
        write_file(
            &home,
            ".gitconfig",
            &format!(
                "[core]\nexcludesFile = {}\n",
                git_config_path(&links.join("ignore"))
            ),
        );
        age_ignore_test_inputs(&root);
        // Only HOME, which contains the link, shows the redirect; the input's
        // own parent resolves to the unchanged target directory.
        BEFORE_IGNORE_INPUT_CAPTURE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::remove_file(&links).unwrap();
                std::os::unix::fs::symlink(home.join("other"), &links).unwrap();
                std::fs::remove_file(&links).unwrap();
                std::os::unix::fs::symlink(home.join("real"), &links).unwrap();
            }));
        });
        let listing = collect_workspace_listing(&root, &AnalyzerOwnedPaths::new(&root)).unwrap();
        assert!(listing.ignore_inputs.is_err());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#12752: HOME churn made every receipt capture Unknown")]
    fn ignore_receipt_pre_known_config_survives_home_churn() {
        let listing = capture_with_pre_known_change(|home| {
            std::fs::write(home.join("unrelated"), "churn").unwrap();
            std::fs::write(home.join("unrelated"), "more churn").unwrap();
        });
        assert!(listing.ignore_inputs.is_ok(), "{:?}", listing.ignore_inputs);
    }

    #[test]
    fn ignore_receipt_absent_pre_known_config_created_read_deleted_during_capture() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let _env = IgnoreTestEnvironment::new(&home);
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        write_file(&root, "visible.rs", "fn f() {}\n");
        age_ignore_test_inputs(&root);
        BEFORE_IGNORE_INPUT_CAPTURE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                let config = home.join(".gitconfig");
                std::fs::write(&config, "[core]\nexcludesFile = ignore\n").unwrap();
                assert!(!std::fs::read(&config).unwrap().is_empty());
                std::fs::remove_file(config).unwrap();
            }));
        });
        assert!(
            collect_workspace_listing(&root, &AnalyzerOwnedPaths::new(&root))
                .unwrap()
                .ignore_inputs
                .is_err()
        );
    }

    #[cfg(unix)]
    fn refill_until_ignore_receipt_certified(cache: &Arc<WorkspaceFileListingCache>) {
        for attempt in 1..=5 {
            cache.invalidate();
            cache.listing().unwrap();
            // M3 separates matcher acquisition from the stat reuse certificate.
            // Check the certificate itself before exercising the point fast path.
            let receipt = cache
                .cached
                .lock()
                .expect("workspace listing mutex poisoned")
                .as_ref()
                .expect("listing was filled")
                .ignore_inputs
                .clone();
            match receipt {
                Ok(_) => return,
                Err(cause) => assert!(
                    attempt < 5,
                    "ignore receipt never certified after {attempt} fills: {cause}"
                ),
            }
            // #13114: absent ancestor inputs still use shared directory mtimes.
            // Let sibling activity age beyond the receipt's two-second window.
            std::thread::sleep(Duration::from_millis(2100));
        }
    }

    /// Spell `path` as a quoted Git config value. Git and libgit2 read a
    /// backslash in a value as an escape and reject `\U`, so an unquoted
    /// Windows path makes the whole config file unparseable. Ignore 0.4.27's
    /// `core.excludesFile` resolver strips the quotes but does not process
    /// escapes, so spell the separators as forward slashes, which every
    /// consumer resolves on every platform.
    fn git_config_path(path: &Path) -> String {
        let path = path.to_str().expect("test paths are UTF-8");
        format!("\"{}\"", path.replace('\\', "/").replace('"', "\\\""))
    }

    fn receipt_update(cache: &WorkspaceFileListingCache) {
        age_ignore_test_inputs(cache.root());
        cache.revalidate_symlink_omissions(&BTreeSet::new());
        cache.files().unwrap();
    }

    #[test]
    fn retained_ignore_input_paths_survive_disk_deletion() {
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        let root = root.canonicalize().unwrap().normalize();
        let rules = root.join(".gitignore");
        std::fs::write(&rules, "hidden.rs\n").unwrap();
        std::fs::write(root.join("visible.rs"), "fn f() {}\n").unwrap();
        age_ignore_test_inputs(&root);
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(root, Arc::clone(&cache)).unwrap();
        project.all_files().unwrap();
        let before = project.retained_ignore_input_paths();
        assert!(before.contains(&rules), "{before:?}");
        let walks = cache.walk_count();
        std::fs::remove_file(rules).unwrap();
        assert_eq!(project.retained_ignore_input_paths(), before);
        assert_eq!(cache.walk_count(), walks);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13095: preflight must leave the listing and retained snapshot untouched"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#15129: a raw symlinked TMPDIR root diverged from the canonical project root"
    )]
    fn ignore_input_preflight_keeps_listing_and_reports_workspace_cost() {
        if !rerun_test_with_symlinked_tempdir(
            "analyzer::project::tests::ignore_input_preflight_keeps_listing_and_reports_workspace_cost",
            "BIFROST_ISSUE_15129_PREFLIGHT_LISTING_CHILD",
        ) {
            return;
        }
        let temp = TempDir::new().unwrap();
        let temp_root = temp.path().canonicalize().unwrap().normalize();
        let _env = IgnoreTestEnvironment::new(&temp_root.join("home"));
        let root = temp_root.join("workspace");
        for directory in 0..100 {
            for file in 0..20 {
                write_file(
                    &root,
                    &format!("src/pkg{directory}/module{file}.rs"),
                    "pub fn value() {}\n",
                );
            }
        }
        for directory in 0..200 {
            for file in 0..100 {
                write_file(
                    &root,
                    &format!("target/cache{directory}/artifact{file}"),
                    "ignored build output\n",
                );
            }
        }
        write_file(&root, ".gitignore", "target/\n");
        // Forced tracked files stay listed below an ignored parent. The walk
        // must reach this branch without visiting the 20,000 ignored entries.
        write_file(&root, "target/kept/tracked.rs", "pub fn kept() {}\n");
        let repo = git2::Repository::init(&root).unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("target/kept/tracked.rs")).unwrap();
        index.write().unwrap();
        age_ignore_test_inputs(&root);
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, Arc::clone(&cache)).unwrap();
        let listing = project.all_files_with_omissions().unwrap();
        let stamp = project.view_stamp();
        let calls = project.listing_count.load(Ordering::Relaxed);
        let changed = BTreeSet::from([ProjectFile::new(&root, "src/pkg0/module0.rs")]);
        let cpu = crate::profiling::thread_cpu_time();
        project
            .preflight_ignore_input_timestamps(&changed, &changed)
            .unwrap();
        let cpu = crate::profiling::thread_cpu_time() - cpu;
        let stats = ignore_inputs::PREFLIGHT_STAT_COUNTS.with(|counts| counts.get());
        assert_eq!(
            ignore_inputs::PREFLIGHT_WALK_ENTRIES.with(|count| count.get()),
            0
        );
        assert_eq!(project.listing_count.load(Ordering::Relaxed), calls);
        assert_eq!(project.view_stamp(), stamp);
        assert!(
            cache
                .cached
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .listing
                .ptr_eq(&listing)
        );
        assert_eq!(listing.files().len(), 2002);
        eprintln!(
            "preflight fixture: files=2000, source_dirs=102, input_stats={}, proxy_stats={}, named_path_metadata={}, listing_calls=0, thread_cpu_us={}",
            stats.0,
            stats.1,
            stats.2,
            cpu.as_micros()
        );
        let full = BTreeSet::from([ProjectFile::new(&root, "")]);
        let cpu = crate::profiling::thread_cpu_time();
        project
            .preflight_ignore_input_timestamps(&full, &full)
            .unwrap();
        let cpu = crate::profiling::thread_cpu_time() - cpu;
        let stats = ignore_inputs::PREFLIGHT_STAT_COUNTS.with(|counts| counts.get());
        let entries = ignore_inputs::PREFLIGHT_WALK_ENTRIES.with(|count| count.get());
        assert!(
            entries < 3000,
            "ignored artifacts were enumerated: {entries}"
        );
        assert!(stats.1 < 110, "ignored directories were probed: {stats:?}");
        assert_eq!(project.listing_count.load(Ordering::Relaxed), calls);
        assert_eq!(project.view_stamp(), stamp);
        assert!(
            cache
                .cached
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .listing
                .ptr_eq(&listing)
        );
        eprintln!(
            "full preflight fixture: files=2000, ignored_entries=20000, tracked_ignored_files=1, input_stats={}, proxy_stats={}, named_path_metadata={}, walked_entries={entries}, listing_calls=0, thread_cpu_us={}",
            stats.0,
            stats.1,
            stats.2,
            cpu.as_micros()
        );
    }

    #[test]
    #[hardwon(
        "#13095: preflight ignored the listing's fallback mode and analyzer-owned exclusions"
    )]
    #[hardwon("#15129: a raw symlinked TMPDIR root diverged from the canonical project root")]
    fn ignore_input_preflight_directory_candidates_match_each_listing_mode() {
        if !rerun_test_with_symlinked_tempdir(
            "analyzer::project::tests::ignore_input_preflight_directory_candidates_match_each_listing_mode",
            "BIFROST_ISSUE_15129_DIRECTORY_CANDIDATES_CHILD",
        ) {
            return;
        }
        for mode in ["git", "ignored-ancestor", "non-git"] {
            let temp = TempDir::new().unwrap();
            let temp_root = temp.path().canonicalize().unwrap().normalize();
            let _env = IgnoreTestEnvironment::new(&temp_root.join("home"));
            let ancestor = temp_root.join("ancestor");
            let root = ancestor.join("selected");
            write_file(&root, "nested/deep/visible.rs", "fn visible() {}\n");
            write_file(&root, "bifrost_only/visible.rs", "fn retained() {}\n");
            write_file(&root, ".bifrostignore", "bifrost_only/\n");
            write_file(&root, ".gitignore", "target/\n*.bin\n");
            write_file(&root, "target/build/output.bin", "ignored\n");
            write_file(&root, "only_ignored/output.bin", "ignored file\n");
            std::fs::create_dir_all(root.join("empty/nested")).unwrap();
            match mode {
                "git" => {
                    git2::Repository::init(&root).unwrap();
                }
                "ignored-ancestor" => {
                    git2::Repository::init(&ancestor).unwrap();
                    write_file(&ancestor, ".gitignore", "selected/\n");
                }
                _ => {}
            }
            // In an ancestor repository the default cache belongs to that
            // ancestor, so selected/.bifrost/cache is ordinary workspace data.
            // The non-Git fixture owns this exact selected-root cache path.
            if mode == "non-git" {
                write_file(&root, ".bifrost/cache/deep/.gitignore", "");
            }
            age_ignore_test_inputs(&root);
            if mode == "non-git" {
                let future = SystemTime::now() + std::time::Duration::from_secs(3600);
                std::fs::File::options()
                    .write(true)
                    .open(root.join(".bifrost/cache/deep/.gitignore"))
                    .unwrap()
                    .set_times(std::fs::FileTimes::new().set_modified(future))
                    .unwrap();
            }
            let listing = collect_workspace_files_with_omissions(&root).unwrap();
            assert_eq!(
                listing.enumeration,
                if mode == "git" {
                    WorkspaceEnumeration::Git
                } else {
                    WorkspaceEnumeration::Walk
                },
                "{mode}"
            );
            let inputs = listing.ignore_inputs.as_ref().unwrap();
            let expected: BTreeSet<_> = inputs
                .paths()
                .filter(|path| {
                    path.file_name()
                        .is_some_and(|name| name == BIFROST_IGNORE_FILE_NAME)
                })
                .map(|path| path.parent().unwrap().to_path_buf())
                .collect();
            let actual = listing
                .enumeration
                .candidate_directories(&root, AnalyzerOwnedPaths::lexical_namespace(&root), |_| {
                    true
                })
                .unwrap();
            assert_eq!(actual, expected, "candidate directory mismatch for {mode}");
            if mode == "ignored-ancestor" {
                // #14310: selecting Walk because Git was empty still consumed
                // the enclosing index. Its new timestamp must not be ignored.
                let index = ancestor.join(".git/index");
                std::fs::write(&index, "not a Git index").unwrap();
                std::fs::File::options()
                    .write(true)
                    .open(index)
                    .unwrap()
                    .set_modified(SystemTime::now() + std::time::Duration::from_secs(3600))
                    .unwrap();
            }
            let changed = BTreeSet::from([ProjectFile::new(&root, "")]);
            let preflight = ignore_inputs::preflight(
                &root,
                &AnalyzerOwnedPaths::lexical_namespace(&root),
                listing.enumeration,
                Some(&listing.ignore_inputs),
                &changed,
                &changed,
            );
            if mode == "ignored-ancestor" {
                let error = preflight.unwrap_err();
                assert!(error.racy_timestamp().is_some(), "{error:?}");
                assert!(
                    error.to_string().contains("racy index timestamp"),
                    "{error:?}"
                );
            } else {
                preflight.unwrap();
            }
        }
    }

    #[test]
    #[hardwon(
        "#14310: an ignored-ancestor Walk index refusal must clear after its timestamp window"
    )]
    #[hardwon("#15129: a raw symlinked TMPDIR root diverged from the canonical project root")]
    fn ignored_ancestor_walk_index_refusal_clears_after_aging() {
        if !rerun_test_with_symlinked_tempdir(
            "analyzer::project::tests::ignored_ancestor_walk_index_refusal_clears_after_aging",
            "BIFROST_ISSUE_15129_ANCESTOR_AGING_CHILD",
        ) {
            return;
        }
        let temp = TempDir::new().unwrap();
        let temp_root = temp.path().canonicalize().unwrap().normalize();
        let _env = IgnoreTestEnvironment::new(&temp_root.join("home"));
        let ancestor = temp_root.join("ancestor");
        let root = ancestor.join("selected");
        write_file(&root, "visible.rs", "fn visible() {}\n");
        write_file(&ancestor, ".gitignore", "selected/\n");
        let repo = git2::Repository::init(&ancestor).unwrap();
        repo.index().unwrap().write().unwrap();
        age_ignore_test_inputs(&root);
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, Arc::clone(&cache)).unwrap();
        let initial = project.all_files_with_ignore_observation().unwrap();
        assert!(matches!(
            initial.ignore_observation,
            RetainedIgnoreObservation::Ok
        ));
        assert_eq!(
            cache.cached.lock().unwrap().as_ref().unwrap().enumeration,
            WorkspaceEnumeration::Walk
        );
        assert!(
            initial
                .listing
                .files()
                .contains(&ProjectFile::new(&root, "visible.rs"))
        );

        // Rewrite a VALID index with a normal current timestamp. Its membership
        // stays empty beneath selected/, so fresh discovery still chooses Walk.
        let index = repo.path().join("index");
        std::fs::write(&index, std::fs::read(&index).unwrap()).unwrap();
        let changed = BTreeSet::from([ProjectFile::new(&root, "")]);
        let refusal = project
            .preflight_ignore_input_timestamps(&changed, &changed)
            .unwrap_err();
        assert!(refusal.racy_timestamp().is_some(), "{refusal:?}");
        assert!(
            refusal.to_string().contains("racy index timestamp"),
            "{refusal:?}"
        );
        project.invalidate_cached_file_listing();
        let unconfirmed = project.all_files_with_ignore_observation().unwrap();
        assert!(matches!(
            unconfirmed.ignore_observation,
            RetainedIgnoreObservation::InputsUnconfirmed(_)
        ));

        // Both mtime and ctime must be strictly older than capture minus two
        // seconds. The helper backdates mtime and waits for Unix ctime to age.
        age_ignore_test_inputs(&root);
        project
            .preflight_ignore_input_timestamps(&changed, &changed)
            .unwrap();
        project.invalidate_cached_file_listing();
        let updated = project.all_files_with_ignore_observation().unwrap();
        assert!(matches!(
            updated.ignore_observation,
            RetainedIgnoreObservation::Ok
        ));
        let fresh = FilesystemProject::new(&root)
            .unwrap()
            .all_files_with_ignore_observation()
            .unwrap();
        assert!(matches!(
            fresh.ignore_observation,
            RetainedIgnoreObservation::Ok
        ));
        assert_eq!(updated.listing, fresh.listing);
        assert_eq!(
            cache.cached.lock().unwrap().as_ref().unwrap().enumeration,
            WorkspaceEnumeration::Walk
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13071: equal revalidation walks advanced published membership lineage"
    )]
    fn equal_listing_revalidation_keeps_point_lineage() {
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        std::fs::write(root.join("main.rs"), "fn main() {}\n").unwrap();
        let root = root.canonicalize().unwrap().normalize();
        age_ignore_test_inputs(&root);
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, Arc::clone(&cache)).unwrap();
        let initial = cache.listing().unwrap();
        let before = cache
            .membership_point_observation(&initial)
            .unwrap()
            .lineage;
        std::fs::write(root.join(".git/info/exclude"), "# equal members\n").unwrap();
        age_ignore_test_inputs(&root);
        cache.revalidate_symlink_omissions(&BTreeSet::new());
        assert!(cache.membership_point_observation(&initial).is_none());
        assert!(matches!(
            project.retained_ignore_observation(),
            RetainedIgnoreObservation::NotListed
        ));
        let refreshed = cache.listing().unwrap();
        assert_eq!(cache.walk_count(), 2);
        // The edited exclude file changed the ignore-input witness, and a
        // witness never changes on an existing handle: the equal members move
        // to a new outer handle while the published lineage stays.
        assert_eq!(refreshed, initial);
        assert!(!initial.ptr_eq(&refreshed));
        assert_ne!(initial.witness(), refreshed.witness());
        assert!(cache.membership_point_observation(&initial).is_none());
        assert_eq!(
            cache
                .membership_point_observation(&refreshed)
                .unwrap()
                .lineage,
            before
        );

        // Missing certification still forces a walk, but a successful equal
        // re-observation of the same inputs refreshes the same listing state
        // and input slot, on the same handle: its witness is unchanged.
        cache.cached.lock().unwrap().as_mut().unwrap().ignore_inputs = Err(
            ignore_inputs::unavailable(&root, "test unavailable observation"),
        );
        assert!(cache.membership_point_observation(&refreshed).is_none());
        assert!(!cache.receipt_structurally_unknown());
        cache.revalidate_symlink_omissions(&BTreeSet::new());
        let again = cache.listing().unwrap();
        assert_eq!(cache.walk_count(), 3);
        assert!(again.ptr_eq(&refreshed));
        assert_eq!(
            cache
                .membership_point_observation(&refreshed)
                .unwrap()
                .lineage,
            before
        );

        std::fs::write(root.join(".git/info/exclude"), "main.rs\n").unwrap();
        receipt_update(&cache);
        let changed = cache.listing().unwrap();
        let after = cache
            .membership_point_observation(&changed)
            .unwrap()
            .lineage;
        assert!(!after.follows_point_changes(before, 0));
        assert!(
            !changed
                .files()
                .contains(&ProjectFile::new(&root, "main.rs"))
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12752: ignore rule edits without watcher events retained stale membership"
    )]
    fn ignore_receipt_git_inputs_edit_create_delete() {
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().join("repo");
        let repo = git2::Repository::init(&root).unwrap();
        std::fs::create_dir_all(root.join("nested/deep")).unwrap();
        std::fs::write(root.join("visible.rs"), "fn f() {}\n").unwrap();
        std::fs::write(root.join("nested/deep/hide.rs"), "fn f() {}\n").unwrap();
        let global = temp.path().join("global-ignore");
        repo.config()
            .unwrap()
            .set_str("core.excludesFile", global.to_str().unwrap())
            .unwrap();
        let cache = WorkspaceFileListingCache::new(root.clone());
        for input in [
            root.join(".gitignore"),
            root.join("nested/.gitignore"),
            repo.path().join("info/exclude"),
            global,
        ] {
            if input.exists() {
                std::fs::remove_file(&input).unwrap();
            }
            cache.invalidate();
            age_ignore_test_inputs(cache.root());
            cache.files().unwrap();
            assert!(
                cache
                    .cached
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .ignore_inputs
                    .is_ok()
            );
            let walks = cache.walk_count();
            std::fs::write(&input, "hide.rs\n").unwrap();
            receipt_update(&cache);
            assert_eq!(cache.walk_count(), walks + 1, "create {}", input.display());
            std::fs::write(&input, "# reveal all files again\n").unwrap();
            receipt_update(&cache);
            assert_eq!(cache.walk_count(), walks + 2, "edit {}", input.display());
            std::fs::remove_file(&input).unwrap();
            receipt_update(&cache);
            assert_eq!(cache.walk_count(), walks + 3, "delete {}", input.display());
            receipt_update(&cache);
            assert_eq!(cache.walk_count(), walks + 3, "plain update");
        }
        let walks = cache.walk_count();
        repo.config()
            .unwrap()
            .set_str(
                "core.excludesFile",
                temp.path().join("different-ignore").to_str().unwrap(),
            )
            .unwrap();
        receipt_update(&cache);
        assert_eq!(cache.walk_count(), walks + 1, "origin config edit");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12752: ignored nested rule files and intermediate absent candidates escaped the census"
    )]
    fn ignore_receipt_ignored_rules_and_intermediate_ancestors() {
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        std::fs::create_dir_all(root.join("nested")).unwrap();
        std::fs::create_dir_all(root.join("middle/deep")).unwrap();
        std::fs::create_dir_all(root.join("excluded")).unwrap();
        std::fs::write(root.join(".gitignore"), ".gitignore\nexcluded/\n").unwrap();
        std::fs::write(root.join("nested/.gitignore"), "*.tmp\n").unwrap();
        std::fs::write(root.join("nested/hidden.tmp"), "hidden").unwrap();
        std::fs::write(root.join("middle/deep/visible.rs"), "fn f() {}\n").unwrap();
        std::fs::write(root.join("excluded/hidden.rs"), "hidden").unwrap();
        let cache = WorkspaceFileListingCache::new(root.clone());
        age_ignore_test_inputs(cache.root());
        let files = cache.files().unwrap();
        assert_eq!(
            files.len(),
            1,
            "ignored entries never become members: {files:?}"
        );
        assert!(
            cache
                .cached
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .ignore_inputs
                .is_ok()
        );
        let walks = cache.walk_count();
        std::fs::write(root.join("excluded/.gitignore"), "*\n").unwrap();
        receipt_update(&cache);
        assert_eq!(
            cache.walk_count(),
            walks,
            "rules below collapsed ignored directory are not applied"
        );
        std::fs::write(root.join("nested/.gitignore"), "*.tmp\n# changed\n").unwrap();
        receipt_update(&cache);
        assert_eq!(cache.walk_count(), walks + 1);
        std::fs::write(root.join("middle/.gitignore"), "*.rs\n").unwrap();
        receipt_update(&cache);
        assert_eq!(
            cache.walk_count(),
            walks + 2,
            "intermediate ancestor has no direct files"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12752: submodule ignore inputs were certified without an enumerable scope"
    )]
    fn ignore_receipt_submodule_has_no_receipt_and_relists() {
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().join("repo");
        let repo = git2::Repository::init(&root).unwrap();
        std::fs::write(root.join("visible.rs"), "fn f() {}\n").unwrap();
        let mut index = repo.index().unwrap();
        index
            .add(&git2::IndexEntry {
                ctime: git2::IndexTime::new(0, 0),
                mtime: git2::IndexTime::new(0, 0),
                dev: 0,
                ino: 0,
                mode: 0o160000,
                uid: 0,
                gid: 0,
                file_size: 0,
                id: git2::Oid::from_str("1111111111111111111111111111111111111111").unwrap(),
                flags: 0,
                flags_extended: 0,
                path: b"submodule".to_vec(),
            })
            .unwrap();
        index.write().unwrap();
        let cache = WorkspaceFileListingCache::new(root.clone());
        age_ignore_test_inputs(cache.root());
        cache.files().unwrap();
        assert!(
            cache
                .cached
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .ignore_inputs
                .is_err()
        );
        receipt_update(&cache);
        receipt_update(&cache);
        assert_eq!(cache.walk_count(), 3);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19416: linked worktree gitfile made Walk listing receipts unavailable"
    )]
    fn ignore_receipt_walk_linked_worktree_gitfile() {
        let temp = tempfile::tempdir().unwrap();
        // Git for Windows cannot open HOME or a worktree destination under a
        // verbatim canonical root, so use the ordinary spelling.
        let base = temp.path().canonicalize().unwrap().normalize();
        let _env = IgnoreTestEnvironment::new(&base.join("home"));
        let repo_root = base.join("repo");
        std::fs::create_dir(&repo_root).unwrap();
        let repo = crate::gitblob::test_repo::init_repo(&repo_root);
        crate::gitblob::test_repo::commit_all(&repo, "initial");
        // Ordinary .git directory bookkeeping must not invalidate Walk inputs.
        std::fs::write(repo_root.join(".git/info/exclude"), "*\n").unwrap();
        std::fs::write(repo_root.join("ordinary.rs"), "fn ordinary() {}\n").unwrap();
        age_ignore_test_inputs(&repo_root);
        let ordinary =
            collect_workspace_listing(&repo_root, &AnalyzerOwnedPaths::new(&repo_root)).unwrap();
        assert_eq!(ordinary.enumeration, WorkspaceEnumeration::Walk);
        let mut ordinary_inputs = ignore_inputs::IgnoreInputs::default();
        ignore_inputs::walk_globals(&repo_root, &mut ordinary_inputs).unwrap();
        let ordinary_receipt = ordinary_inputs.finish(SystemTime::now()).unwrap();
        let dot_git = repo_root.join(".git");
        let before = crate::content_digest::stat_identity(&dot_git).unwrap();
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo_root)
            .args(["config", "--local", "issue19416.probe", "true"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_ne!(
            before,
            crate::content_digest::stat_identity(&dot_git).unwrap()
        );
        assert!(ordinary_receipt.valid().unwrap());
        std::fs::rename(&dot_git, repo_root.join("saved-git")).unwrap();
        std::fs::write(&dot_git, "gitdir: saved-git\n").unwrap();
        assert!(!ordinary_receipt.valid().unwrap_or(false));
        std::fs::remove_file(&dot_git).unwrap();
        std::fs::rename(repo_root.join("saved-git"), &dot_git).unwrap();

        let root = base.join("linked");
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo_root)
            .args(["worktree", "add", "-b", "linked"])
            .arg(&root)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let exclude = repo_root.join(".git/info/exclude");
        std::fs::write(&exclude, "*\n").unwrap();
        std::fs::write(root.join("visible.rs"), "fn visible() {}\n").unwrap();
        age_ignore_test_inputs(&root);
        let listing = collect_workspace_listing(&root, &AnalyzerOwnedPaths::new(&root)).unwrap();
        assert_eq!(listing.enumeration, WorkspaceEnumeration::Walk);
        assert!(
            listing
                .files
                .contains(&ProjectFile::new(&root, "visible.rs"))
        );
        let receipt = listing.ignore_inputs.unwrap();
        assert!(receipt.valid().unwrap());

        let mut walk_inputs = ignore_inputs::IgnoreInputs::default();
        ignore_inputs::walk_globals(&root, &mut walk_inputs).unwrap();
        let walk_receipt = walk_inputs.finish(SystemTime::now()).unwrap();
        std::fs::write(&exclude, "*\nvisible.rs\n").unwrap();
        assert!(walk_receipt.valid().unwrap());
        assert!(!receipt.valid().unwrap()); // Git's fallback decision reads this file.
        let listing = collect_workspace_listing(&root, &AnalyzerOwnedPaths::new(&root)).unwrap();
        assert_eq!(listing.enumeration, WorkspaceEnumeration::Walk);
        assert!(
            listing
                .files
                .contains(&ProjectFile::new(&root, "visible.rs"))
        );

        age_ignore_test_inputs(&root);
        let listing = collect_workspace_listing(&root, &AnalyzerOwnedPaths::new(&root)).unwrap();
        assert_eq!(listing.enumeration, WorkspaceEnumeration::Walk);
        let receipt = listing.ignore_inputs.unwrap();
        let gitfile = root.join(".git");
        let original = std::fs::read(&gitfile).unwrap();
        std::fs::write(&gitfile, [original.as_slice(), b"\n"].concat()).unwrap();
        assert!(!receipt.valid().unwrap());
        assert!(!walk_receipt.valid().unwrap());
        std::fs::write(&gitfile, &original).unwrap();
        age_ignore_test_inputs(&root);
        let listing = collect_workspace_listing(&root, &AnalyzerOwnedPaths::new(&root)).unwrap();
        assert_eq!(listing.enumeration, WorkspaceEnumeration::Walk);
        let receipt = listing.ignore_inputs.unwrap();
        std::fs::remove_file(&gitfile).unwrap();
        std::fs::create_dir(&gitfile).unwrap();
        assert!(!receipt.valid().unwrap());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12752: fallback directory ignore candidates were not validated on explicit updates"
    )]
    fn ignore_receipt_walk_inputs_and_global_default() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let _env = IgnoreTestEnvironment::new(&home);
        let root = temp.path().join("tree");
        std::fs::create_dir_all(root.join("middle/deep")).unwrap();
        std::fs::write(root.join("middle/deep/visible.rs"), "fn f() {}\n").unwrap();
        let cache = WorkspaceFileListingCache::new(root.clone());
        age_ignore_test_inputs(cache.root());
        cache.files().unwrap();
        for (n, input) in [root.join("middle/.gitignore"), home.join("xdg/git/ignore")]
            .into_iter()
            .enumerate()
        {
            std::fs::write(input, "# candidate created\n").unwrap();
            receipt_update(&cache);
            assert_eq!(cache.walk_count(), n + 2);
        }
        let walks = cache.walk_count();
        std::fs::write(root.join("middle/.ignore"), "*\n").unwrap();
        receipt_update(&cache);
        assert_eq!(
            cache.walk_count(),
            walks,
            "disabled .ignore rules are not inputs"
        );
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12889: ignored broken links emitted omissions while target ignores hid visible links"
    )]
    fn ignore_receipt_broken_link_own_path_suppresses_omission() {
        let temp = tempfile::tempdir().unwrap();
        let temp_root = temp.path().canonicalize().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp_root.join("home"));
        let root = temp_root.join("tree");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join(".bifrostignore"), "hidden-link\nignored/\n").unwrap();
        std::os::unix::fs::symlink("missing", root.join("hidden-link")).unwrap();
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, Arc::clone(&cache)).unwrap();
        let (files, omissions, _) = project.all_files_with_omissions().unwrap().into_parts();
        assert!(omissions.is_empty(), "{omissions:?}");
        assert!(
            super::super::project_reads::file_set_receipt(&project, &files)
                .unwrap()
                .incomplete
                .is_none()
        );
        std::os::unix::fs::symlink("ignored/missing", root.join("visible-link")).unwrap();
        cache.invalidate();
        let (_, omissions, _) = project.all_files_with_omissions().unwrap().into_parts();
        assert_eq!(omissions.len(), 1);
        assert_eq!(omissions[0].path, Path::new("visible-link"));
        assert_eq!(
            omissions[0].reason,
            WorkspaceFileOmissionReason::DanglingSymlink
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11968: attaching a project build made an explicit source scope obey the root's .bifrostignore"
    )]
    fn project_build_leaves_explicit_sources_overriding_bifrostignore() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".bifrostignore"), "a.java\n").unwrap();
        std::fs::write(dir.path().join("a.java"), "class A {}").unwrap();
        let delegate = Arc::new(FilesystemProject::new(dir.path()).unwrap());
        assert!(delegate.is_bifrostignored(Path::new("a.java")).unwrap());
        let source = FileSetProject::new(delegate.root(), [PathBuf::from("a.java")])
            .with_project_build(delegate.clone());
        assert!(!source.is_bifrostignored(Path::new("a.java")).unwrap());
        // A frozen diff image keeps the live workspace as the owner of ignore rules.
        let inventory = delegate.all_files_shared().unwrap();
        let image = FileSetProject::new(delegate.root(), [PathBuf::from("a.java")])
            .with_live_delegate(delegate.clone(), inventory);
        assert!(image.is_bifrostignored(Path::new("a.java")).unwrap());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14310: freezing a diff inventory hid its delegate's matcher failure as reuse evidence"
    )]
    fn frozen_diff_inventory_propagates_captured_matcher_failure() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        write_file(&root, "a.java", "class A {}\n");
        write_file(&root, BIFROST_IGNORE_FILE_NAME, "");
        let delegate = Arc::new(FilesystemProject::new(&root).unwrap());
        let inventory = delegate.all_files_shared().unwrap();
        let images = [
            FileSetProject::new(
                &root,
                inventory.iter().map(|file| file.rel_path().to_path_buf()),
            )
            .with_live_delegate(Arc::clone(&delegate), Arc::clone(&inventory)),
            FileSetProject::new(&root, [PathBuf::from("a.java")])
                .with_live_delegate(Arc::clone(&delegate), inventory),
        ];
        // Malformed UTF-8 is deterministic on every host, including root.
        std::fs::write(root.join(BIFROST_IGNORE_FILE_NAME), b"ignored/\n\xff\xfe\n").unwrap();
        delegate.invalidate_cached_file_listing();
        for image in images {
            let captured = image.all_files_with_ignore_observation().unwrap();
            let error = captured
                .selection
                .into_observation(captured.listing.files())
                .unwrap_err();
            assert_eq!(error.operation, IgnoreObservationOperation::Matcher);
            assert_eq!(error.cause.kind(), io::ErrorKind::InvalidData);
            assert_eq!(error.path, root);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13077: a live-delegate file set reported no ignore inputs instead of its delegate's observation"
    )]
    fn file_set_live_delegate_forwards_retained_ignore_observation() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".bifrostignore"), "a.java\n").unwrap();
        std::fs::write(dir.path().join("a.java"), "class A {}").unwrap();
        let delegate = Arc::new(FilesystemProject::new(dir.path()).unwrap());
        let inventory = delegate.all_files_shared().unwrap();
        let image = FileSetProject::new(delegate.root(), [PathBuf::from("a.java")])
            .with_live_delegate(delegate.clone(), inventory);
        assert_eq!(
            std::mem::discriminant(&image.retained_ignore_observation()),
            std::mem::discriminant(&delegate.retained_ignore_observation())
        );
        assert!(!matches!(
            image.retained_ignore_observation(),
            RetainedIgnoreObservation::NoIgnoreInputs
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12889: receipt construction reacquired the matcher for every file"
    )]
    fn ignore_receipt_bulk_acquires_once_without_walking() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        for n in 0..128 {
            std::fs::write(root.join(format!("file{n}.rs")), "fn f() {}\n").unwrap();
        }
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, Arc::clone(&cache)).unwrap();
        let files = cache.files().unwrap();
        let walks = cache.walk_count();
        let acquisitions = MATCHER_ACQUISITIONS.with(std::cell::Cell::get);
        let receipt = super::super::project_reads::file_set_receipt(&project, &files).unwrap();
        assert!(receipt.listing.is_some());
        assert_eq!(
            MATCHER_ACQUISITIONS.with(std::cell::Cell::get) - acquisitions,
            1
        );
        assert_eq!(cache.walk_count(), walks);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12752: a racy ignore-input receipt was reported as a failed ignore observation"
    )]
    fn ignore_receipt_racy_stat_is_successful_retained_observation() {
        let temp = tempfile::tempdir().unwrap();
        let temp_root = temp.path().canonicalize().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp_root.join("home"));
        let root = temp_root.join("repo");
        let _repo = git2::Repository::init(&root).unwrap();
        std::fs::write(root.join("visible.rs"), "fn visible() {}\n").unwrap();
        std::fs::write(root.join("hidden.rs"), "fn hidden() {}\n").unwrap();
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, Arc::clone(&cache)).unwrap();
        receipt_update(&cache);
        std::fs::write(root.join(".gitignore"), "hidden.rs\n").unwrap();
        cache.revalidate_symlink_omissions(&BTreeSet::new());
        let files = cache.files().unwrap();
        assert!(!files.contains(&ProjectFile::new(&root, "hidden.rs")));
        assert!(
            cache
                .cached
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .ignore_inputs
                .is_err()
        );
        let walks = cache.walk_count();
        let RetainedIgnoreObservation::InputsUnconfirmed(cause) =
            project.retained_ignore_observation()
        else {
            panic!("racy receipt must be InputsUnconfirmed")
        };
        assert!(cause.to_string().contains("racy ignore input"), "{cause}");
        assert_eq!(cache.walk_count(), walks);
        cache.revalidate_symlink_omissions(&BTreeSet::new());
        assert_eq!(*cache.files().unwrap(), *files);
        assert_eq!(cache.walk_count(), walks + 1);
        assert!(!matches!(
            project.retained_ignore_observation(),
            RetainedIgnoreObservation::Failed(_)
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12752: a listing whose ignore inputs changed during confirmation let verified evidence carry"
    )]
    fn ignore_receipt_changed_during_confirmation_is_not_ok() {
        let temp = tempfile::tempdir().unwrap();
        let temp_root = temp.path().canonicalize().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp_root.join("home"));
        let root = temp_root.join("repo");
        let _repo = git2::Repository::init(&root).unwrap();
        std::fs::write(root.join("a.rs"), "fn a() {}\n").unwrap();
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, Arc::clone(&cache)).unwrap();
        receipt_update(&cache);
        assert!(matches!(
            project.retained_ignore_observation(),
            RetainedIgnoreObservation::Ok
        ));
        // The receipt collect_workspace_files_with_retained_matcher leaves
        // when the listing or an input changed between the two walks.
        cache.cached.lock().unwrap().as_mut().unwrap().ignore_inputs =
            Err(ignore_inputs::unavailable(
                &root,
                "workspace listing or ignore input identities changed during confirmation",
            ));
        // read_verification carries evidence only on exactly Ok, so this
        // must be a distinct, non-Ok observation.
        let RetainedIgnoreObservation::InputsUnconfirmed(cause) =
            project.retained_ignore_observation()
        else {
            panic!("changed-during-confirmation receipt must be InputsUnconfirmed")
        };
        assert!(
            cause.to_string().contains("changed during confirmation"),
            "{cause}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12752: retained ignore failures could not be inspected without refreshing"
    )]
    fn ignore_receipt_retained_failure_never_walks() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, Arc::clone(&cache)).unwrap();
        std::fs::write(root.join(".bifrostignore"), "[z-a]\n").unwrap();
        project.invalidate_cached_file_listing();
        assert!(project.is_bifrostignored(Path::new("a.rs")).is_err());
        let walks = cache.walk_count();
        for _ in 0..3 {
            let RetainedIgnoreObservation::Failed(cause) = project.retained_ignore_observation()
            else {
                panic!("missing retained failure")
            };
            assert_eq!(cause.operation, IgnoreObservationOperation::Matcher);
            assert!(!cause.cause.to_string().is_empty());
        }
        assert_eq!(cache.walk_count(), walks);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12752: an uncached project reported Ok while its constructor's ignore-input receipt was unavailable"
    )]
    fn ignore_receipt_uncached_unconfirmed_inputs_are_not_ok() {
        let temp = tempfile::tempdir().unwrap();
        let project = FilesystemProject::new(temp.path()).unwrap();
        assert!(project.cached_listing.is_none());
        // The receipt the constructor retains when the listing or an input
        // changed between its two walks.
        project
            .bifrost_ignore
            .lock()
            .unwrap()
            .snapshot
            .as_mut()
            .unwrap()
            .ignore_inputs = Err(ignore_inputs::unavailable(
            project.root(),
            "workspace listing or ignore input identities changed during confirmation",
        ));
        let RetainedIgnoreObservation::InputsUnconfirmed(cause) =
            project.retained_ignore_observation()
        else {
            panic!("uncached unavailable receipt must be InputsUnconfirmed")
        };
        assert!(
            cause.to_string().contains("changed during confirmation"),
            "{cause}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12752: manual sessions without a shared listing cache reported no retained ignore state"
    )]
    fn ignore_receipt_manual_retained_state_never_lists() {
        let temp = tempfile::tempdir().unwrap();
        let project = FilesystemProject::new(temp.path()).unwrap();
        assert!(project.cached_listing.is_none());
        // A fresh file may be too new for a stat receipt, so either is a
        // successful acquisition here.
        assert!(matches!(
            project.retained_ignore_observation(),
            RetainedIgnoreObservation::Ok | RetainedIgnoreObservation::InputsUnconfirmed(_)
        ));
        project.invalidate_cached_file_listing();
        assert!(matches!(
            project.retained_ignore_observation(),
            RetainedIgnoreObservation::NotListed
        ));
        std::fs::write(temp.path().join(".bifrostignore"), "[z-a]\n").unwrap();
        assert!(project.is_bifrostignored(Path::new("a.rs")).is_err());
        let listings = project.workspace_file_listing_count();
        let acquisitions = MATCHER_ACQUISITIONS.with(std::cell::Cell::get);
        for _ in 0..3 {
            let RetainedIgnoreObservation::Failed(cause) = project.retained_ignore_observation()
            else {
                panic!("missing manual-session retained failure")
            };
            assert_eq!(cause.operation, IgnoreObservationOperation::Matcher);
            assert!(!cause.cause.to_string().is_empty());
        }
        assert_eq!(project.workspace_file_listing_count(), listings);
        assert_eq!(
            MATCHER_ACQUISITIONS.with(std::cell::Cell::get),
            acquisitions
        );
        std::fs::write(temp.path().join(".bifrostignore"), "hidden.rs\n").unwrap();
        project.invalidate_cached_file_listing();
        assert!(project.is_bifrostignored(Path::new("hidden.rs")).unwrap());
        let listings = project.workspace_file_listing_count();
        for _ in 0..3 {
            assert!(matches!(
                project.retained_ignore_observation(),
                RetainedIgnoreObservation::Ok | RetainedIgnoreObservation::InputsUnconfirmed(_)
            ));
        }
        assert_eq!(project.workspace_file_listing_count(), listings);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17593: omission evidence must fence project stamps; #18093: an aliased temp root failed the root guard"
    )]
    fn file_set_omissions_change_view_and_listing_stamps() {
        let dir = tempfile::tempdir().unwrap();
        // A Windows temp directory can keep its 8.3-short spelling, so the
        // opened project's root differs from the caller's. Spell the same root
        // through a symlink on Unix to pin that alias class there too.
        #[cfg(unix)]
        let (root, _alias_parent) = {
            let alias_parent = tempfile::tempdir().unwrap();
            let alias = alias_parent.path().join("aliased-temp-root");
            std::os::unix::fs::symlink(dir.path(), &alias).unwrap();
            (alias, alias_parent)
        };
        #[cfg(not(unix))]
        let root = dir.path().to_path_buf();
        let delegate = Arc::new(FilesystemProject::new(root.as_path()).unwrap());
        #[cfg(unix)]
        assert_ne!(root.as_path(), delegate.root());
        let base = FileSetProject::from_listing(delegate.root(), [PathBuf::from("a.rs")], vec![])
            .with_project_build(delegate);
        let omission = WorkspaceFileOmission {
            link_target: None,
            path: PathBuf::from("b.rs"),
            reason: WorkspaceFileOmissionReason::NotSupplied,
            bounded: None,
        };
        let changed = base
            .clone()
            .with_omissions(Arc::new(vec![omission.clone()]));
        assert_ne!(base.view_stamp(), changed.view_stamp());
        assert_ne!(base.file_listing_stamp(), changed.file_listing_stamp());
        let reordered = base.clone().with_omissions(Arc::new(vec![
            omission.clone(),
            WorkspaceFileOmission {
                path: PathBuf::from("c.rs"),
                ..omission.clone()
            },
        ]));
        let reverse = base.with_omissions(Arc::new(vec![
            WorkspaceFileOmission {
                path: PathBuf::from("c.rs"),
                ..omission.clone()
            },
            omission,
        ]));
        assert_eq!(reordered.view_stamp(), reverse.view_stamp());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11968: live subset transformations shared wrapper identities"
    )]
    fn project_live_subset_stamps_bind_membership_and_construction() {
        let dir = tempfile::tempdir().unwrap();
        let delegate = Arc::new(FilesystemProject::new(dir.path()).unwrap());
        let inventory = delegate.all_files_shared().unwrap();
        let bare = FileSetProject::new(delegate.root(), [PathBuf::from("a.java")]);
        assert!(bare.view_stamp().is_none());
        let first = bare
            .clone()
            .with_live_delegate(delegate.clone(), inventory.clone());
        let same = bare.with_live_delegate(delegate.clone(), inventory.clone());
        let other = FileSetProject::new(delegate.root(), [PathBuf::from("b.java")])
            .with_live_delegate(delegate.clone(), inventory.clone());
        assert!(first.view_stamp().is_some());
        assert_ne!(first.view_stamp(), same.view_stamp());
        assert_ne!(first.view_stamp(), other.view_stamp());
        assert_ne!(first.membership_digest, other.membership_digest);
        assert_eq!(first.membership_digest, same.membership_digest);
        let transformed = first
            .clone()
            .with_live_delegate(delegate.clone(), inventory);
        assert_ne!(first.view_stamp(), transformed.view_stamp());
        let source = FileSetProject::new(delegate.root(), [PathBuf::from("a.java")])
            .with_project_build(delegate.clone());
        assert!(source.view_stamp().is_some());
        assert_ne!(
            source.view_stamp(),
            source.clone().with_project_build(delegate).view_stamp()
        );
        std::fs::write(dir.path().join("unrelated.java"), "class Unrelated {}").unwrap();
        assert_eq!(
            source.authoritative_files().unwrap(),
            source.all_files().unwrap()
        );
        assert_eq!(
            source.directory_entries(Path::new("")).unwrap(),
            source.all_files().unwrap()
        );
        assert_eq!(
            first.authoritative_files().unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        std::fs::remove_file(dir.path().join("unrelated.java")).unwrap();
        assert!(source.directory_entries(Path::new("")).is_ok());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12889: failed matcher acquisition retried and logged for every path"
    )]
    fn ignore_receipt_failure_logs_once_per_generation() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("a.rs"), "fn a() {}\n").unwrap();
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, Arc::clone(&cache)).unwrap();
        std::fs::write(root.join(".bifrostignore"), "[z-a]\n").unwrap();
        let before = IGNORE_FAILURE_LOGS.with(std::cell::Cell::get);
        for generation in 1..=2 {
            project.invalidate_cached_file_listing();
            for _ in 0..8 {
                assert!(project.is_bifrostignored(Path::new("a.rs")).is_err());
            }
            assert_eq!(
                IGNORE_FAILURE_LOGS.with(std::cell::Cell::get) - before,
                generation
            );
        }
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn retention_census_does_not_populate_a_cold_workspace_listing() {
        let root = tempfile::tempdir().unwrap();
        let cache = Arc::new(WorkspaceFileListingCache::new(root.path().to_path_buf()));
        let mut census = crate::retention_census::RetentionCensus::new();
        cache.retention_census_for_test(&mut census);
        let report = census.finish();
        assert_eq!(cache.walks.load(Ordering::Relaxed), 0);
        assert!(cache.cached.lock().unwrap().is_none());
        assert_eq!(report.resident_readings[0].count, 0);
        assert!(
            !report
                .allocation_groups
                .iter()
                .any(|group| group.kind == Some("workspace_listing_file_set_header"))
        );
    }

    use super::*;
    use crate::test_support::write_file;
    use std::thread;
    use std::time::Duration;
    use tempfile::TempDir;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11129: a case-insensitive update alias became a second selected file"
    )]
    fn listing_update_path_distinguishes_alias_from_new_entry() {
        struct View(TestProject);
        impl Project for View {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(path)
            }
            fn read_source(&self, file: &ProjectFile) -> io::Result<String> {
                self.0.read_source(file)
            }
            fn directory_entries(&self, parent: &Path) -> io::Result<BTreeSet<ProjectFile>> {
                Ok(self
                    .0
                    .directory_entries(parent)?
                    .into_iter()
                    .filter(|file| file.rel_path() != Path::new("Foo.rs"))
                    .collect())
            }
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("foo.RS"), "before").unwrap();
        let cache = WorkspaceFileListingCache::new(root.clone());
        cache.files().unwrap();
        if !root.join("Foo.rs").exists() {
            std::fs::hard_link(root.join("foo.RS"), root.join("Foo.rs")).unwrap();
        }
        let alias = ProjectFile::new(&root, "Foo.rs");
        assert!(cache.update_path_in(&View(TestProject::new(&root, Language::None)), &alias, true));
        assert!(!cache.files().unwrap().contains(&alias));
        let added = ProjectFile::new(&root, "new.rs");
        std::fs::write(added.abs_path(), "new").unwrap();
        assert!(cache.update_path(&added, true));
        assert!(cache.files().unwrap().contains(&added));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9737: the default listing silently certified unknown omissions"
    )]
    fn default_listing_reports_unknown_omissions() {
        // TestProject certifies its listing through the shared collector, so
        // a project that keeps the trait's default listing wraps it.
        struct DefaultListingProject(TestProject);
        impl Project for DefaultListingProject {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(path)
            }
        }
        let temp = TempDir::new().unwrap();
        let project = DefaultListingProject(TestProject::new(temp.path(), Language::Rust));
        assert!(matches!(
            project.retained_ignore_observation(),
            RetainedIgnoreObservation::Unavailable
        ));
        assert!(matches!(
            FileSetProject::new(temp.path(), []).retained_ignore_observation(),
            RetainedIgnoreObservation::NoIgnoreInputs
        ));
        let (_, omissions, _) = project.all_files_with_omissions().unwrap().into_parts();
        assert_eq!(omissions.len(), 1);
        assert_eq!(omissions[0].reason, WorkspaceFileOmissionReason::Unknown);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13077: multi-root aggregation let a later unlisted root mask an incomplete ignore observation"
    )]
    fn multi_root_retained_ignore_observation_preserves_incomplete_roots() {
        let temp = TempDir::new().unwrap();
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        write_file(&first, "source.rs", "fn first() {}\n");
        write_file(&second, "source.rs", "fn second() {}\n");
        let mut project = MultiRootProject::new([first, second]).unwrap();
        let incomplete = project.roots[0].clone();
        let unlisted = project.roots[1].clone();
        let cause = ignore_inputs::unavailable(incomplete.root(), "unconfirmed child input");
        incomplete
            .bifrost_ignore
            .lock()
            .unwrap()
            .snapshot
            .as_mut()
            .unwrap()
            .ignore_inputs = Err(cause.clone());
        let mut failed_snapshot = unlisted
            .bifrost_ignore
            .lock()
            .unwrap()
            .snapshot
            .clone()
            .unwrap();
        unlisted.invalidate_cached_file_listing();
        assert!(matches!(
            unlisted.retained_ignore_observation(),
            RetainedIgnoreObservation::NotListed
        ));

        // Test both the canonical order and its reverse: neither may weaken
        // one child's unavailable receipt to the other child's missing listing.
        for _ in 0..2 {
            let observation = project.retained_ignore_observation();
            let RetainedIgnoreObservation::InputsUnconfirmed(actual) = observation else {
                panic!("the incomplete child must dominate NotListed: {observation:?}");
            };
            assert_eq!(actual.path, cause.path);
            assert!(Arc::ptr_eq(&actual.cause, &cause.cause));
            project.roots.reverse();
        }

        let failure = IgnoreObservationError::new(
            unlisted.root(),
            IgnoreObservationOperation::Matcher,
            io::Error::other("child matcher failed"),
        );
        failed_snapshot.matcher = Err(failure.clone());
        unlisted.bifrost_ignore.lock().unwrap().snapshot = Some(failed_snapshot);
        for _ in 0..2 {
            let observation = project.retained_ignore_observation();
            let RetainedIgnoreObservation::Failed(actual) = observation else {
                panic!("the failed child must dominate an unconfirmed receipt: {observation:?}");
            };
            assert_eq!(actual.path, failure.path);
            assert!(Arc::ptr_eq(&actual.cause, &failure.cause));
            project.roots.reverse();
        }
    }

    /// A multi-root observation composes its children's: each child decides
    /// with one matcher, the observation names the same composed rules digest
    /// as `ignore_rules_digest`, and its selection is the union of the
    /// children's, as `analyzable_files_from` selects. A file the parent root
    /// ignores but a nested root selects stays selected. A rule
    /// change in one child moves the digest (#14737).
    #[test]
    fn multi_root_ignore_observation_composes_its_children() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let first = root.join("first");
        let nested = first.join("nested");
        let second = root.join("second");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        write_file(&first, "a.cc", "int A();\n");
        write_file(&nested, "c.cc", "int C();\n");
        write_file(&second, "b.cc", "int B();\n");
        // The parent's rules hide the nested root's file; the nested root
        // does not read its parent's rules, so it still selects it.
        write_file(&first, BIFROST_IGNORE_FILE_NAME, "a.cc\nnested/c.cc\n");
        let project = MultiRootProject::new([first, nested, second.clone()]).unwrap();
        // The project's own root: on Windows it is normalized, unlike the
        // canonical temporary path.
        let root = project.root().to_path_buf();
        let files = ["first/a.cc", "first/nested/c.cc", "second/b.cc"]
            .map(|path| ProjectFile::new(root.clone(), path))
            .into_iter()
            .collect::<BTreeSet<_>>();
        let observe = |project: &MultiRootProject| {
            let observation = project.ignore_observation_for_files(&files).unwrap();
            let IgnoreRulesEvidence::Known(digest) = observation.rules_evidence else {
                panic!("filesystem children certify their rules");
            };
            assert_eq!(digest, project.ignore_rules_digest().unwrap());
            for (file, ignored) in files.iter().zip(&observation.ignored) {
                assert_eq!(
                    *ignored,
                    project.is_bifrostignored(file.rel_path()).unwrap()
                );
            }
            let analyzable = Language::ANALYZABLE
                .into_iter()
                .flat_map(|language| project.analyzable_files_from(&files, language).unwrap())
                .collect::<BTreeSet<_>>();
            assert_eq!(observation.selected, analyzable);
            (observation.ignored, observation.selected, digest)
        };
        let (ignored, selected, before) = observe(&project);
        assert_eq!(ignored, vec![true, false, false]);
        assert!(
            selected.contains(&ProjectFile::new(root.clone(), "first/nested/c.cc")),
            "the nested root selects what its parent's rules hide"
        );

        std::fs::remove_file(second.join(BIFROST_IGNORE_FILE_NAME)).ok();
        write_file(&second, BIFROST_IGNORE_FILE_NAME, "b.cc\n");
        project.invalidate_cached_file_listing();
        let (ignored, _, after) = observe(&project);
        assert_eq!(ignored, vec![true, false, true]);
        assert_ne!(before, after, "one child's rules moved the composed digest");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13095: one racy root must not hide another root's non-racy receipt refusal"
    )]
    fn multi_root_racy_retry_requires_all_roots_and_latest_timestamp() {
        let temp = TempDir::new().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        write_file(&first, "source.rs", "fn first() {}\n");
        write_file(&second, "source.rs", "fn second() {}\n");
        let mut project = MultiRootProject::new([first, second]).unwrap();
        for child in &mut project.roots {
            child.held_listing = false;
        }
        let first = project.roots[0].clone();
        let second = project.roots[1].clone();
        let racy = |root: &Path, seconds| {
            let path = root.join(".gitignore");
            let file = std::fs::File::create(&path).unwrap();
            file.set_times(
                std::fs::FileTimes::new()
                    .set_modified(SystemTime::now() + Duration::from_secs(seconds)),
            )
            .unwrap();
            let mut inputs = ignore_inputs::IgnoreInputs::default();
            inputs.record(path).unwrap();
            ignore_inputs::InputReceiptUnavailable::new(
                root,
                inputs.finish(SystemTime::now()).unwrap_err(),
            )
        };
        let early = racy(first.root(), 60);
        let late = racy(second.root(), 120);
        let refusal = ignore_inputs::unavailable(first.root(), "changed during capture");
        let install = |root: &FilesystemProject, cause| {
            root.bifrost_ignore
                .lock()
                .unwrap()
                .snapshot
                .as_mut()
                .unwrap()
                .ignore_inputs = Err(cause);
        };
        install(&first, early);
        install(&second, late.clone());
        for _ in 0..2 {
            let RetainedIgnoreObservation::InputsUnconfirmed(cause) =
                project.retained_ignore_observation()
            else {
                panic!("both roots have unconfirmed receipts")
            };
            assert_eq!(cause.racy_timestamp(), late.racy_timestamp());
            assert!(cause.racy_timestamp().is_some());
            let preflight = project
                .preflight_ignore_input_timestamps(&BTreeSet::new(), &BTreeSet::new())
                .unwrap_err();
            assert_eq!(preflight.racy_timestamp(), late.racy_timestamp());
            project.roots.reverse();
        }
        install(&first, refusal.clone());
        for _ in 0..2 {
            let RetainedIgnoreObservation::InputsUnconfirmed(cause) =
                project.retained_ignore_observation()
            else {
                panic!("a non-racy unconfirmed receipt must dominate a racy one")
            };
            assert!(Arc::ptr_eq(&cause.cause, &refusal.cause));
            assert!(cause.racy_timestamp().is_none());
            let preflight = project
                .preflight_ignore_input_timestamps(&BTreeSet::new(), &BTreeSet::new())
                .unwrap_err();
            assert!(Arc::ptr_eq(&preflight.cause, &refusal.cause));
            project.roots.reverse();
        }
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon("#9737: multi-root listings dropped symlink omissions")]
    fn multi_root_listing_forwards_omissions() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let first = root.join("first");
        let second = root.join("second");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        write_file(&first, "source.rs", "fn source() {}\n");
        std::os::unix::fs::symlink(first.join("source.rs"), first.join("linked.rs")).unwrap();
        let project = MultiRootProject::new([first, second]).unwrap();
        let (_, omissions, _) = project.all_files_with_omissions().unwrap().into_parts();
        assert!(omissions.iter().any(|omission| {
            omission.path == Path::new("first/linked.rs")
                && omission.reason == WorkspaceFileOmissionReason::Symlink
        }));
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14723: a .bifrostignore candidate under a refused directory aborted every ignore rule"
    )]
    fn ignore_rules_skip_candidates_under_a_refused_directory() {
        use std::os::unix::fs::symlink;
        let outside = TempDir::new().unwrap();
        std::fs::write(outside.path().join("source.py"), "x = 1\n").unwrap();
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        write_file(&root, BIFROST_IGNORE_FILE_NAME, "ignored.py\n");
        symlink(outside.path(), root.join("linked")).unwrap();
        // A listing that still names a file below the escaping directory.
        let files = BTreeSet::from([
            ProjectFile::new(root.clone(), "main.py"),
            ProjectFile::new(root.clone(), "linked/source.py"),
        ]);
        let matcher = BifrostIgnoreMatcher::build(&root, &files).unwrap();
        assert!(matcher.is_ignored(&ProjectFile::new(root.clone(), "ignored.py")));

        // A rule file that itself escapes from a contained directory fails.
        std::fs::remove_file(root.join(BIFROST_IGNORE_FILE_NAME)).unwrap();
        std::fs::write(outside.path().join("rules"), "x\n").unwrap();
        symlink(
            outside.path().join("rules"),
            root.join(BIFROST_IGNORE_FILE_NAME),
        )
        .unwrap();
        assert!(BifrostIgnoreMatcher::build(&root, &files).is_err());
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14869: failed ignore candidate metadata was treated as optional absence"
    )]
    fn ignore_rules_refuse_indeterminate_rule_candidates() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::os::unix::fs::symlink(
            BIFROST_IGNORE_FILE_NAME,
            root.join(BIFROST_IGNORE_FILE_NAME),
        )
        .unwrap();
        let files = BTreeSet::from([ProjectFile::new(&root, "main.rs")]);
        let error = BifrostIgnoreMatcher::build(&root, &files).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ELOOP));
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14723: an escaping link read as absent, so a new one skipped update classification"
    )]
    fn an_escaping_link_exists_but_is_not_read() {
        let outside = TempDir::new().unwrap();
        std::fs::write(outside.path().join("secret"), "secret\n").unwrap();
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret"), root.join("link.txt")).unwrap();
        let link = ProjectFile::new(root.clone(), "link.txt");
        // The entry exists, so an update classifies it as a link omission.
        assert!(link.exists());
        let error = crate::contained_read::read(link.root(), link.rel_path()).unwrap_err();
        assert!(
            crate::contained_read::refusal(&error).is_some(),
            "{error:?}"
        );
        assert!(!ProjectFile::new(root, "missing.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14723: a link through `name/..` was indexed as direct, so retargeting `name` was never rechecked"
    )]
    fn a_link_through_a_named_parent_step_is_indirect() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("sub")).unwrap();
        write_file(&root, "target.py", "value = 1\n");
        std::os::unix::fs::symlink("sub", root.join("pivot")).unwrap();
        std::os::unix::fs::symlink("pivot/../target.py", root.join("alias.py")).unwrap();
        std::os::unix::fs::symlink("target.py", root.join("plain.py")).unwrap();
        let classify =
            |name: &str| classify_symlink(&root, &root.join(name), PathBuf::from(name)).target;
        assert_eq!(classify("alias.py"), SymlinkTarget::Indirect);
        assert_eq!(
            classify("plain.py"),
            SymlinkTarget::Inside(PathBuf::from("target.py"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_live_link_to_the_workspace_root_keeps_its_target() {
        // The contained reader spells the root `.` and the shared resolver as
        // an empty path; both name the same directory.
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("sub")).unwrap();
        std::os::unix::fs::symlink(".", root.join("here")).unwrap();
        std::os::unix::fs::symlink("../", root.join("sub/up")).unwrap();
        for name in ["here", "sub/up"] {
            let record = classify_symlink(&root, &root.join(name), PathBuf::from(name));
            assert_eq!(
                record.reason,
                WorkspaceFileOmissionReason::SymlinkToDirectory,
                "{name}"
            );
            assert_eq!(record.link_target, Some(PathBuf::new()), "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14723: a multi-root child reused the ancestor's path observation for a link leaving the child"
    )]
    fn multi_root_child_resolves_paths_beneath_its_own_root() {
        use crate::analyzer::project_reads::{WorkspacePathKind, observed_path_kind};
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let first = root.join("first");
        let second = root.join("second");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        write_file(&first, "source.rs", "fn source() {}\n");
        // Inside the common ancestor, outside every root.
        std::fs::write(root.join("secret.txt"), "secret\n").unwrap();
        std::os::unix::fs::symlink("../secret.txt", first.join("link.txt")).unwrap();
        let project = MultiRootProject::new([first.clone(), second]).unwrap();

        // An outer getter observes the joined path beneath the ancestor.
        let rel = Path::new("first/link.txt");
        assert_eq!(
            observed_path_kind(project.root(), rel),
            WorkspacePathKind::File
        );
        // The owning child decides it beneath its own root.
        assert_eq!(project.file_by_rel_path(rel), None);
        let source = project
            .file_by_rel_path(Path::new("first/source.rs"))
            .unwrap();
        assert_eq!(project.path_kind(rel), WorkspacePathKind::Refused);

        assert_eq!(project.workspace_root_for_file(&source), first);
        assert_eq!(
            project.observe_rel_path(rel).observed_root,
            Some(first.clone())
        );
        assert_eq!(project.lookup_literal(rel).1, WorkspacePathKind::Refused);
        assert_eq!(
            project.read_disk_bytes(&source).unwrap(),
            b"fn source() {}\n"
        );

        // A listed file replaced by the same link after lookup is read beneath
        // its own checkout, not the common ancestor.
        std::fs::remove_file(first.join("source.rs")).unwrap();
        std::os::unix::fs::symlink("../secret.txt", first.join("source.rs")).unwrap();
        for error in [
            project.read_source(&source).unwrap_err(),
            project.read_source_limited(&source, 1024).unwrap_err(),
            project.read_file_snapshot(&source).unwrap_err(),
            project.read_disk_bytes(&source).unwrap_err(),
            project.open_disk_file(&source).unwrap_err(),
            project.read_source_snapshot(&source).unwrap_err(),
            project
                .read_source_snapshot_limited(&source, 1024)
                .unwrap_err(),
        ] {
            assert!(
                crate::contained_read::refusal(&error).is_some(),
                "{error:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14723: with overlapping roots, a path the nested checkout refused was found through the parent"
    )]
    fn overlapping_roots_decide_a_path_beneath_the_deepest_checkout() {
        use crate::analyzer::project_reads::WorkspacePathKind;
        let temp = TempDir::new().unwrap();
        let parent = temp.path().canonicalize().unwrap();
        let nested = parent.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        write_file(&parent, "shared.py", "shared = 1\n");
        write_file(&nested, "own.py", "own = 1\n");
        std::os::unix::fs::symlink("../shared.py", nested.join("link.py")).unwrap();
        let project = MultiRootProject::new([parent.clone(), nested]).unwrap();

        let rel = Path::new("nested/link.py");
        assert_eq!(
            project.observe_directory(Path::new("nested")),
            WorkspacePathKind::Directory
        );
        assert_eq!(project.lookup_literal(rel).1, WorkspacePathKind::Refused);
        let listing = project.all_files_with_omissions().unwrap();
        let bound = project.bind_listing(&listing).unwrap();
        assert!(bound.listing.ptr_eq(&listing));
        assert_eq!(project.file_by_rel_path(rel), None);
        assert_eq!(project.path_kind(rel), WorkspacePathKind::Refused);
        assert!(
            project
                .file_by_rel_path(Path::new("nested/own.py"))
                .is_some()
        );
        assert!(project.file_by_rel_path(Path::new("shared.py")).is_some());
        // The listing agrees: the nested checkout owns its paths.
        let listed: Vec<PathBuf> = project
            .all_files()
            .unwrap()
            .iter()
            .map(|file| file.rel_path().to_path_buf())
            .collect();
        assert_eq!(
            listed,
            [PathBuf::from("nested/own.py"), PathBuf::from("shared.py")]
        );
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14723: an optional input probed at the multi-root common ancestor read as refused, not absent"
    )]
    fn multi_root_unowned_absent_path_reads_as_missing() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let first = root.join("first");
        let second = root.join("second");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        let project = MultiRootProject::new([first, second]).unwrap();
        let absent = ProjectFile::new(root.clone(), "Directory.Build.props");
        assert_eq!(
            project.path_kind(absent.rel_path()),
            WorkspacePathKind::Absent
        );
        assert_eq!(
            project.read_source(&absent).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(
            project
                .file_by_abs_path_allow_missing(&absent.abs_path())
                .is_none()
        );
        let error = project.read_disk_bytes(&absent).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error:?}");
        std::fs::write(root.join("Directory.Build.props"), "<Project/>\n").unwrap();
        assert_eq!(
            project.path_kind(absent.rel_path()),
            WorkspacePathKind::Refused
        );
        let error = project.read_disk_bytes(&absent).unwrap_err();
        assert!(
            crate::contained_read::refusal(&error).is_some(),
            "{error:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14869: a replacement checkout must not inherit an enrolled checkout's authority"
    )]
    fn multi_root_refuses_replaced_checkout_bindings() {
        for symlink in [false, true] {
            let temp = TempDir::new().unwrap();
            let root = temp.path().canonicalize().unwrap();
            let child = root.join("repo");
            let moved = root.join("moved");
            let replacement = root.join("replacement");
            write_file(&child, "source.rs", "original");
            write_file(&replacement, "source.rs", "replacement");
            let project = Arc::new(MultiRootProject::new([root.clone(), child.clone()]).unwrap());
            let listing = project.all_files_with_omissions().unwrap();
            let file = project
                .file_by_rel_path(Path::new("repo/source.rs"))
                .unwrap();
            let path = child.clone();
            let previous = AFTER_CHECKOUT_SELECTION.with(|hook| {
                hook.replace(Some(Box::new(move || {
                    std::fs::rename(&path, &moved).unwrap();
                    if symlink {
                        std::os::unix::fs::symlink(&replacement, &path).unwrap();
                    } else {
                        std::fs::rename(&replacement, &path).unwrap();
                    }
                })))
            });
            assert!(previous.is_none());
            let mut opened = project.open_disk_file(&file).unwrap();
            assert_eq!(
                project.lookup_literal(file.rel_path()),
                (None, WorkspacePathKind::Refused)
            );
            assert_eq!(
                project.observe_directory(Path::new("repo")),
                WorkspacePathKind::Refused
            );
            assert!(
                project
                    .file_by_abs_path_allow_missing(&file.abs_path())
                    .is_none()
            );
            assert!(
                contained_read::refusal(&project.bind_listing(&listing).err().unwrap()).is_some()
            );
            assert!(contained_read::refusal(&project.all_files().unwrap_err()).is_some());
            assert!(
                contained_read::refusal(&project.read_disk_bytes(&file).unwrap_err()).is_some()
            );
            let mut original = String::new();
            opened.read_to_string(&mut original).unwrap();
            assert_eq!(original, "original");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14869: an enclosing checkout's ignore rules cannot change the nested owner's decisions"
    )]
    fn multi_root_listing_and_ignore_use_one_owner() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let child = root.join("nested");
        write_file(&root, ".gitignore", "nested/\n");
        write_file(&root, ".bifrostignore", "nested/\n");
        write_file(&child, ".bifrostignore", "skip.rs\n");
        write_file(&child, "keep.rs", "keep");
        write_file(&child, "skip.rs", "skip");
        let project = MultiRootProject::new([root.clone(), child]).unwrap();
        let keep = ProjectFile::new(&root, "nested/keep.rs");
        let skip = ProjectFile::new(&root, "nested/skip.rs");
        assert!(!project.is_gitignored(keep.rel_path()));
        assert!(!project.is_bifrostignored(keep.rel_path()).unwrap());
        assert!(project.is_bifrostignored(skip.rel_path()).unwrap());
        assert_eq!(
            project.probe_exact_path_absence(Path::new("nested/missing.rs")),
            ProjectPathAbsence::ProvenAbsent
        );
        assert_eq!(
            project.probe_exact_path_absence(skip.rel_path()),
            ProjectPathAbsence::PresentOrUnproven
        );
        let _publish = ListingPublication::enter();
        let observed = project.all_files_with_ignore_observation().unwrap();
        assert!(observed.listing.files().contains(&keep));
        assert!(
            project
                .bind_listing(&observed.listing)
                .unwrap()
                .listing
                .ptr_eq(&observed.listing)
        );
        let batch = project
            .ignore_observation_for_files(&[keep.clone(), skip].into())
            .unwrap();
        assert_eq!(batch.ignored, [false, true]);
        assert_eq!(batch.selected, BTreeSet::from([keep]));
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14923: Git index case folding is independent of native checkout ownership"
    )]
    fn multi_root_uses_native_case_sensitivity_and_refuses_unproven_aliases() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = git2::Repository::init(&root).unwrap();
        repo.config()
            .unwrap()
            .set_bool("core.ignorecase", true)
            .unwrap();
        write_file(&root, "Repo/child.rs", "child");
        write_file(&root, "repo/parent.rs", "parent");
        let mut project = MultiRootProject::new([root.clone(), root.join("Repo")]).unwrap();
        assert_eq!(
            project.prefix.held.lookup_policy(),
            ParentLookupPolicy::ExactSensitive
        );
        for (path, owner) in [
            ("Repo/child.rs", root.join("Repo")),
            ("repo/parent.rs", root.clone()),
        ] {
            let file = project.file_by_rel_path(Path::new(path)).unwrap();
            assert_eq!(project.workspace_root_for_file(&file), owner);
        }

        for policy in [
            ParentLookupPolicy::CaseFolding,
            ParentLookupPolicy::Uncertain,
        ] {
            project.lookup_policy_override = Some(policy);
            let relative = Path::new("repo/parent.rs");
            assert_eq!(
                project.lookup_literal(relative),
                (None, WorkspacePathKind::Indeterminate)
            );
            assert_eq!(
                project.observe_rel_path(relative).kind,
                WorkspacePathKind::Indeterminate
            );
            assert!(
                project
                    .read_disk_bytes(&ProjectFile::new(&root, relative))
                    .is_err()
            );
        }
    }

    /// #13114: non-git walks still proxy absent ancestor inputs, so keep a
    /// test root off the busy default temporary directory when a writable
    /// /var/tmp exists. Each run owns its directory, and certification retries
    /// in the tests handle activity in the shared parent.
    #[cfg(unix)]
    fn quiet_temp_dir() -> TempDir {
        TempDir::new_in("/var/tmp")
            .or_else(|_| TempDir::new())
            .unwrap()
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10321: a multi-root project never rechecked its children's symlinks after a target-only change"
    )]
    fn multi_root_revalidation_reaches_the_child_that_owns_the_changed_target() {
        let temp = quiet_temp_dir();
        let root = temp.path().join("workspace");
        std::fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let mut children = Vec::new();
        let mut caches = Vec::new();
        for name in ["first", "second"] {
            let child = root.join(name);
            write_file(&child, "target.txt", "target\n");
            std::os::unix::fs::symlink("target.txt", child.join("link.txt")).unwrap();
            let cache = Arc::new(WorkspaceFileListingCache::new(child.clone()));
            cache.listing().unwrap();
            children
                .push(FilesystemProject::with_cached_listing(&child, Arc::clone(&cache)).unwrap());
            caches.push(cache);
        }
        let mut project =
            MultiRootProject::new(children.iter().map(|child| child.root.clone())).unwrap();
        project.owned_paths = Arc::new(AnalyzerOwnedPathsState::lexical_namespace(&root));
        project.roots = children;

        // Allow the discovered inputs and absent ancestor proxies to age.
        age_ignore_test_inputs(&root);
        for cache in &caches {
            refill_until_ignore_receipt_certified(cache);
        }

        // The changed path is named from the common root; the second child
        // and a path under no child are not affected by it.
        std::fs::remove_file(root.join("first/target.txt")).unwrap();
        project.revalidate_symlink_omissions(
            &[
                ProjectFile::new(&root, "first/target.txt"),
                ProjectFile::new(&root, "elsewhere/other.txt"),
            ]
            .into(),
        );
        assert!(
            caches[0].cached_listing().is_none(),
            "a deleted target must invalidate its child's listing"
        );
        assert!(
            caches[1].cached_listing().is_some(),
            "a change under the first child must not touch the second"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2445: the default supplied-set filter enumerated the workspace again while building listing receipts"
    )]
    fn default_language_filter_reuses_the_supplied_listing() {
        struct DefaultFilteringProject(TestProject);
        impl Project for DefaultFilteringProject {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn project_read_slot(&self) -> Option<&ProjectReadSlot> {
                self.0.project_read_slot()
            }
            fn install_read_recorder(&self, capability: ReadCapability) -> bool {
                self.0.install_read_recorder(capability)
            }
            fn ignore_rules_digest(&self) -> io::Result<[u8; 32]> {
                self.0.ignore_rules_digest()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(rel_path)
            }
        }

        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("a.py"), "answer = 42\n").unwrap();
        std::fs::write(root.join("b.ts"), "export const answer = 42;\n").unwrap();
        std::fs::write(root.join("README.md"), "Example project\n").unwrap();
        let project = DefaultFilteringProject(TestProject::new(root.clone(), Language::Python));
        let files = project.all_files().unwrap();
        assert_eq!(files.len(), 3);
        assert_eq!(project.0.workspace_file_listing_count(), 1);
        assert_eq!(
            project
                .analyzable_files_from(&files, Language::Python)
                .unwrap(),
            BTreeSet::from([ProjectFile::new(root, "a.py")])
        );
        let receipt = crate::analyzer::project_reads::file_set_receipt(&project, &files).unwrap();
        assert!(receipt.listing.is_some());
        assert!(receipt.inventory.is_some());
        assert_eq!(
            project.0.workspace_file_listing_count(),
            1,
            "language filtering and listing receipts must reuse the caller's one listing"
        );
    }

    #[test]
    fn file_set_constructors_state_what_their_listing_omits() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let omissions = |project: &FileSetProject| {
            project
                .all_files_with_omissions()
                .unwrap()
                .omissions()
                .iter()
                .map(|omission| omission.reason)
                .collect::<Vec<_>>()
        };
        let files = || ["a.ts"].map(PathBuf::from);
        // A subset fails closed: it cannot show what the rest of the workspace holds.
        assert_eq!(
            omissions(&FileSetProject::new(&root, files())),
            [WorkspaceFileOmissionReason::Unknown]
        );
        // An authoritative listing states its own.
        let linked = WorkspaceFileOmission {
            link_target: None,
            path: PathBuf::from("linked"),
            reason: WorkspaceFileOmissionReason::SymlinkToDirectory,
            bounded: None,
        };
        assert_eq!(
            omissions(&FileSetProject::from_listing(&root, files(), vec![linked])),
            [WorkspaceFileOmissionReason::SymlinkToDirectory]
        );
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#2770: file-set project coverage was not reported as its selected file count"
    )]
    #[test]
    fn file_set_project_reports_its_file_count_as_subset_coverage() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let project =
            FileSetProject::new(&root, ["a.rs", "b.rs", "nested/c.rs"].map(PathBuf::from));

        assert_eq!(
            ProjectCoverage::Subset(SubsetCoverage { files: 3 }),
            project.coverage()
        );
        assert_eq!(
            Some(SubsetCoverage { files: 3 }),
            project.coverage().subset()
        );
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#2770: filesystem project coverage did not identify whole-workspace analysis"
    )]
    #[test]
    fn filesystem_project_reports_whole_workspace_coverage() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        write_file(&root, "a.rs", "fn a() {}\n");
        let project = FilesystemProject::new(&root).unwrap();

        assert_eq!(ProjectCoverage::Whole, project.coverage());
        assert_eq!(None, project.coverage().subset());
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#2770: subset coverage serialized with the wrong file-count shape"
    )]
    #[test]
    fn subset_coverage_serializes_as_a_file_count() {
        assert_eq!(
            serde_json::json!({ "files": 12 }),
            serde_json::to_value(SubsetCoverage { files: 12 }).unwrap()
        );
    }

    #[test]
    fn default_source_reads_admit_legacy_non_utf8_text() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let file = ProjectFile::new(root.clone(), "legacy.cpp");
        let source = b"void run(); // first \x97 then second\n";
        std::fs::write(file.abs_path(), source).unwrap();
        let project = TestProject::new(&root, Language::Cpp);

        let expected = "void run(); // first \u{FFFD} then second\n";
        assert_eq!(expected, project.read_source(&file).unwrap());
        let snapshot = project.read_source_snapshot(&file).unwrap();
        assert_eq!(snapshot.source(), expected);
        assert_eq!(
            snapshot.oid(),
            Oid::hash_object(ObjectType::Blob, source).unwrap()
        );
        assert_ne!(snapshot.oid(), ProjectSourceSnapshot::disk(expected).oid());
        assert_eq!(
            project
                .read_source_snapshot_limited(&file, source.len())
                .unwrap(),
            Some(snapshot)
        );
        assert!(
            project
                .read_source_snapshot_limited(&file, source.len() - 1)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            Some(expected.to_string()),
            project.read_source_limited(&file, source.len()).unwrap()
        );
        assert_eq!(
            None,
            project
                .read_source_limited(&file, source.len() - 1)
                .unwrap()
        );
    }

    #[test]
    fn source_snapshot_defaults_preserve_custom_readers() {
        struct CustomSourceProject {
            delegate: TestProject,
            reads: AtomicUsize,
        }

        impl Project for CustomSourceProject {
            fn root(&self) -> &Path {
                self.delegate.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                let _project_read = listing_read(self);
                self.delegate.analyzer_languages()
            }
            fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
                let _project_read = listing_read(self);
                self.delegate.all_files()
            }
            fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
                let _project_read = listing_read(self);
                self.delegate.analyzable_files(language)
            }
            fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
                let _project_read = listing_read(self);
                self.delegate.file_by_rel_path(rel_path)
            }
            fn read_source(&self, _file: &ProjectFile) -> io::Result<String> {
                self.reads.fetch_add(1, Ordering::Relaxed);
                Ok("class Custom {}".to_owned())
            }
            fn read_source_limited(
                &self,
                file: &ProjectFile,
                max_bytes: usize,
            ) -> io::Result<Option<String>> {
                let source = self.read_source(file)?;
                Ok((source.len() <= max_bytes).then_some(source))
            }
        }

        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let file = write_file(&root, "Custom.java", "class Disk {}");
        let project = CustomSourceProject {
            delegate: TestProject::new(&root, Language::Java),
            reads: AtomicUsize::new(0),
        };
        let expected = ProjectSourceSnapshot::disk("class Custom {}");
        // Pin the snapshot's fields against independent values first, so the
        // comparisons below cannot pass on a `disk` that builds the same wrong
        // snapshot twice. The oid is the git blob id of the same bytes, from
        // `printf 'class Custom {}' | git hash-object --stdin`.
        assert_eq!(expected.source(), "class Custom {}");
        assert_eq!(
            expected.oid(),
            Oid::from_str("fb6c358aff440a7e0edb6ea631eecf20eb56f166").unwrap()
        );
        assert_eq!(expected.origin(), ProjectSourceOrigin::Disk);
        assert_ne!(
            expected.oid(),
            ProjectSourceSnapshot::disk("class Disk {}").oid(),
            "different texts must have different content identities"
        );
        assert_eq!(project.read_source_snapshot(&file).unwrap(), expected);
        assert_eq!(project.reads.load(Ordering::Relaxed), 1);
        assert_eq!(
            project
                .read_source_snapshot_limited(&file, expected.source().len())
                .unwrap(),
            Some(expected)
        );
        assert_eq!(project.reads.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn default_source_reads_reject_nul_bearing_binary_data() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let file = ProjectFile::new(root.clone(), "binary.java");
        let source = [0, b'J', b'A', b'V', b'A', 0xFF];
        std::fs::write(file.abs_path(), source).unwrap();
        let project = TestProject::new(&root, Language::Java);

        assert_eq!(
            io::ErrorKind::InvalidData,
            project.read_source(&file).unwrap_err().kind()
        );
        assert_eq!(
            io::ErrorKind::InvalidData,
            project.read_source_snapshot(&file).unwrap_err().kind()
        );
        assert_eq!(
            io::ErrorKind::InvalidData,
            project
                .read_source_snapshot_limited(&file, source.len())
                .unwrap_err()
                .kind()
        );
        assert_eq!(
            io::ErrorKind::InvalidData,
            project
                .read_source_limited(&file, source.len())
                .unwrap_err()
                .kind()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10166: analyzer cache files changed the workspace inventory digest across roots"
    )]
    fn analyzer_cache_does_not_change_inventory_digest_across_roots() {
        let temp = TempDir::new().unwrap();
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        write_file(&first, "src/main.rs", "fn main() {}\n");
        write_file(&second, "src/main.rs", "fn main() {}\n");
        write_file(&first, ".bifrost/cache/bifrost_cache.db", "cache bytes");
        std::fs::create_dir_all(second.join(".bifrost/cache")).unwrap();
        std::fs::copy(
            first.join(".bifrost/cache/bifrost_cache.db"),
            second.join(".bifrost/cache/bifrost_cache.db"),
        )
        .unwrap();
        let first = first.canonicalize().unwrap();
        let second = second.canonicalize().unwrap();
        let first_project = FilesystemProject::new(&first).unwrap();
        let second_project = FilesystemProject::new(&second).unwrap();
        let first_files = first_project.all_files().unwrap();
        let second_files = second_project.all_files().unwrap();
        assert!(
            !first_files
                .iter()
                .any(|file| file.rel_path().starts_with(".bifrost/cache"))
        );
        assert!(
            !second_files
                .iter()
                .any(|file| file.rel_path().starts_with(".bifrost/cache"))
        );
        let first_digest =
            crate::analyzer::project_reads::file_set_receipt(&first_project, &first_files)
                .unwrap()
                .inventory;
        let second_digest =
            crate::analyzer::project_reads::file_set_receipt(&second_project, &second_files)
                .unwrap()
                .inventory;
        assert_eq!(first_digest, second_digest);
    }

    #[test]
    #[hardwon(
        "#13095: the default in-workspace cache directory entered the ignore-input census and refused update_paths as racy"
    )]
    fn ignore_input_census_excludes_the_default_cache_directory() {
        // The queue runs without a private cache root; the cache then lives at
        // <workspace>/.bifrost/cache and the analyzer writes there per request.
        // nextest isolates each test in a process.
        unsafe { std::env::remove_var("BIFROST_CACHE_ROOT") };
        let temp = TempDir::new().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().canonicalize().unwrap();
        let _repo = crate::gitblob::test_repo::init_repo(&root);
        write_file(&root, "src/real.rs", "fn main() {}\n");
        write_file(&root, ".bifrost/cache/bifrost_cache.db", "cache bytes");
        write_file(&root, ".bifrost/cache/deep/.gitignore", "*\n");
        let owned = AnalyzerOwnedPaths::new(&root);
        assert!(owned.contains(&root.join(".bifrost/cache/deep/.gitignore")));
        let repo = crate::gitblob::discover(&root).unwrap();
        let census =
            crate::gitblob::working_tree_listing_with_inputs(&repo, None, Some(&owned), None)
                .unwrap()
                .directories
                .unwrap();
        assert!(census.contains(&root.join("src")), "{census:?}");
        assert!(
            census
                .iter()
                .all(|directory| !directory.starts_with(root.join(".bifrost"))),
            "analyzer-owned state is not an ignore-input directory: {census:?}"
        );
    }

    #[test]
    fn analyzer_owned_paths_keep_configuration_and_cache_siblings() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = crate::gitblob::test_repo::init_repo(&root);
        write_file(&root, ".bifrost/policies/rule.rqlp", "rule content");
        write_file(&root, ".bifrost/cachex/main.rs", "fn main() {}");
        write_file(&root, ".bifrost/cache/db", "cache");
        crate::gitblob::test_repo::commit_all(&repo, "track project inputs");
        let files = collect_workspace_files(&root).unwrap();
        assert!(files.contains(&ProjectFile::new(&root, ".bifrost/policies/rule.rqlp")));
        assert!(files.contains(&ProjectFile::new(&root, ".bifrost/cachex/main.rs")));
        assert!(!files.contains(&ProjectFile::new(&root, ".bifrost/cache/db")));
        let override_dir = root.join("other-cache");
        let owned = AnalyzerOwnedPaths::new(&root).with_cache_dir(override_dir.clone());
        assert!(owned.contains(&root.join(".bifrost/cache/db")));
        assert!(owned.contains(&override_dir.join("db")));
        assert!(!owned.contains(&root.join(".bifrost/cachex/main.rs")));
        assert!(owned.contains(&root.join(".bifrost/bifrost_cache.db-wal")));
    }

    /// The open-pack download cache is machine-wide; a workspace rooted at an
    /// ancestor of it (here via `BIFROST_LAUNCHER_CACHE_DIR`, but equally via
    /// `$HOME` or `$XDG_CACHE_HOME`) must not list the cached pack fixtures, and
    /// excluding them is not an omission that withdraws listing proofs.
    #[test]
    #[hardwon("#13682: cached open-pack fixtures were listed as workspace source")]
    fn open_pack_cache_inside_the_workspace_is_owned_and_not_an_omission() {
        for tracked in [false, true] {
            let temp = TempDir::new().unwrap();
            let root = temp.path().canonicalize().unwrap();
            let launcher = root.join("launcher-cache");
            // nextest isolates each test in a process.
            unsafe { std::env::set_var("BIFROST_LAUNCHER_CACHE_DIR", &launcher) };
            let repo = tracked.then(|| crate::gitblob::test_repo::init_repo(&root));
            write_file(&root, "src/real.py", "x = 1\n");
            write_file(
                &root,
                "launcher-cache/open-pack-releases/selections/abc/fixtures/case.py",
                "print 'py2'\n",
            );
            if let Some(repo) = &repo {
                crate::gitblob::test_repo::commit_all(repo, "track everything");
            }
            let listing = collect_workspace_files_with_omissions(&root).unwrap();
            let rels: BTreeSet<String> = listing
                .files
                .iter()
                .map(|file| file.rel_path().to_string_lossy().replace('\\', "/"))
                .collect();
            assert!(rels.contains("src/real.py"), "tracked={tracked}: {rels:?}");
            assert!(
                !rels.iter().any(|path| path.starts_with("launcher-cache/")),
                "tracked={tracked}: cached pack fixtures are not workspace source: {rels:?}"
            );
            assert!(
                listing.omissions.is_empty(),
                "tracked={tracked}: the owned cache withdraws no listing proof: {:?}",
                listing.omissions
            );
            let owned = AnalyzerOwnedPaths::new(&root);
            assert!(owned.contains(&launcher.join("open-pack-releases/selections/abc/x.py")));
        }
    }

    #[test]
    #[hardwon(
        "#13703: a listed live store file was opened by a content read, dropping SQLite's locks"
    )]
    fn listing_skips_a_live_store_with_a_custom_name_inside_the_workspace() {
        for with_repo in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().canonicalize().unwrap();
            if with_repo {
                crate::gitblob::test_repo::init_repo(&root);
            }
            let store = root.join("custom-name.db");
            let _conn = crate::cache_db::open_unified_connection(&store).unwrap();
            write_file(&root, "a.rs", "fn a() {}\n");
            let listed: Vec<String> = collect_workspace_files(&root)
                .unwrap()
                .iter()
                .map(|file| file.rel_path().to_string_lossy().into_owned())
                .collect();
            assert_eq!(listed, vec!["a.rs".to_string()], "with_repo={with_repo}");
        }
    }

    #[test]
    fn analyzer_owned_paths_exclude_symlinked_cache_directory() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join("root");
        let target = temp.path().join("cache-target");
        std::fs::create_dir_all(root.join(".bifrost")).unwrap();
        write_file(&target, "db", "cache");
        #[cfg(unix)]
        let link_result = std::os::unix::fs::symlink(&target, root.join(".bifrost/cache"));
        #[cfg(windows)]
        let link_result = std::os::windows::fs::symlink_dir(&target, root.join(".bifrost/cache"));
        if let Err(error) = link_result {
            if error.kind() == io::ErrorKind::PermissionDenied
                || (cfg!(windows) && error.raw_os_error() == Some(1314))
            {
                eprintln!("skipping symlink cache test: symlink permission unavailable: {error}");
                return;
            }
            panic!("cannot create cache symlink: {error}");
        }
        let root = root.canonicalize().unwrap();
        let owned = AnalyzerOwnedPaths::new(&root);
        assert!(owned.contains(&root.join(".bifrost/cache/db")));
        assert!(!owned.contains(&target.join("db")));
        assert!(collect_workspace_files(&root).unwrap().is_empty());
    }

    #[test]
    fn collect_project_files_skips_dot_git_but_keeps_other_dotdirs() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        write_file(&root, "real.rs", "fn real() {}\n");
        // VCS internals must never be walked, even though `.git` is not matched
        // by `.gitignore` and hidden entries are otherwise kept.
        write_file(&root, ".git/sneaky.rs", "fn sneaky() {}\n");
        write_file(&root, ".git/info/exclude", "excluded.rs\n");
        write_file(&root, "excluded.rs", "fn excluded() {}\n");
        write_file(&root, ".gitignore", "sub/\n");
        write_file(&root, "sub/ignored.rs", "fn ignored() {}\n");
        // Legitimate dotted source/config stays in scope.
        write_file(&root, ".github/wf.rs", "fn wf() {}\n");

        let rels: BTreeSet<String> = collect_workspace_files(&root)
            .unwrap()
            .into_iter()
            .map(|file| file.rel_path().to_string_lossy().replace('\\', "/"))
            .collect();

        assert!(rels.contains("real.rs"), "{rels:?}");
        assert!(rels.contains(".github/wf.rs"), "{rels:?}");
        assert!(
            !rels.iter().any(|p| p.starts_with(".git/")),
            "`.git` internals must not be walked: {rels:?}"
        );
        assert!(
            !rels.contains("excluded.rs"),
            "`.git/info/exclude` must still apply: {rels:?}"
        );
        assert!(
            !rels.contains("sub/ignored.rs"),
            "`.gitignore` must still apply: {rels:?}"
        );
    }

    #[test]
    fn collect_project_files_keeps_tracked_files_that_match_gitignore() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = crate::gitblob::test_repo::init_repo(&root);
        write_file(&root, "src/db/mod.rs", "pub fn connection() {}\n");
        crate::gitblob::test_repo::commit_all(&repo, "tracked source");
        write_file(&root, ".gitignore", "db/\n");
        write_file(&root, "generated/db/ignored.rs", "fn generated() {}\n");

        let rels: BTreeSet<String> = collect_workspace_files(&root)
            .unwrap()
            .into_iter()
            .map(|file| file.rel_path().to_string_lossy().replace('\\', "/"))
            .collect();

        assert!(rels.contains("src/db/mod.rs"), "{rels:?}");
        assert!(!rels.contains("generated/db/ignored.rs"), "{rels:?}");
        let project = FilesystemProject::new(&root).unwrap();
        assert!(
            project
                .analyzable_files(Language::Rust)
                .unwrap()
                .contains(&ProjectFile::new(&root, "src/db/mod.rs"))
        );
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10321: every update stat-ed every cached symlink, so its cost grew with the symlink count"
    )]
    fn symlink_revalidation_rechecks_only_links_a_change_can_affect() {
        use super::super::project_reads::measure_project_io;
        let temp = quiet_temp_dir();
        let root = temp.path().join("workspace");
        std::fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let outside = TempDir::new().unwrap();
        write_file(&root, "unrelated.txt", "unrelated\n");
        write_file(&root, "sub/inner.txt", "inner\n");
        write_file(outside.path(), "external.txt", "external\n");
        for index in 0..20 {
            write_file(&root, &format!("targets/t{index}.txt"), "target\n");
            std::os::unix::fs::symlink(
                root.join(format!("targets/t{index}.txt")),
                root.join(format!("link{index}.txt")),
            )
            .unwrap();
        }
        std::os::unix::fs::symlink("sub/inner.txt", root.join("deep.link")).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("external.txt"),
            root.join("external.link"),
        )
        .unwrap();
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        cache.listing().unwrap();
        // Allow the discovered inputs and absent ancestor proxies to age.
        age_ignore_test_inputs(&root);
        refill_until_ignore_receipt_certified(&cache);
        let changed = |paths: &[&str]| -> BTreeSet<ProjectFile> {
            paths
                .iter()
                .map(|path| ProjectFile::new(&root, *path))
                .collect()
        };
        // The rechecks, and the in-workspace links the index offered for them.
        let recheck = |paths: &[&str]| {
            let counts =
                measure_project_io(|| cache.revalidate_symlink_omissions(&changed(paths))).1;
            (counts.symlink_candidates, counts.symlink_rechecks)
        };

        // Only the link to a target outside the workspace has no event to
        // wait for, and no in-workspace link is even considered.
        assert_eq!(recheck(&["unrelated.txt"]), (0, 1), "unrelated change");
        assert!(cache.cached_listing().is_some());
        // A changed target, and a changed ancestor of a target, name their links.
        assert_eq!(recheck(&["targets/t3.txt"]), (1, 2), "changed target");
        assert_eq!(recheck(&["sub"]), (1, 2), "changed ancestor of a target");
        assert_eq!(recheck(&["link4.txt"]), (1, 2), "changed link");
        assert_eq!(
            recheck(&["targets/t3.txt", "link3.txt", "link4.txt"]),
            (2, 3),
            "a link named by two changed paths is considered once"
        );
        assert!(cache.cached_listing().is_some());

        std::fs::remove_file(root.join("targets/t3.txt")).unwrap();
        recheck(&["targets/t3.txt"]);
        assert!(
            cache.cached_listing().is_none(),
            "a deleted target must invalidate the listing"
        );
        cache.listing().unwrap();
        std::fs::remove_dir_all(root.join("sub")).unwrap();
        recheck(&["sub"]);
        assert!(
            cache.cached_listing().is_none(),
            "a removed ancestor of a target must invalidate the listing"
        );
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10321: a link resolved through another symlink kept its class after the hop changed"
    )]
    fn symlink_reached_through_another_symlink_is_rechecked_on_every_update() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        write_file(&root, "unrelated.txt", "unrelated\n");
        write_file(&root, "data.txt", "data\n");
        write_file(&root, "hops/.keep", "");
        std::os::unix::fs::symlink("../data.txt", root.join("hops/alias")).unwrap();
        std::os::unix::fs::symlink("hops/alias", root.join("chain.link")).unwrap();
        let cache = WorkspaceFileListingCache::new(root.clone());
        cache.listing().unwrap();
        // The hop may be ignored or unlisted, so its change may arrive with no
        // event on a recorded path. Only an unrelated path is reported here.
        std::fs::remove_file(root.join("hops/alias")).unwrap();
        cache.revalidate_symlink_omissions(&[ProjectFile::new(&root, "unrelated.txt")].into());
        assert!(
            cache.cached_listing().is_none(),
            "a dangling chain must invalidate the listing"
        );
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10321: a Git listing made a symlink to a FIFO an analyzable file"
    )]
    fn git_listing_keeps_a_symlink_to_a_fifo_out_of_the_files() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = crate::gitblob::test_repo::init_repo(&root);
        write_file(&root, "tracked.rs", "fn tracked() {}\n");
        crate::gitblob::test_repo::commit_all(&repo, "tracked source");
        let status = std::process::Command::new("mkfifo")
            .arg(root.join("pipe"))
            .status()
            .unwrap();
        assert!(status.success());
        std::os::unix::fs::symlink("pipe", root.join("generated.rs")).unwrap();

        let listing = collect_workspace_files_with_omissions(&root).unwrap();
        let generated = ProjectFile::new(&root, "generated.rs");
        assert!(!listing.files.contains(&generated), "{:?}", listing.files);
        assert!(
            listing.omissions.iter().any(|omission| {
                omission.path == std::path::Path::new("generated.rs")
                    && omission.reason == WorkspaceFileOmissionReason::NonRegular
            }),
            "{:?}",
            listing.omissions
        );
    }

    #[test]
    fn collect_project_files_includes_nonignored_untracked_files() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = crate::gitblob::test_repo::init_repo(&root);
        write_file(&root, "tracked.rs", "fn tracked() {}\n");
        crate::gitblob::test_repo::commit_all(&repo, "tracked source");
        write_file(&root, "generated.rs", "fn generated() {}\n");
        write_file(&root, ".gitignore", "ignored/\n");
        write_file(&root, "ignored/ignored.rs", "fn ignored() {}\n");

        let rels: BTreeSet<String> = collect_workspace_files(&root)
            .unwrap()
            .into_iter()
            .map(|file| file.rel_path().to_string_lossy().replace('\\', "/"))
            .collect();

        assert!(rels.contains("tracked.rs"), "{rels:?}");
        assert!(rels.contains("generated.rs"), "{rels:?}");
        assert!(!rels.contains("ignored/ignored.rs"), "{rels:?}");
    }

    #[cfg(windows)]
    #[test]
    fn reserved_watcher_creation_and_removal_refresh_inventory() {
        let temp = TempDir::new().unwrap();
        // canonicalize supplies the extended-length namespace needed to create
        // a literal reserved name rather than opening a Win32 device.
        let root = temp.path().canonicalize().unwrap();
        let repo = crate::gitblob::test_repo::init_repo(&root);
        write_file(&root, "kept.rs", "fn kept() {}\n");
        crate::gitblob::test_repo::commit_all(&repo, "tracked source");
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, Arc::clone(&cache)).unwrap();
        let mut listing = project.all_files_with_omissions().unwrap();
        let disk_path = root.join("NUL.rs");
        let changed = BTreeSet::from([ProjectFile::new(&root, "NUL.rs")]);

        std::fs::write(&disk_path, "fn hidden() {}\n").unwrap();
        assert!(project.update_cached_listing_for_path(Path::new("NUL.rs")));
        let immediate = project.all_files_with_omissions().unwrap();
        let fresh = collect_workspace_files_with_omissions(&root).unwrap();
        assert_eq!(**immediate.files(), fresh.files);
        assert_eq!(**immediate.omissions(), fresh.omissions);
        assert!(
            immediate
                .omissions()
                .iter()
                .any(|omission| omission.path == Path::new("NUL.rs"))
        );
        resolve_update_paths_with_refresh(&project, &changed, &mut listing, &|_| false).unwrap();
        let fresh = collect_workspace_files_with_omissions(&root).unwrap();
        assert_eq!(**listing.files(), fresh.files);
        assert_eq!(**listing.omissions(), fresh.omissions);
        assert!(
            listing
                .omissions()
                .iter()
                .any(|omission| omission.path == Path::new("NUL.rs"))
        );

        std::fs::remove_file(&disk_path).unwrap();
        assert!(project.update_cached_listing_for_path(Path::new("NUL.rs")));
        let immediate = project.all_files_with_omissions().unwrap();
        let fresh = collect_workspace_files_with_omissions(&root).unwrap();
        assert_eq!(**immediate.files(), fresh.files);
        assert_eq!(**immediate.omissions(), fresh.omissions);
        assert!(
            !immediate
                .omissions()
                .iter()
                .any(|omission| omission.path == Path::new("NUL.rs"))
        );
        resolve_update_paths_with_refresh(&project, &changed, &mut listing, &|_| false).unwrap();
        let fresh = collect_workspace_files_with_omissions(&root).unwrap();
        assert_eq!(**listing.files(), fresh.files);
        assert_eq!(**listing.omissions(), fresh.omissions);
        assert!(
            !listing
                .omissions()
                .iter()
                .any(|omission| omission.path == Path::new("NUL.rs"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn workspace_listing_reports_symlink_without_changing_files() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        write_file(&root, "source.rs", "fn source() {}\n");
        std::os::unix::fs::symlink(root.join("source.rs"), root.join("linked.rs")).unwrap();

        let listing = collect_workspace_files_with_omissions(&root).unwrap();
        assert!(
            listing
                .files
                .contains(&ProjectFile::new(&root, "source.rs"))
        );
        assert!(
            !listing
                .files
                .contains(&ProjectFile::new(&root, "linked.rs"))
        );
        assert!(listing.omissions.iter().any(|omission| {
            omission.path == Path::new("linked.rs")
                && omission.reason == WorkspaceFileOmissionReason::Symlink
        }));

        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, Arc::clone(&cache)).unwrap();
        let (files, omissions, _) = project.all_files_with_omissions().unwrap().into_parts();
        assert_eq!(cache.walk_count(), 1);
        assert!(!files.contains(&ProjectFile::new(&root, "linked.rs")));
        assert!(omissions.iter().any(|omission| {
            omission.path == Path::new("linked.rs")
                && omission.reason == WorkspaceFileOmissionReason::Symlink
        }));
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12447: a listed file replaced by a dangling symlink was patched out as a deletion, losing its omission"
    )]
    fn listed_file_replaced_by_dangling_symlink_relists_with_its_omission() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        write_file(&root, "kept.rs", "fn kept() {}\n");
        write_file(&root, "replaced.rs", "fn replaced() {}\n");
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, Arc::clone(&cache)).unwrap();
        let mut listing = project.all_files_with_omissions().unwrap();
        assert_eq!(cache.walk_count(), 1);

        let replaced = ProjectFile::new(&root, "replaced.rs");
        std::fs::remove_file(replaced.abs_path()).unwrap();
        std::os::unix::fs::symlink(root.join("missing.rs"), replaced.abs_path()).unwrap();
        resolve_update_paths_with_refresh(
            &project,
            &BTreeSet::from([replaced.clone()]),
            &mut listing,
            &|_| false,
        )
        .unwrap();

        assert_eq!(cache.walk_count(), 2, "a new symlink needs enumeration");
        assert!(!listing.files().contains(&replaced));
        assert!(listing.omissions().iter().any(|omission| {
            omission.path == Path::new("replaced.rs")
                && omission.reason == WorkspaceFileOmissionReason::DanglingSymlink
        }));
    }

    #[test]
    fn listed_descendants_respects_components_and_roots() {
        let temp = TempDir::new().unwrap();
        // `ProjectFile` stores the normalized root, so the range bound and the
        // per-file root comparison need that same spelling.
        let root = temp.path().canonicalize().unwrap().normalize();
        let other = root.join("other");
        let listing = [
            (root.as_path(), "a/b"),
            (root.as_path(), "a/b/c.rs"),
            (root.as_path(), "a/b.rs"),
            (root.as_path(), "a/b2/c.rs"),
            (root.as_path(), "foo/file.rs"),
            (root.as_path(), "foobar/file.rs"),
            (other.as_path(), "a/b/c.rs"),
        ]
        .into_iter()
        .map(|(r, p)| ProjectFile::new(r, p))
        .collect::<BTreeSet<_>>();
        let descendants = |prefix: &str| {
            listed_descendants(&listing, &root, Path::new(prefix))
                .cloned()
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(
            descendants("a/b"),
            BTreeSet::from([ProjectFile::new(&root, "a/b/c.rs")])
        );
        assert_eq!(
            descendants("foo"),
            BTreeSet::from([ProjectFile::new(&root, "foo/file.rs")])
        );
        assert!(descendants("").is_empty());
        assert!(descendants(".").is_empty());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18764: directory-only update left same-path files under a swapped directory stale"
    )]
    fn directory_swap_resolves_old_and_new_descendants() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        write_file(&root, "a/b/shared.rs", "old");
        write_file(&root, "a/b/old.rs", "old");
        write_file(&root, "a/b/package.json", "{}");
        write_file(&root, "foobar/unrelated.rs", "unrelated");
        write_file(&root, "foo/file.rs", "old");
        write_file(&root, "a/b2/sibling.rs", "sibling");
        let project = FilesystemProject::new(&root).unwrap();
        let mut listing = project.all_files_with_omissions().unwrap();
        std::fs::remove_dir_all(root.join("a/b")).unwrap();
        write_file(&root, "a/b/shared.rs", "new");
        write_file(&root, "a/b/new.rs", "new");
        write_file(&root, "a/b/package.json", "{\"name\":\"new\"}");
        let changed = BTreeSet::from([ProjectFile::new(&root, "a/b")]);
        let resolved =
            resolve_update_paths_with_refresh(&project, &changed, &mut listing, &|_| false)
                .unwrap();
        for path in [
            "a/b/shared.rs",
            "a/b/old.rs",
            "a/b/new.rs",
            "a/b/package.json",
        ] {
            assert!(
                resolved.contains(&ProjectFile::new(&root, path)),
                "{resolved:?}"
            );
        }
        assert!(!resolved.contains(&ProjectFile::new(&root, "a/b2/sibling.rs")));
    }

    #[test]
    fn case_variant_directory_update_resolves_listed_descendants() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        write_file(&root, "src/file.rs", "old");
        if !root.join("SRC").exists() {
            // Only a case-insensitive filesystem reports a variant spelling.
            return;
        }
        let project = FilesystemProject::new(&root).unwrap();
        let mut listing = project.all_files_with_omissions().unwrap();
        std::fs::remove_dir_all(root.join("src")).unwrap();
        write_file(&root, "src/file.rs", "new");
        let changed = BTreeSet::from([ProjectFile::new(&root, "SRC")]);
        let resolved =
            resolve_update_paths_with_refresh(&project, &changed, &mut listing, &|_| false)
                .unwrap();
        assert!(
            resolved.contains(&ProjectFile::new(&root, "src/file.rs")),
            "{resolved:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12447: a listed file replaced by a directory stayed a member after a point update"
    )]
    fn listed_file_replaced_by_directory_relists() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        write_file(&root, "kept.rs", "fn kept() {}\n");
        write_file(&root, "replaced.rs", "fn replaced() {}\n");
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, Arc::clone(&cache)).unwrap();
        let mut listing = project.all_files_with_omissions().unwrap();
        assert_eq!(cache.walk_count(), 1);

        let replaced = ProjectFile::new(&root, "replaced.rs");
        std::fs::remove_file(replaced.abs_path()).unwrap();
        std::fs::create_dir(replaced.abs_path()).unwrap();
        write_file(&root, "replaced.rs/nested.rs", "fn nested() {}\n");
        resolve_update_paths_with_refresh(
            &project,
            &BTreeSet::from([replaced.clone()]),
            &mut listing,
            &|_| false,
        )
        .unwrap();

        assert_eq!(
            cache.walk_count(),
            2,
            "a directory replacement needs enumeration"
        );
        assert!(!listing.files().contains(&replaced));
        assert!(
            listing
                .files()
                .contains(&ProjectFile::new(&root, "replaced.rs/nested.rs"))
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12447: a directory replaced by a file aborted the update instead of removing its children"
    )]
    fn directory_replaced_by_file_patches_children_out_without_walking() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        write_file(&root, "kept.rs", "fn kept() {}\n");
        write_file(&root, "old/child.rs", "fn child() {}\n");
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, Arc::clone(&cache)).unwrap();
        let mut listing = project.all_files_with_omissions().unwrap();
        assert_eq!(cache.walk_count(), 1);

        let child = ProjectFile::new(&root, "old/child.rs");
        let replacement = ProjectFile::new(&root, "old");
        std::fs::remove_dir_all(root.join("old")).unwrap();
        write_file(&root, "old", "now a file\n");
        resolve_update_paths_with_refresh(
            &project,
            &BTreeSet::from([child.clone(), replacement.clone()]),
            &mut listing,
            &|_| false,
        )
        .unwrap();

        assert_eq!(
            cache.walk_count(),
            1,
            "the replacement and its removed children are patched in place"
        );
        assert!(!listing.files().contains(&child));
        assert!(listing.files().contains(&replacement));
        assert!(
            listing
                .files()
                .contains(&ProjectFile::new(&root, "kept.rs"))
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12447: a directory deletion reported without its children left every former child listed"
    )]
    fn removed_directory_reported_without_children_relists() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        write_file(&root, "kept.rs", "fn kept() {}\n");
        write_file(&root, "old/child.rs", "fn child() {}\n");
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, Arc::clone(&cache)).unwrap();
        let mut listing = project.all_files_with_omissions().unwrap();
        assert_eq!(cache.walk_count(), 1);

        let child = ProjectFile::new(&root, "old/child.rs");
        std::fs::remove_dir_all(root.join("old")).unwrap();
        resolve_update_paths_with_refresh(
            &project,
            &BTreeSet::from([ProjectFile::new(&root, "old")]),
            &mut listing,
            &|_| false,
        )
        .unwrap();

        assert_eq!(cache.walk_count(), 2, "a directory removal needs a walk");
        assert!(!listing.files().contains(&child));
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12447: deleting a directory with only an omitted symlink left its stale omission"
    )]
    fn removed_directory_with_only_omitted_symlink_relists() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        write_file(&root, "kept.rs", "fn kept() {}\n");
        std::fs::create_dir(root.join("old")).unwrap();
        std::os::unix::fs::symlink(root.join("missing.rs"), root.join("old/link.rs")).unwrap();
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, Arc::clone(&cache)).unwrap();
        let mut listing = project.all_files_with_omissions().unwrap();
        assert_eq!(cache.walk_count(), 1);
        assert!(
            listing
                .omissions()
                .iter()
                .any(|omission| omission.path == Path::new("old/link.rs"))
        );

        std::fs::remove_dir_all(root.join("old")).unwrap();
        resolve_update_paths_with_refresh(
            &project,
            &BTreeSet::from([ProjectFile::new(&root, "old")]),
            &mut listing,
            &|_| false,
        )
        .unwrap();

        assert_eq!(
            cache.walk_count(),
            2,
            "a removed omission needs enumeration"
        );
        assert!(
            !listing
                .omissions()
                .iter()
                .any(|omission| omission.path.starts_with("old"))
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12447: removing the last listed file under a .bifrostignore kept its rules, so the receipt differed from a fresh listing"
    )]
    fn removing_last_file_under_ignore_rules_relists() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        write_file(&root, ".gitignore", "sub/.bifrostignore\n");
        write_file(&root, "sub/.bifrostignore", "ignored.rs\n");
        write_file(&root, "sub/a.rs", "fn a() {}\n");
        write_file(&root, "plain/b.rs", "fn b() {}\n");
        write_file(&root, "plain/c.rs", "fn c() {}\n");
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, Arc::clone(&cache)).unwrap();
        let mut listing = project.all_files_with_omissions().unwrap();
        assert_eq!(cache.walk_count(), 1);
        assert!(
            !listing
                .files()
                .contains(&ProjectFile::new(&root, "sub/.bifrostignore"))
        );

        // A directory without rules is patched in place.
        let plain = ProjectFile::new(&root, "plain/b.rs");
        std::fs::remove_file(plain.abs_path()).unwrap();
        resolve_update_paths_with_refresh(
            &project,
            &BTreeSet::from([plain]),
            &mut listing,
            &|_| false,
        )
        .unwrap();
        assert_eq!(cache.walk_count(), 1);

        // Emptying the rule-bearing directory re-lists.
        let last = ProjectFile::new(&root, "sub/a.rs");
        std::fs::remove_file(last.abs_path()).unwrap();
        resolve_update_paths_with_refresh(
            &project,
            &BTreeSet::from([last.clone()]),
            &mut listing,
            &|_| false,
        )
        .unwrap();
        assert_eq!(cache.walk_count(), 2);
        assert!(!listing.files().contains(&last));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12447: a watcher point deletion kept ignore rules that a fresh listing drops"
    )]
    fn point_removal_of_last_file_under_ignore_rules_relists() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = crate::gitblob::test_repo::init_repo(&root);
        write_file(&root, "kept.rs", "fn kept() {}\n");
        write_file(&root, ".gitignore", "sub/.bifrostignore\n");
        write_file(&root, "sub/.bifrostignore", "ignored.rs\n");
        write_file(&root, "sub/a.rs", "fn a() {}\n");
        crate::gitblob::test_repo::commit_all(&repo, "track point removal");
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, Arc::clone(&cache)).unwrap();
        project.all_files_with_omissions().unwrap();
        assert_eq!(cache.walk_count(), 1);
        let before = project.ignore_rules_digest().unwrap();

        std::fs::remove_file(root.join("sub/a.rs")).unwrap();
        assert!(
            !project.update_cached_listing_for_path(Path::new("sub/a.rs")),
            "a point removal that empties a rule-bearing directory must re-list"
        );
        project.invalidate_cached_file_listing();
        let fresh = FilesystemProject::new(&root).unwrap();
        assert_ne!(before, fresh.ignore_rules_digest().unwrap());
        assert_eq!(
            project.ignore_rules_digest().unwrap(),
            fresh.ignore_rules_digest().unwrap()
        );
    }

    #[test]
    fn collect_project_files_maps_tracked_ignored_files_into_subdirectory_workspace() {
        let temp = TempDir::new().unwrap();
        let repo_root = temp.path().canonicalize().unwrap();
        let repo = crate::gitblob::test_repo::init_repo(&repo_root);
        write_file(
            &repo_root,
            "packages/app/src/db/mod.rs",
            "pub fn connection() {}\n",
        );
        write_file(&repo_root, "packages/lib/tracked.rs", "fn tracked() {}\n");
        crate::gitblob::test_repo::commit_all(&repo, "tracked app source");
        write_file(&repo_root, ".gitignore", "db/\n");
        // The enumeration is scoped to the workspace subtree. Tracked and
        // untracked files on both sides of that boundary pin the membership.
        write_file(&repo_root, "packages/app/untracked.rs", "fn app() {}\n");
        write_file(&repo_root, "packages/lib/untracked.rs", "fn lib() {}\n");
        let app_root = repo_root.join("packages/app");

        let rels: BTreeSet<String> = collect_workspace_files(&app_root)
            .unwrap()
            .into_iter()
            .map(|file| file.rel_path().to_string_lossy().replace('\\', "/"))
            .collect();

        assert_eq!(
            rels,
            BTreeSet::from(["src/db/mod.rs".to_string(), "untracked.rs".to_string()])
        );
    }

    #[test]
    fn collect_project_files_walks_explicit_root_ignored_by_ancestor_repository() {
        let temp = TempDir::new().unwrap();
        let repo_root = temp.path().canonicalize().unwrap();
        let repo = crate::gitblob::test_repo::init_repo(&repo_root);
        write_file(&repo_root, ".gitignore", "/target/\n");
        crate::gitblob::test_repo::commit_all(&repo, "ignore build output");
        write_file(
            &repo_root,
            "target/extracted/main.go",
            "package main\n\nfunc main() {}\n",
        );
        let extracted_root = repo_root.join("target/extracted");

        let rels: BTreeSet<String> = collect_workspace_files(&extracted_root)
            .unwrap()
            .into_iter()
            .map(|file| file.rel_path().to_string_lossy().replace('\\', "/"))
            .collect();

        assert_eq!(rels, BTreeSet::from(["main.go".to_string()]));
    }

    #[cfg(unix)]
    #[test]
    fn collect_project_files_maps_tracked_ignored_files_through_symlinked_workspace() {
        let temp = TempDir::new().unwrap();
        let repo_root = temp.path().join("repo");
        std::fs::create_dir(&repo_root).unwrap();
        let repo_root = repo_root.canonicalize().unwrap();
        let repo = crate::gitblob::test_repo::init_repo(&repo_root);
        write_file(
            &repo_root,
            "packages/app/src/db/mod.rs",
            "pub fn connection() {}\n",
        );
        crate::gitblob::test_repo::commit_all(&repo, "tracked app source");
        write_file(&repo_root, ".gitignore", "db/\n");
        let linked_root = temp.path().join("linked-app");
        std::os::unix::fs::symlink(repo_root.join("packages/app"), &linked_root).unwrap();

        let rels: BTreeSet<String> = collect_workspace_files(&linked_root)
            .unwrap()
            .into_iter()
            .map(|file| file.rel_path().to_string_lossy().replace('\\', "/"))
            .collect();

        assert_eq!(rels, BTreeSet::from(["src/db/mod.rs".to_string()]));
    }

    #[test]
    fn workspace_file_listing_cache_refreshes_git_index_union_on_invalidate() {
        // Tracked files shadowed by broad ignore patterns are listed via the
        // git-index union, not the walk; invalidation must recompute both.
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        let repo = crate::gitblob::test_repo::init_repo(&root);
        write_file(&root, "src/db/mod.rs", "pub fn connection() {}\n");
        crate::gitblob::test_repo::commit_all(&repo, "tracked source");
        write_file(&root, ".gitignore", "db/\n");

        let cache = WorkspaceFileListingCache::new(root.clone());
        let tracked = ProjectFile::new(&root, "src/db/mod.rs");
        assert!(cache.files().unwrap().contains(&tracked));

        // Ignored and untracked: hidden even after invalidation.
        let generated = write_file(&root, "generated/db/new.rs", "fn generated() {}\n");
        cache.invalidate();
        assert!(!cache.files().unwrap().contains(&generated));
        assert!(cache.files().unwrap().contains(&tracked));

        // Staging the ignored file makes it tracked; the refreshed index
        // union must list it after the next invalidation.
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("generated/db/new.rs")).unwrap();
        index.write().unwrap();
        cache.invalidate();
        assert!(cache.files().unwrap().contains(&generated));
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#2542: cached constructor listings hid newly added Kotlin source after invalidation"
    )]
    #[test]
    fn filesystem_project_invalidation_discards_constructor_listing() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        write_file(&root, "a.rs", "fn a() {}\n");
        let project = FilesystemProject::new(&root).unwrap();

        let added = write_file(&root, "b.rs", "fn b() {}\n");
        project.invalidate_cached_file_listing();

        assert!(project.all_files_shared().unwrap().contains(&added));
        assert_eq!(project.workspace_file_listing_count(), 1);
    }

    #[test]
    fn authoritative_walk_sees_nested_manifest_without_cache_event() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        write_file(&root, "a.rs", "fn a() {}\n");
        let listing = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, listing).unwrap();
        let before = project.all_files_shared().unwrap();
        let added = write_file(&root, "nested/pom.xml", "<project/>\n");
        assert!(!before.contains(&added));
        assert!(!project.all_files().unwrap().contains(&added));
        assert!(project.authoritative_files().unwrap().contains(&added));
    }

    /// Invalidation must also drop the cached `.bifrostignore` matcher, or the
    /// project keeps answering from the rules it read before the edit. The
    /// oracle is the rule file on disk after the edit.
    #[test]
    fn invalidation_rereads_edited_bifrostignore_rules() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        write_file(&root, ".bifrostignore", "vendor/\n");
        let kept = write_file(&root, "a.rs", "fn a() {}\n");
        let vendored = write_file(&root, "vendor/x.rs", "fn x() {}\n");
        let project = FilesystemProject::new(&root).unwrap();

        assert!(project.is_bifrostignored(Path::new("vendor/x.rs")).unwrap());
        assert_eq!(
            BTreeSet::from([kept.clone()]),
            project.analyzable_files(Language::Rust).unwrap()
        );

        write_file(&root, ".bifrostignore", "a.rs\n");
        project.invalidate_cached_file_listing();

        assert!(!project.is_bifrostignored(Path::new("vendor/x.rs")).unwrap());
        assert!(project.is_bifrostignored(Path::new("a.rs")).unwrap());
        assert_eq!(
            BTreeSet::from([vendored]),
            project.analyzable_files(Language::Rust).unwrap()
        );
    }

    /// `is_bifrostignored` answers one path per call and callers ask it per
    /// path across a whole revision, so its cost must not include a
    /// whole-workspace listing once the ignore matcher exists. On a
    /// `FilesystemProject` with no listing cache each listing is a fresh
    /// directory walk plus a repository-wide `git status` subprocess, which
    /// made a warm `--diff-base` policy run spawn one `git status` per
    /// committed blob (#2769).
    #[test]
    fn repeated_ignore_questions_take_one_workspace_listing() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        write_file(&root, ".bifrostignore", "vendor/\n");
        write_file(&root, "kept.rs", "fn kept() {}\n");
        write_file(&root, "vendor/skipped.rs", "fn skipped() {}\n");
        let project = FilesystemProject::new(&root).unwrap();

        // The discovery fill already compiled the matcher. Probes must use
        // those same rules without asking for another listing.
        for _ in 0..8 {
            assert!(
                project
                    .is_bifrostignored(Path::new("vendor/skipped.rs"))
                    .unwrap()
            );
            assert!(!project.is_bifrostignored(Path::new("kept.rs")).unwrap());
        }

        assert_eq!(
            project.workspace_file_listing_count(),
            0,
            "the discovery fill built the matcher; every later probe reuses it"
        );
    }

    /// `.bifrostignore` uses gitignore syntax, so Git is the oracle: the same
    /// tree is listed by `git ls-files --others --exclude-per-directory`
    /// naming `.bifrostignore` as the per-directory ignore file, and every
    /// answer the project gives must agree with it.
    ///
    /// The rules cover a leading byte-order mark, negation and last match
    /// wins, a negation that cannot re-include a file under an excluded
    /// directory, directory-only rules next to a regular file of the same
    /// name, anchored and middle-slash rules, `**` globs, a nested ignore file
    /// whose whitelist overrides the root rule, and a directory that is named
    /// `.bifrostignore` (Git reads no rules from it, and neither may we).
    #[test]
    fn bifrostignore_answers_agree_with_git_on_a_rule_family() {
        const ROOT_RULES: &str = concat!(
            "\u{feff}vendor/\n",
            "!vendor/keep.rs\n",
            "*.gen.rs\n",
            "!keep.gen.rs\n",
            "/anchored.rs\n",
            "lib/inner.rs\n",
            "docs/**/*.rs\n",
            "**/cache/\n",
            "out/\n",
            "tmp.rs/\n",
            "build\n",
        );
        const SUB_RULES: &str = "!kept.gen.rs\n/local.rs\n";
        const TREE: [&str; 26] = [
            "a.rs",
            "vendor/x.rs",
            "vendor/keep.rs",
            "one.gen.rs",
            "keep.gen.rs",
            "sub/kept.gen.rs",
            "sub/dropped.gen.rs",
            "sub/local.rs",
            "sub/deeper/local.rs",
            "anchored.rs",
            "src/anchored.rs",
            "lib/inner.rs",
            "src/lib/inner.rs",
            "docs/a.rs",
            "docs/x/y/b.rs",
            "docs/readme.md",
            "cache/a.rs",
            "deep/cache/b.rs",
            "out",
            "src/out/x.rs",
            "tmp.rs",
            "nested/tmp.rs/inner.rs",
            "build",
            "tools/build/x.rs",
            "docs2/a.rs",
            "sub/.bifrostignore",
        ];

        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        write_file(&root, BIFROST_IGNORE_FILE_NAME, ROOT_RULES);
        for rel in TREE {
            if rel != "sub/.bifrostignore" {
                write_file(&root, rel, "fn f() {}\n");
            }
        }
        write_file(&root, "sub/.bifrostignore", SUB_RULES);
        std::fs::create_dir_all(root.join("docs2").join(BIFROST_IGNORE_FILE_NAME)).unwrap();

        let git = |args: &[&str]| {
            let output = std::process::Command::new("git")
                .current_dir(&root)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .output()
                .expect("run git");
            assert!(
                output.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            output.stdout
        };
        git(&["init", "-q", "."]);
        let listed = git(&[
            "ls-files",
            "-z",
            "--others",
            "--exclude-per-directory=.bifrostignore",
        ]);
        let git_kept: BTreeSet<PathBuf> = String::from_utf8(listed)
            .unwrap()
            .split('\0')
            .filter(|rel| !rel.is_empty())
            .map(PathBuf::from)
            .collect();
        // Guard against a vacuous oracle: Git must have read the rules.
        assert!(!git_kept.contains(Path::new("vendor/x.rs")), "{git_kept:?}");
        assert!(
            git_kept.contains(Path::new("sub/kept.gen.rs")),
            "{git_kept:?}"
        );

        let project = FilesystemProject::new(&root).unwrap();
        let disagreements: Vec<(&str, bool)> = TREE
            .iter()
            .map(|rel| (*rel, project.is_bifrostignored(Path::new(rel)).unwrap()))
            .filter(|(rel, ignored)| *ignored == git_kept.contains(Path::new(rel)))
            .collect();
        assert!(
            disagreements.is_empty(),
            "is_bifrostignored disagrees with git on {disagreements:?}; git kept {git_kept:?}"
        );

        let all_files = project.all_files().unwrap();
        let expected: BTreeSet<ProjectFile> = all_files
            .iter()
            .filter(|file| file.language() == Language::Rust)
            .filter(|file| git_kept.contains(file.rel_path()))
            .cloned()
            .collect();
        assert_eq!(expected, project.analyzable_files(Language::Rust).unwrap());
        assert_eq!(
            expected,
            project
                .analyzable_files_from(&all_files, Language::Rust)
                .unwrap()
        );
    }

    /// Git reads ignore files as bytes, but `.bifrostignore` rules must be
    /// UTF-8, so here Bifrost deliberately differs from Git. Rules that cannot
    /// be read must not be taken for "no rules": the analyzable listing fails
    /// with the read error instead of analyzing files the user excluded. The
    /// single-path probe must preserve the same failure rather than classify
    /// the path as visible or ignored.
    #[test]
    #[brokk_bifrost_test_macros::hardwon("#12889: unreadable rules classified paths as visible")]
    fn ignore_receipt_unreadable_bifrostignore_fails_selection_and_classification() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        write_file(&root, "a.rs", "fn a() {}\n");
        let project = FilesystemProject::new(&root).unwrap();
        std::fs::write(root.join(BIFROST_IGNORE_FILE_NAME), b"vendor/\n\xff\xfe\n").unwrap();
        project.invalidate_cached_file_listing();
        assert!(project.is_bifrostignored(Path::new("a.rs")).is_err());
        let error = project.analyzable_files(Language::Rust).unwrap_err();
        assert_eq!(io::ErrorKind::InvalidData, error.kind(), "{error}");
        // Construction also fills the listing and reads its rule inputs.
        let error = FilesystemProject::new(&root).unwrap_err();
        assert_eq!(io::ErrorKind::InvalidData, error.kind(), "{error}");
    }

    #[test]
    fn fileset_project_disables_persistence() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let project = FileSetProject::new(root.clone(), [PathBuf::from("A.java")]);
        assert_eq!(project.root(), root.normalize());
        assert!(project.persistence_root().is_none());
    }

    /// A multi-root session has no repository of its own, but it does have a
    /// persistence identity: the machine-local directory named by its root set.
    #[test]
    fn multi_root_project_persists_under_the_machine_cache_root() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let first = root.join("service-a");
        let second = root.join("service-b");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        let cache_root = root.join("machine-cache");

        let project =
            MultiRootProject::with_cache_root([first.clone(), second.clone()], cache_root.clone())
                .unwrap();
        let persistence_root = project
            .persistence_root()
            .expect("a multi-root project persists")
            .to_path_buf();

        assert!(
            persistence_root.starts_with(&cache_root),
            "expected a machine-local directory, got {}",
            persistence_root.display()
        );
        assert!(
            !persistence_root.starts_with(&first) && !persistence_root.starts_with(&second),
            "no member repository may host the shared database: {}",
            persistence_root.display()
        );
        assert_eq!(
            MultiRootProject::with_cache_root([second, first], cache_root)
                .unwrap()
                .persistence_root(),
            Some(persistence_root.as_path()),
            "the same folders in the other order are the same workspace"
        );
        assert!(
            !persistence_root.exists(),
            "constructing a project must not create cache directories"
        );
    }

    /// Sibling roots share their parent as the workspace root, and every file
    /// is listed relative to it. The oracle is the directory layout the test
    /// builds. The three-root case nests two roots one level deeper than the
    /// third, and the third sorts last, so only the last root lifts the
    /// ancestor from `group` to the parent.
    #[test]
    fn multi_root_project_roots_sibling_folders_at_their_parent() {
        let temp = TempDir::new().unwrap();
        let parent = temp.path().canonicalize().unwrap().normalize();
        let cache_root = parent.join("machine-cache");

        let a = write_file(&parent, "service-a/a.rs", "fn a() {}\n");
        let b = write_file(&parent, "service-b/b.rs", "fn b() {}\n");
        let two = MultiRootProject::with_cache_root(
            [parent.join("service-a"), parent.join("service-b")],
            cache_root.clone(),
        )
        .unwrap();
        assert_eq!(two.root(), parent.as_path());
        assert_eq!(BTreeSet::from([a, b]), two.all_files().unwrap());

        let grouped_a = write_file(&parent, "group/x/x.rs", "fn x() {}\n");
        let grouped_b = write_file(&parent, "group/y/y.rs", "fn y() {}\n");
        let lone = write_file(&parent, "lone/z.rs", "fn z() {}\n");
        let three = MultiRootProject::with_cache_root(
            [
                parent.join("group").join("x"),
                parent.join("group").join("y"),
                parent.join("lone"),
            ],
            cache_root,
        )
        .unwrap();
        assert_eq!(three.root(), parent.as_path());
        assert_eq!(
            BTreeSet::from([grouped_a, grouped_b, lone]),
            three.all_files().unwrap()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14817: folding the process-wide input epoch into analysis_generation let one workspace's publication mark another workspace's in-flight work execution-dependent"
    )]
    fn input_epoch_advance_leaves_every_project_generation_unchanged() {
        // Policy units, typestate evaluation and selected resolution compare
        // analysis_generation before and after their work to decide whether
        // their inputs moved. A runtime or model publication in another
        // workspace advances only the input epoch, so they must not see it.
        struct FixedGeneration(TestProject);
        impl Project for FixedGeneration {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(rel_path)
            }
            fn analysis_generation(&self) -> u64 {
                41
            }
        }
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let project = FixedGeneration(TestProject::new(&root, Language::Rust));
        let before = project.analysis_generation();
        assert_ne!(before, 0, "the fixture must expose a nonzero generation");
        let epoch_before = analyzer_input_epoch();

        advance_analyzer_input_epoch();

        assert!(analyzer_input_epoch() > epoch_before);
        assert_eq!(project.analysis_generation(), before);
    }

    #[test]
    fn listing_invalidate_and_path_update_each_advance_stamp_once() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let first = write_file(&root, "first.rs", "fn first() {}\n");
        let second = write_file(&root, "second.rs", "fn second() {}\n");
        let cache = Arc::new(WorkspaceFileListingCache::new(root));
        cache.files().unwrap();
        let before = cache.view_stamp().generation;
        let cache_for_update = Arc::clone(&cache);
        let updating = thread::spawn(move || cache_for_update.update_path(&first, false));
        let cache_for_invalidate = Arc::clone(&cache);
        let invalidating = thread::spawn(move || cache_for_invalidate.invalidate());
        assert!(updating.join().unwrap());
        invalidating.join().unwrap();
        let after = cache.view_stamp().generation;
        assert!(after == before + 1 || after == before + 2);
        // An update after invalidation has no fresh listing to change.
        cache.files().unwrap();
        let before_update = cache.view_stamp().generation;
        assert!(cache.update_path(&second, false));
        assert_eq!(cache.view_stamp().generation, before_update + 1);
    }

    #[test]
    fn file_by_rel_path_rejects_directories() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("src/nested")).unwrap();
        write_file(&root, "src/lib.rs", "fn lib() {}\n");

        let test_project = TestProject::new(root.clone(), Language::Rust);
        assert!(
            test_project
                .file_by_rel_path(Path::new("src/lib.rs"))
                .is_some()
        );
        assert!(test_project.file_by_rel_path(Path::new("src")).is_none());

        let filesystem_project = FilesystemProject::new(&root).unwrap();
        assert!(
            filesystem_project
                .file_by_rel_path(Path::new("src/lib.rs"))
                .is_some()
        );
        assert!(
            filesystem_project
                .file_by_rel_path(Path::new("src"))
                .is_none()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13799: multi-root listing currentness omitted independent child cache revisions"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#16247: a raw symlinked TMPDIR root diverged from the canonical listing cache root"
    )]
    fn multi_root_listing_stamp_keeps_every_child_cache_chain() {
        if !rerun_test_with_symlinked_tempdir(
            "analyzer::project::tests::multi_root_listing_stamp_keeps_every_child_cache_chain",
            "BIFROST_ISSUE_16247_MULTI_ROOT_LISTING_CHILD",
        ) {
            return;
        }
        let temp = TempDir::new().unwrap();
        // MultiRootProject keeps the spelling it is given while each child
        // FilesystemProject canonicalizes; build both from one canonical root.
        let temp_root = temp.path().canonicalize().unwrap().normalize();
        let mut project = MultiRootProject::new(["first", "second"].map(|name| {
            let root = temp_root.join(name);
            std::fs::create_dir(&root).unwrap();
            write_file(&root, "app.cs", "class App {}\n");
            root
        }))
        .unwrap();
        let caches = project
            .roots
            .iter()
            .map(|root| Arc::new(WorkspaceFileListingCache::new(root.root().to_path_buf())))
            .collect::<Vec<_>>();
        project.roots = project
            .roots
            .iter()
            .zip(&caches)
            .map(|(root, cache)| {
                FilesystemProject::with_cached_listing(root.root(), Arc::clone(cache)).unwrap()
            })
            .collect();
        assert!(project.view_stamp().is_none());
        let before = project.file_listing_stamp().unwrap();
        assert_eq!(before.len(), 2);
        assert!(before.iter().all(|stamp| stamp.delegate.is_some()));
        caches[0].invalidate();
        let first_changed = project.file_listing_stamp().unwrap();
        assert_ne!(first_changed[0], before[0]);
        assert_eq!(first_changed[1], before[1]);
        caches[1].invalidate();
        let both_changed = project.file_listing_stamp().unwrap();
        assert_eq!(both_changed[0], first_changed[0]);
        assert_ne!(both_changed[1], first_changed[1]);
    }
}

/// The exact non-source probes behind a cached nearest-module answer.
#[derive(Clone, Debug)]
pub enum IdentityWalkInput {
    File {
        rel_path: String,
        blob: [u8; 20],
        content_digest: [u8; 32],
    },
    PathAbsent {
        rel_path: String,
    },
    Unavailable,
}

#[cfg(test)]
mod s1_listing_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#15001: plain frozen strict selections repeatedly walked their live inventory")]
    fn frozen_strict_plain_listing_never_walks_and_observed_listing_rechecks_rules() {
        use super::super::project_reads::measure_project_io;

        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().join("repo");
        let repo = git2::Repository::init(&root).unwrap();
        repo.index().unwrap().write().unwrap();
        std::fs::write(root.join("a.rs"), "fn a() {}\n").unwrap();
        std::fs::write(root.join("ignored.rs"), "fn ignored() {}\n").unwrap();
        std::fs::write(root.join("other.rs"), "fn other() {}\n").unwrap();
        std::fs::write(root.join(".bifrostignore"), "ignored.rs\n").unwrap();
        age_ignore_test_inputs(&root);
        let live = Arc::new(FilesystemProject::new(&root).unwrap());
        let inventory = live.all_files_shared().unwrap(); // consume construction seed
        let omissions = vec![WorkspaceFileOmission {
            link_target: None,
            path: PathBuf::from("frozen-hole"),
            reason: WorkspaceFileOmissionReason::Unknown,
            bounded: None,
        }];
        let selected = FileSetProject::from_listing(
            live.root(),
            [PathBuf::from("a.rs"), PathBuf::from("ignored.rs")],
            omissions.clone(),
        )
        .with_live_delegate(Arc::clone(&live), Arc::clone(&inventory));
        let expected = BTreeSet::from([
            ProjectFile::new(live.root(), "a.rs"),
            ProjectFile::new(live.root(), "ignored.rs"),
        ]);
        assert!(expected.is_subset(&inventory));
        assert_ne!(expected, *inventory);

        for _ in 0..3 {
            let (listing, io) = measure_project_io(|| selected.all_files_with_omissions().unwrap());
            let (files, actual_omissions, _) = listing.into_parts();
            assert_eq!(
                io.walks, 0,
                "a strict selection must not list the workspace"
            );
            assert_eq!(*files, expected);
            assert_eq!(*actual_omissions, omissions);
        }

        let observed = selected.all_files_with_ignore_observation().unwrap();
        assert_eq!(**observed.listing.files(), expected);
        assert_eq!(**observed.listing.omissions(), omissions);
        assert!(matches!(
            observed.ignore_observation,
            RetainedIgnoreObservation::Unavailable
        ));
        let decisions = observed
            .selection
            .into_observation(observed.listing.files())
            .unwrap();
        assert_eq!(
            decisions.selected, expected,
            "explicit membership overrides ignore rules"
        );
        for (file, ignored) in expected.iter().zip(&decisions.ignored) {
            assert_eq!(*ignored, file.rel_path() == Path::new("ignored.rs"));
        }

        // No update or invalidation reports this new subtree. An observed
        // getter must still discover that its current matcher cannot be built.
        std::fs::create_dir(root.join("new-subdir")).unwrap();
        std::fs::write(root.join("new-subdir/new.rs"), "fn new() {}\n").unwrap();
        std::fs::write(root.join("new-subdir/.bifrostignore"), b"\xff\xfe\n").unwrap();
        let changed = selected.all_files_with_ignore_observation().unwrap();
        let error = changed
            .selection
            .into_observation(changed.listing.files())
            .unwrap_err();
        assert_eq!(error.operation, IgnoreObservationOperation::Matcher);
        assert_eq!(error.cause.kind(), io::ErrorKind::InvalidData);

        live.invalidate_cached_file_listing();
        for _ in 0..3 {
            let (listing, io) = measure_project_io(|| selected.all_files_with_omissions().unwrap());
            let (files, actual_omissions, _) = listing.into_parts();
            assert_eq!(
                io.walks, 0,
                "invalidation must not make a plain strict read walk"
            );
            assert_eq!(*files, expected);
            assert_eq!(*actual_omissions, omissions);
        }
    }

    #[test]
    #[hardwon("#15001: equal frozen inventory reused current proof after membership drift")]
    fn frozen_full_inventory_rechecks_current_membership() {
        use super::super::project_reads::measure_project_io;

        let (_temp, _env, root) = fixture();
        let live = Arc::new(FilesystemProject::new(&root).unwrap());
        let inventory = live.all_files_shared().unwrap(); // consume construction seed
        let selected = FileSetProject::from_listing(
            &root,
            inventory.iter().map(|file| file.rel_path().to_path_buf()),
            vec![WorkspaceFileOmission {
                link_target: None,
                path: PathBuf::from("frozen-hole"),
                reason: WorkspaceFileOmissionReason::Unknown,
                bounded: None,
            }],
        )
        .with_live_delegate(Arc::clone(&live), Arc::clone(&inventory));
        let current = selected.all_files_with_ignore_observation().unwrap();
        assert!(matches!(
            current.ignore_observation,
            RetainedIgnoreObservation::Ok
        ));
        assert!(current.listing.omissions().is_empty());

        std::fs::write(root.join("new.rs"), "fn new() {}\n").unwrap();
        let (drifted, io) =
            measure_project_io(|| selected.all_files_with_ignore_observation().unwrap());
        assert!(
            io.walks > 0,
            "equal frozen inventory must check current membership"
        );
        assert_eq!(**drifted.listing.files(), *inventory);
        assert!(matches!(
            drifted.ignore_observation,
            RetainedIgnoreObservation::Unavailable
        ));
    }

    fn fixture() -> (tempfile::TempDir, IgnoreTestEnvironment, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        let root = root.canonicalize().unwrap();
        std::fs::write(root.join("a.rs"), "fn a() {}\n").unwrap();
        std::fs::write(root.join(".gitignore"), "hidden.rs\n").unwrap();
        age_ignore_test_inputs(&root);
        (temp, env, root)
    }

    #[test]
    #[hardwon("#12889: update maintenance re-listed the workspace once per consumer")]
    fn update_maintenance_shares_the_published_listing() {
        use super::super::carried_context::push_request_state;
        use super::super::project_reads::measure_project_io;
        let (_t, _e, root) = fixture();
        std::fs::write(root.join("b.cpp"), "int b() { return 1; }\n").unwrap();
        let project = FilesystemProject::new(&root).unwrap();
        project.invalidate_cached_file_listing();
        let _request = push_request_state(Some(Arc::new(())));
        let (_, counts) = measure_project_io(|| {
            let observed = sharing_workspace_listing(|| {
                publishing_workspace_listing(|| project.all_files_with_ignore_observation())
            })
            .unwrap();
            let _maintenance = super::super::carried_context::push(None);
            for _ in 0..2 {
                assert_eq!(
                    project.all_files_shared().unwrap(),
                    *observed.listing.files()
                );
            }
        });
        assert_eq!(counts.walks, 1, "{counts:?}");
    }

    #[test]
    fn request_listing_does_not_cross_a_generation_or_view() {
        use super::super::carried_context::push_request_state;
        use super::super::project_reads::measure_project_io;
        let (_t, _e, root) = fixture();
        let project = FilesystemProject::new(&root).unwrap();
        let other = FilesystemProject::new(&root).unwrap();
        other.all_files_shared().unwrap();
        let _request = push_request_state(Some(Arc::new(())));
        sharing_workspace_listing(|| project.all_files_shared()).unwrap();
        std::fs::write(root.join("new.cpp"), "int f();\n").unwrap();
        let (other_files, counts) = measure_project_io(|| other.all_files_shared().unwrap());
        assert_eq!(counts.walks, 1, "{counts:?}");
        assert!(
            other_files
                .iter()
                .any(|file| file.rel_path() == Path::new("new.cpp"))
        );
        project.invalidate_cached_file_listing();
        let (after, counts) = measure_project_io(|| project.all_files_shared().unwrap());
        assert_eq!(counts.walks, 1, "{counts:?}");
        assert!(
            after
                .iter()
                .any(|file| file.rel_path() == Path::new("new.cpp"))
        );
        assert_eq!(*other_files, *after);
    }

    #[test]
    fn owner_publication_checks_a_concurrent_private_observation() {
        use super::super::carried_context::{push_request_state, request_private_listing};
        use super::super::project_reads::measure_project_io;
        for changed in [false, true] {
            let (_t, _e, root) = fixture();
            let project = FilesystemProject::new(&root).unwrap();
            project.all_files_shared().unwrap();
            let (private, receipt) = project.private_observation().unwrap();
            let generation = project.bifrost_ignore.lock().unwrap().generation + 1;
            let _request = push_request_state(Some(Arc::new(())));
            // Model a private getter filling the new slot after the owner's
            // publication advanced its generation but before it binds.
            request_private_listing((project.view_id, generation), |_| {
                Ok((private.clone(), receipt))
            })
            .unwrap()
            .unwrap();
            if changed {
                std::fs::write(root.join("later.cpp"), "int later();\n").unwrap();
            }
            let (result, counts) = measure_project_io(|| {
                sharing_workspace_listing(|| {
                    publishing_workspace_listing(|| project.all_files_with_ignore_observation())
                })
            });
            assert!(counts.walks >= 1, "the owner must make its fresh walk");
            if changed {
                assert_eq!(result.err().unwrap().kind(), io::ErrorKind::Interrupted);
            } else {
                assert_eq!(counts.walks, 1, "{counts:?}");
                let owner = result.unwrap();
                assert!(!owner.listing.ptr_eq(&private.listing));
                assert!(!Arc::ptr_eq(
                    owner.listing.omissions(),
                    private.listing.omissions()
                ));
                let bound = project.bind_listing(&owner.listing).unwrap();
                assert!(owner.listing.ptr_eq(&bound.listing));
                let (shared, after) = measure_project_io(|| project.all_files_shared().unwrap());
                assert!(Arc::ptr_eq(owner.listing.files(), &shared));
                assert_eq!(after.walks, 0, "{after:?}");
            }
        }
    }

    #[test]
    #[hardwon("#13095: a side all_files republished the manual slot and moved the walk generation")]
    fn only_the_owners_publication_replaces_the_retained_slot() {
        let (_t, _e, root) = fixture();
        let project = FilesystemProject::new(&root).unwrap();
        project.all_files_with_omissions().unwrap(); // seed
        let generation = || project.bifrost_ignore.lock().unwrap().generation;
        let before = generation();
        std::fs::write(root.join("b.rs"), "fn b() {}\n").unwrap();
        let side = project.all_files_with_omissions().unwrap();
        assert!(
            side.files()
                .iter()
                .any(|file| file.rel_path() == Path::new("b.rs"))
        );
        assert_eq!(generation(), before, "a reader's listing replaced the slot");
        publishing_workspace_listing(|| project.all_files_with_omissions()).unwrap();
        assert_ne!(generation(), before, "the owner's publication did not");
    }

    #[test]
    #[hardwon("#13095: a bare consumer paired one walk's listing with a later walk's rules")]
    fn a_listings_own_rules_select_from_it_after_a_later_walk() {
        let (_t, _e, root) = fixture();
        let project = FilesystemProject::new(&root).unwrap();
        let first = project.all_files_with_ignore_observation().unwrap();
        std::fs::write(root.join(".bifrostignore"), "a.rs\n").unwrap();
        age_ignore_test_inputs(&root);
        project.all_files_with_omissions().unwrap(); // a later walk with new rules
        let selected = analyzable_files_of(&project, &first, Language::Rust).unwrap();
        assert_eq!(selected.len(), 1, "{selected:?}");
        let live = project.all_files_with_ignore_observation().unwrap();
        assert!(
            analyzable_files_of(&project, &live, Language::Rust)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    #[hardwon(
        "#13095: a listing the project did not produce from its retained walk was paired with the owner's current rules"
    )]
    fn a_foreign_listing_is_refused_and_never_paired() {
        let (_t, _e, root) = fixture();
        let project = FilesystemProject::new(&root).unwrap();
        let seed = project.all_files_with_omissions().unwrap();
        assert!(project.bind_listing(&seed).is_ok());
        let private = project.all_files_with_omissions().unwrap();
        assert_eq!(
            project
                .bind_listing(&private)
                .err()
                .expect("refused")
                .kind(),
            io::ErrorKind::Interrupted
        );
        let other = FilesystemProject::new(&root).unwrap();
        let theirs = other.all_files_with_omissions().unwrap();
        assert_eq!(
            project.bind_listing(&theirs).err().expect("refused").kind(),
            io::ErrorKind::Interrupted
        );
    }

    #[test]
    #[hardwon("#13095: a point lookup answered with retained rules after their inputs changed")]
    fn point_lookups_follow_live_rules_after_an_unreported_edit() {
        let (_t, _e, root) = fixture();
        let project = FilesystemProject::new(&root).unwrap();
        project.all_files_with_omissions().unwrap(); // seed
        std::fs::write(root.join(".bifrostignore"), "a.rs\n").unwrap();
        age_ignore_test_inputs(&root);
        assert!(project.is_bifrostignored(Path::new("a.rs")).unwrap());
    }

    #[test]
    #[hardwon(
        "#13095: a point lookup disagreed with the request's private listing inside the race window"
    )]
    fn point_lookups_follow_the_requests_private_listing_inside_the_race_window() {
        use super::super::carried_context::push_request_state;
        let (_t, _e, root) = fixture();
        // Fresh rules, never aged: the retained receipt stays racy.
        std::fs::write(root.join(".bifrostignore"), "nothing.rs\n").unwrap();
        let project = FilesystemProject::new(&root).unwrap();
        project.all_files_with_omissions().unwrap();
        std::fs::write(root.join(".bifrostignore"), "a.rs\nmore\n").unwrap();
        let _request = push_request_state(Some(Arc::new(())));
        let observed = project.all_files_with_ignore_observation().unwrap();
        assert!(
            analyzable_files_of(&project, &observed, Language::Rust)
                .unwrap()
                .is_empty()
        );
        assert!(project.is_bifrostignored(Path::new("a.rs")).unwrap());
    }

    #[test]
    #[hardwon(
        "#13095: every matcher lookup on a submodule project walked the whole workspace again"
    )]
    fn a_structurally_unreceipted_project_observes_privately_once_per_request() {
        use super::super::carried_context::push_request_state;
        use super::super::project_reads::measure_project_io;
        let (_t, _e, root) = fixture();
        let repo = git2::Repository::open(&root).unwrap();
        let mut index = repo.index().unwrap();
        index
            .add(&git2::IndexEntry {
                ctime: git2::IndexTime::new(0, 0),
                mtime: git2::IndexTime::new(0, 0),
                dev: 0,
                ino: 0,
                mode: 0o160000,
                uid: 0,
                gid: 0,
                file_size: 0,
                id: git2::Oid::from_str("1111111111111111111111111111111111111111").unwrap(),
                flags: 0,
                flags_extended: 0,
                path: b"submodule".to_vec(),
            })
            .unwrap();
        index.write().unwrap();
        age_ignore_test_inputs(&root);
        let project = FilesystemProject::new(&root).unwrap();
        project.all_files_with_omissions().unwrap();
        let request_walks = || {
            let _request = push_request_state(Some(Arc::new(())));
            measure_project_io(|| {
                for _ in 0..4 {
                    project.analyzable_files(Language::Rust).unwrap();
                    project.is_bifrostignored(Path::new("a.rs")).unwrap();
                }
            })
            .1
            .walks
        };
        assert_eq!(request_walks(), 1);
        // A second request walks again: no receipt can prove reuse.
        assert_eq!(request_walks(), 1);
    }

    #[test]
    #[hardwon("#13095: a cached owner bound a listing its cache had already invalidated")]
    fn a_cached_owner_binds_only_its_current_listing() {
        let (_t, _e, root) = fixture();
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, cache).unwrap();
        let listing = project.all_files_with_omissions().unwrap();
        assert!(project.bind_listing(&listing).is_ok());
        project.invalidate_cached_file_listing();
        assert_eq!(
            project
                .bind_listing(&listing)
                .err()
                .expect("refused")
                .kind(),
            io::ErrorKind::Interrupted
        );
        let current = project.all_files_with_omissions().unwrap();
        assert!(project.bind_listing(&current).is_ok());
    }

    #[test]
    #[hardwon(
        "#13095: analyzable_files selected from a private listing with the retained racy matcher"
    )]
    fn analyzable_files_and_point_lookups_agree_inside_the_race_window() {
        use super::super::carried_context::push_request_state;
        let (_t, _e, root) = fixture();
        std::fs::write(root.join(".bifrostignore"), "nothing.rs\n").unwrap();
        let project = FilesystemProject::new(&root).unwrap();
        project.all_files_with_omissions().unwrap(); // seed; receipt stays racy
        std::fs::write(root.join(".bifrostignore"), "a.rs\nmore\n").unwrap();
        let _request = push_request_state(Some(Arc::new(())));
        let selected = project.analyzable_files(Language::Rust).unwrap();
        assert!(selected.is_empty(), "{selected:?}");
        assert!(project.is_bifrostignored(Path::new("a.rs")).unwrap());
    }

    #[test]
    #[hardwon(
        "#13095: analyzable_files outside a request paired a private listing with the old retained racy matcher"
    )]
    fn analyzable_files_selects_with_its_own_listings_rules_outside_a_request() {
        let (_t, _e, root) = fixture();
        std::fs::write(root.join(".bifrostignore"), "nothing.rs\n").unwrap();
        let project = FilesystemProject::new(&root).unwrap();
        project.all_files_with_omissions().unwrap(); // seed; receipt stays racy
        std::fs::write(root.join(".bifrostignore"), "a.rs\nmore\n").unwrap();
        // No request scope: nothing retains the private observation, so the
        // selection must come from the one acquisition that made the listing.
        let selected = project.analyzable_files(Language::Rust).unwrap();
        assert!(selected.is_empty(), "{selected:?}");
    }

    fn two_roots() -> (
        tempfile::TempDir,
        IgnoreTestEnvironment,
        PathBuf,
        PathBuf,
        PathBuf,
    ) {
        let temp = tempfile::tempdir().unwrap();
        let env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let base = temp.path().canonicalize().unwrap();
        let (a, b) = (base.join("a"), base.join("b"));
        for root in [&a, &b] {
            std::fs::create_dir_all(root).unwrap();
            git2::Repository::init(root).unwrap();
            std::fs::write(root.join("kept.rs"), "fn k() {}\n").unwrap();
            std::fs::write(root.join("skip.rs"), "fn s() {}\n").unwrap();
        }
        (temp, env, base, a, b)
    }

    #[test]
    #[hardwon(
        "#13095: multi-root analyzable_files paired a private listing with the old retained racy matcher"
    )]
    fn multi_root_analyzable_files_use_its_own_listings_rules_outside_a_request() {
        let (_t, _e, base, a, b) = two_roots();
        // Fresh rules stay inside the racy window.
        std::fs::write(a.join(".bifrostignore"), "nothing.rs\n").unwrap();
        let multi = MultiRootProject::new([a.clone(), b.clone()]).unwrap();
        multi.all_files_with_omissions().unwrap();
        std::fs::write(a.join(".bifrostignore"), "skip.rs\n").unwrap();
        let selected = multi.analyzable_files(Language::Rust).unwrap();
        assert!(
            !selected.contains(&ProjectFile::new(&base, "a/skip.rs")),
            "{selected:?}"
        );
        assert!(selected.contains(&ProjectFile::new(&base, "a/kept.rs")));
    }

    #[test]
    #[hardwon(
        "#13095: multi-root projects bound a stale or foreign listing through a fresh walk and a value comparison"
    )]
    fn multi_root_binds_only_a_listing_it_produced() {
        let refused = |result: io::Result<ObservedWorkspaceFileListing>| {
            result.err().expect("refused").kind()
        };
        let (_t, _e, _base, a, b) = two_roots();
        let multi = MultiRootProject::new([a.clone(), b.clone()]).unwrap();
        let first = multi.all_files_with_omissions().unwrap();
        assert!(multi.bind_listing(&first).is_ok());
        // A pair this project did not produce is refused.
        let other = MultiRootProject::new([a.clone(), b.clone()]).unwrap();
        let foreign = other.all_files_with_omissions().unwrap();
        assert_eq!(
            refused(multi.bind_listing(&foreign)),
            io::ErrorKind::Interrupted
        );
        // A non-publishing reader neither evicts the owner's entry nor makes
        // its own private listing bindable.
        let reader = multi.all_files_with_omissions().unwrap();
        assert_eq!(
            refused(multi.bind_listing(&reader)),
            io::ErrorKind::Interrupted
        );
        assert!(multi.bind_listing(&first).is_ok());
        // The owner's publication replaces the entry, and a concurrent read
        // afterwards does not displace it.
        let owned = publishing_workspace_listing(|| multi.all_files_with_omissions()).unwrap();
        assert!(multi.bind_listing(&owned).is_ok());
        assert_eq!(
            refused(multi.bind_listing(&first)),
            io::ErrorKind::Interrupted
        );
        let _concurrent = multi.all_files_with_omissions().unwrap();
        assert!(multi.bind_listing(&owned).is_ok());
        // An invalidated listing is refused.
        multi.invalidate_cached_file_listing();
        assert_eq!(
            refused(multi.bind_listing(&owned)),
            io::ErrorKind::Interrupted
        );
    }

    #[test]
    fn equal_membership_revalidation_replaces_the_handle_only_when_it_must() {
        let (_t, _e, root) = fixture();
        let project = FilesystemProject::new(&root).unwrap();
        let current = project.all_files_with_omissions().unwrap();
        let aliases = (**current.aliases()).clone();
        // Equal aliases and rules: the owner keeps the very same handle.
        assert!(
            revalidated_listing(&current, aliases.clone(), false, current.witness())
                .ptr_eq(&current)
        );
        // Different aliases: a new handle sharing members and omissions, so the
        // old handle is refused while the storage stays shared.
        let mut other = aliases.clone();
        other.always.push(ProjectFile::new(&root, "a.rs"));
        let renewed = revalidated_listing(&current, other, false, current.witness());
        assert!(!renewed.ptr_eq(&current));
        assert!(Arc::ptr_eq(renewed.files(), current.files()));
        assert!(Arc::ptr_eq(renewed.omissions(), current.omissions()));
        assert!(!Arc::ptr_eq(renewed.aliases(), current.aliases()));
        // A rules change: a new handle sharing members and aliases but with a
        // fresh omissions allocation, the symlink recheck's staleness token.
        let rotated = revalidated_listing(&current, aliases, true, current.witness());
        assert!(!rotated.ptr_eq(&current));
        assert!(Arc::ptr_eq(rotated.files(), current.files()));
        assert!(Arc::ptr_eq(rotated.aliases(), current.aliases()));
        assert!(!Arc::ptr_eq(rotated.omissions(), current.omissions()));
        assert_eq!(rotated.omissions(), current.omissions());
    }

    #[test]
    #[hardwon(
        "#13095: the uncached binder checked only the files Arc, so another acquisition's omissions rode on the owner's rules"
    )]
    fn a_listing_with_another_acquisitions_omissions_is_refused() {
        let (_t, _e, root) = fixture();
        let project = FilesystemProject::new(&root).unwrap();
        let seed = project.all_files_with_omissions().unwrap();
        // The same members under other omissions.
        let forged = seed.with_omissions(Arc::new(Vec::new()));
        assert!(Arc::ptr_eq(forged.files(), seed.files()));
        assert_eq!(
            project.bind_listing(&forged).err().expect("refused").kind(),
            io::ErrorKind::Interrupted
        );
        // A handle rebuilt from the owner's own components is not the owner's
        // handle, so it is refused as well.
        let rebuilt = crate::analyzer::project::SharedWorkspaceFileListing::from_parts(
            Arc::clone(seed.files()),
            Arc::clone(seed.omissions()),
            Arc::clone(seed.aliases()),
        );
        assert_eq!(rebuilt, seed);
        assert_eq!(
            project
                .bind_listing(&rebuilt)
                .err()
                .expect("refused")
                .kind(),
            io::ErrorKind::Interrupted
        );
        assert!(project.bind_listing(&seed).is_ok());
    }

    #[test]
    #[hardwon(
        "#13095: a multi-root walk that overlapped an invalidation recorded a stale listing as bindable"
    )]
    fn a_multi_root_walk_overlapping_an_invalidation_is_not_bindable() {
        let (_t, _e, _base, a, b) = two_roots();
        let multi = MultiRootProject::new([a, b]).unwrap();
        // Consume the construction seeds so the next acquisition walks.
        multi.all_files_with_omissions().unwrap();
        // Invalidation lands after the first child captured its rules and
        // before the combined listing is recorded.
        let invalidating = multi.clone();
        BEFORE_IGNORE_MATCHER_PUBLICATION.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                invalidating.invalidate_cached_file_listing();
            }));
        });
        let stale = publishing_workspace_listing(|| multi.all_files_with_omissions()).unwrap();
        assert_eq!(
            multi.bind_listing(&stale).err().expect("refused").kind(),
            io::ErrorKind::Interrupted
        );
        // The next owner walk, started after the invalidation, binds.
        let fresh = publishing_workspace_listing(|| multi.all_files_with_omissions()).unwrap();
        assert!(multi.bind_listing(&fresh).is_ok());
    }

    #[test]
    #[hardwon(
        "#13095: a point lookup reused a racy retained matcher after a rewrite had already changed the rule file's size"
    )]
    fn a_rule_rewrite_that_changes_the_inputs_identity_is_not_a_race() {
        let (_t, _e, root) = fixture();
        // Fresh rules, never aged: the retained receipt is racy.
        std::fs::write(root.join(".bifrostignore"), "nothing.rs\n").unwrap();
        let project = FilesystemProject::new(&root).unwrap();
        project.all_files_with_omissions().unwrap(); // seed
        // A different size is a proven change, not a timestamp race.
        std::fs::write(root.join(".bifrostignore"), "a.rs\nmore\n").unwrap();
        assert!(project.is_bifrostignored(Path::new("a.rs")).unwrap());
    }

    #[test]
    #[hardwon(
        "#13095: a fixed file set refused to bind its own listing, failing a supplied-listing update"
    )]
    fn a_fixed_file_set_binds_its_own_listing_and_refuses_a_foreign_one() {
        let (_t, _e, root) = fixture();
        let project = FileSetProject::new(&root, [PathBuf::from("a.rs")]);
        let own = project.all_files_with_omissions().unwrap();
        // The same values under different allocations are still its listing.
        let copy = crate::analyzer::project::SharedWorkspaceFileListing::new(
            Arc::new((**own.files()).clone()),
            Arc::new((**own.omissions()).clone()),
        );
        assert!(project.bind_listing(&copy).is_ok());
        let mut foreign = (**own.files()).clone();
        foreign.insert(ProjectFile::new(&root, "b.rs"));
        assert_eq!(
            project
                .bind_listing(&crate::analyzer::project::SharedWorkspaceFileListing::new(
                    Arc::new(foreign),
                    Arc::clone(own.omissions())
                ))
                .err()
                .expect("refused")
                .kind(),
            io::ErrorKind::Interrupted
        );
    }

    #[test]
    #[hardwon(
        "#13095: a listing in one request was answered under new ignore rules after a point lookup used the retained ones"
    )]
    fn a_listing_in_a_request_refuses_rules_that_changed_after_its_point_lookup() {
        struct Completion;
        impl crate::analyzer::carried_context::RequestCompletion for Completion {
            fn store_failed(&self) -> bool {
                false
            }
        }
        let (_t, _e, root) = fixture();
        let project = FilesystemProject::new(&root).unwrap();
        project.all_files_with_omissions().unwrap(); // the seed belongs to construction
        let _request = crate::analyzer::carried_context::push_request_state_with_completion(Some(
            Arc::new(Completion),
        ));
        assert!(!project.is_bifrostignored(Path::new("a.rs")).unwrap());
        std::fs::write(root.join(".bifrostignore"), "a.rs\n").unwrap();
        age_ignore_test_inputs(&root);
        let refused = project.all_files_with_omissions().expect_err("refused");
        assert_eq!(refused.kind(), io::ErrorKind::Interrupted);
        // Nothing of the refused observation reaches later lookups.
        assert!(!project.is_bifrostignored(Path::new("a.rs")).unwrap());
    }

    #[test]
    #[hardwon(
        "#13095: a racy receipt let a point lookup reuse its matcher after only the Git index changed"
    )]
    fn a_changed_git_index_proves_a_racy_receipt_changed() {
        let (_t, _e, root) = fixture();
        let repo = git2::Repository::open(&root).unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("a.rs")).unwrap();
        index.write().unwrap();
        // Fresh rules, never aged: the retained receipt is racy.
        std::fs::write(root.join(".bifrostignore"), "nothing.rs\n").unwrap();
        let project = FilesystemProject::new(&root).unwrap();
        project.all_files_with_omissions().unwrap(); // seed
        let RetainedIgnoreObservation::InputsUnconfirmed(cause) =
            project.retained_ignore_observation()
        else {
            panic!("a fresh rule file must leave a racy receipt")
        };
        assert!(cause.racy_inputs_unchanged());
        // Only the index changes: stage another file.
        std::fs::write(root.join("b.rs"), "fn b() {}\n").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("b.rs")).unwrap();
        index.write().unwrap();
        assert!(!cause.racy_inputs_unchanged());
    }

    #[test]
    #[hardwon(
        "#13095: the trait default bound any supplied listing for a project with no retained observation, so a foreign pair could drop valid members"
    )]
    fn a_custom_project_with_the_default_observation_refuses_a_foreign_pair() {
        struct Custom(TestProject);
        impl Project for Custom {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(path)
            }
        }
        let (_t, _e, root) = fixture();
        let project = Custom(TestProject::new(&root, Language::Rust));
        assert!(matches!(
            project.retained_ignore_observation(),
            RetainedIgnoreObservation::Unavailable
        ));
        // A pair from another workspace entirely.
        let other = tempfile::tempdir().unwrap();
        let foreign = crate::analyzer::project::SharedWorkspaceFileListing::new(
            Arc::new(BTreeSet::from([ProjectFile::new(other.path(), "x.rs")])),
            Arc::new(Vec::new()),
        );
        assert_eq!(
            project
                .bind_listing(&foreign)
                .err()
                .expect("refused")
                .kind(),
            io::ErrorKind::Interrupted
        );
        // Nothing is selected from the foreign pair, so no member of this
        // workspace can be dropped by it: the project's own selection is intact.
        assert!(
            project
                .analyzable_files(Language::Rust)
                .unwrap()
                .contains(&ProjectFile::new(&root, "a.rs"))
        );
    }

    #[test]
    #[hardwon(
        "#13095: a point lookup reused a retained matcher whose receipt did not cover a new directory with its own ignore file"
    )]
    fn a_new_directory_with_its_own_ignore_file_invalidates_the_retained_matcher() {
        struct Completion;
        impl crate::analyzer::carried_context::RequestCompletion for Completion {
            fn store_failed(&self) -> bool {
                false
            }
        }
        let (_t, _e, root) = fixture();
        let project = FilesystemProject::new(&root).unwrap();
        project.all_files_with_omissions().unwrap(); // the seed belongs to construction
        std::fs::create_dir(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/b.rs"), "fn b() {}\n").unwrap();
        std::fs::write(root.join("sub/.bifrostignore"), "b.rs\n").unwrap();
        age_ignore_test_inputs(&root);
        let request = crate::analyzer::carried_context::push_request_state_with_completion(Some(
            Arc::new(Completion),
        ));
        // A reader's private listing discovers the new rules but, not being the
        // owner, publishes nothing.
        let listing = project.all_files_with_omissions().unwrap();
        assert!(
            listing
                .files()
                .contains(&ProjectFile::new(&root, "sub/b.rs"))
        );
        // The request keeps reading that one observation: no second walk.
        let (_, io) = crate::analyzer::project_reads::measure_project_io(|| {
            project.analyzable_files(Language::Rust).unwrap()
        });
        assert_eq!(io.walks, 0);
        drop(request);
        // A new independent request must see the file as ignored.
        assert!(project.is_bifrostignored(Path::new("sub/b.rs")).unwrap());
    }

    #[test]
    #[hardwon(
        "#13095: a request that answered from the retained matcher published its listing under new rules after another request observed an ignore edit"
    )]
    fn a_request_keeps_its_rules_when_another_request_observes_an_ignore_edit() {
        struct Completion;
        impl crate::analyzer::carried_context::RequestCompletion for Completion {
            fn store_failed(&self) -> bool {
                false
            }
        }
        use crate::analyzer::carried_context::{
            RequestListingsHandle, push_request_state_with_completion_and_listings,
        };
        let (_t, _e, root) = fixture();
        let project = FilesystemProject::new(&root).unwrap();
        project.all_files_with_omissions().unwrap(); // the seed belongs to construction
        let request_a = RequestListingsHandle::fresh();
        {
            let _a = push_request_state_with_completion_and_listings(
                Some(Arc::new(Completion)),
                &request_a,
            );
            // A answers a point lookup from the retained matcher (old rules).
            assert!(!project.is_bifrostignored(Path::new("a.rs")).unwrap());
        }
        std::fs::write(root.join(".bifrostignore"), "a.rs\n").unwrap();
        age_ignore_test_inputs(&root);
        {
            // Another request observes the edit; its private walk drops the
            // retained matcher it contradicts.
            let _b = push_request_state_with_completion_and_listings(
                Some(Arc::new(Completion)),
                &RequestListingsHandle::fresh(),
            );
            project.all_files_with_omissions().unwrap();
        }
        let _a =
            push_request_state_with_completion_and_listings(Some(Arc::new(Completion)), &request_a);
        // A may not now list under the new rules after answering under the old.
        let refused = project.all_files_with_omissions().expect_err("refused");
        assert_eq!(refused.kind(), io::ErrorKind::Interrupted);
    }

    #[test]
    #[hardwon(
        "#13095: a named-file fence skipped the racy-index wait after a restage with equal membership, but the fresh capture it triggers rejects a racy index"
    )]
    fn a_restaged_tracked_file_makes_a_named_fence_wait_for_the_racy_index() {
        let (_t, _e, root) = fixture();
        let repo = git2::Repository::open(&root).unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("a.rs")).unwrap();
        index.write().unwrap();
        age_ignore_test_inputs(&root);
        let project = FilesystemProject::new(&root).unwrap();
        project.all_files_with_omissions().unwrap(); // the seed belongs to construction
        // Restage the tracked file unchanged: the index mtime is recent, the
        // membership digest is not.
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("a.rs")).unwrap();
        index.write().unwrap();
        let named = BTreeSet::from([ProjectFile::new(&root, "a.rs")]);
        let refused = project
            .preflight_ignore_input_timestamps(&named, &BTreeSet::new())
            .expect_err("the fresh capture will reject this racy index");
        assert!(refused.racy_timestamp().is_some(), "{refused}");
    }

    #[test]
    #[hardwon(
        "#13095: a request's second point lookup published a fresh matcher after another request emptied the slot it had answered from"
    )]
    fn a_second_point_lookup_keeps_the_rules_of_the_first_when_another_request_emptied_the_slot() {
        struct Completion;
        impl crate::analyzer::carried_context::RequestCompletion for Completion {
            fn store_failed(&self) -> bool {
                false
            }
        }
        use crate::analyzer::carried_context::{
            RequestListingsHandle, push_request_state_with_completion_and_listings,
        };
        let (_t, _e, root) = fixture();
        let project = FilesystemProject::new(&root).unwrap();
        project.all_files_with_omissions().unwrap(); // the seed belongs to construction
        let request_a = RequestListingsHandle::fresh();
        {
            let _a = push_request_state_with_completion_and_listings(
                Some(Arc::new(Completion)),
                &request_a,
            );
            assert!(!project.is_bifrostignored(Path::new("a.rs")).unwrap());
        }
        std::fs::write(root.join(".bifrostignore"), "a.rs\n").unwrap();
        age_ignore_test_inputs(&root);
        {
            let _b = push_request_state_with_completion_and_listings(
                Some(Arc::new(Completion)),
                &RequestListingsHandle::fresh(),
            );
            project.all_files_with_omissions().unwrap();
        }
        let _a =
            push_request_state_with_completion_and_listings(Some(Arc::new(Completion)), &request_a);
        // A may not now answer under the new rules after answering under the old.
        assert!(
            project.is_bifrostignored(Path::new("a.rs")).is_err(),
            "the request answered under rules it had left behind"
        );
    }

    #[test]
    #[hardwon(
        "#13095: an equal revalidation kept the listing pair while replacing its matcher, so an old handle bound to newer rules"
    )]
    fn a_rule_change_with_equal_decisions_stops_the_old_pair_from_binding() {
        let (_t, _e, root) = fixture();
        std::fs::write(root.join(".bifrostignore"), "nothing.rs\n").unwrap();
        age_ignore_test_inputs(&root);
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, Arc::clone(&cache)).unwrap();
        let first = cache.listing().unwrap();
        assert!(project.bind_listing(&first).is_ok());
        // A rule for a file that does not exist: the digest changes, no listed
        // decision does.
        std::fs::write(root.join(".bifrostignore"), "nothing.rs\nother.rs\n").unwrap();
        age_ignore_test_inputs(&root);
        cache.revalidate_symlink_omissions(&BTreeSet::new());
        let second = cache.listing().unwrap();
        assert_eq!(second.files(), first.files());
        assert_eq!(
            project.bind_listing(&first).err().expect("refused").kind(),
            io::ErrorKind::Interrupted
        );
        assert!(project.bind_listing(&second).is_ok());
    }

    #[test]
    #[hardwon(
        "#13095: with the listing cache empty, preflight assumed a Walk and skipped the racy-index check although acquisition would use Git"
    )]
    fn an_empty_listing_cache_still_preflights_the_git_index() {
        let (_t, _e, root) = fixture();
        let repo = git2::Repository::open(&root).unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("a.rs")).unwrap();
        index.write().unwrap();
        age_ignore_test_inputs(&root);
        let project = FilesystemProject::new(&root).unwrap();
        project.all_files_with_omissions().unwrap(); // the seed belongs to construction
        // Watcher registration clears the retained listing.
        project.invalidate_cached_file_listing();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("a.rs")).unwrap();
        index.write().unwrap();
        let named = BTreeSet::from([ProjectFile::new(&root, "a.rs")]);
        let refused = project
            .preflight_ignore_input_timestamps(&named, &BTreeSet::new())
            .expect_err("the acquisition will use Git and reject this racy index");
        assert!(refused.racy_timestamp().is_some(), "{refused}");
    }

    #[test]
    fn racy_expired_ignore_snapshot_refreshes_and_reuses_without_rewalk_outside_request() {
        use super::super::project_reads::measure_project_io;
        let (_t, _e, root) = fixture();
        std::fs::write(root.join(".bifrostignore"), "nothing.rs\n").unwrap();
        let project = FilesystemProject::new(&root).unwrap();
        project.all_files_with_omissions().unwrap(); // consume initial seed
        let generation_before = project.bifrost_ignore.lock().unwrap().generation;
        assert!(
            matches!(
                project.retained_ignore_observation(),
                RetainedIgnoreObservation::InputsUnconfirmed(_)
            ),
            "freshly written .bifrostignore must start racy"
        );

        std::thread::sleep(RACY_WINDOW + std::time::Duration::from_millis(150));

        let (ignored_first, io_first) =
            measure_project_io(|| project.is_bifrostignored(Path::new("a.rs")).unwrap());
        assert!(!ignored_first);
        assert_eq!(io_first.walks, 1, "first lookup past RACY_WINDOW refreshes");
        assert_eq!(
            project.bifrost_ignore.lock().unwrap().generation,
            generation_before,
            "refreshing ignore_inputs must not move generation"
        );
        assert!(
            matches!(
                project.retained_ignore_observation(),
                RetainedIgnoreObservation::Ok
            ),
            "refreshed snapshot must report RetainedIgnoreObservation::Ok"
        );

        let (ignored_second, io_second) =
            measure_project_io(|| project.is_bifrostignored(Path::new("a.rs")).unwrap());
        assert!(!ignored_second);
        assert_eq!(
            io_second.walks, 0,
            "subsequent lookup must reuse refreshed snapshot with zero walks"
        );
    }

    #[test]
    fn racy_expired_ignore_snapshot_refreshes_and_reuses_across_requests() {
        use super::super::carried_context::push_request_state;
        use super::super::project_reads::measure_project_io;
        let (_t, _e, root) = fixture();
        std::fs::write(root.join(".bifrostignore"), "nothing.rs\n").unwrap();
        let project = FilesystemProject::new(&root).unwrap();
        project.all_files_with_omissions().unwrap();

        std::thread::sleep(RACY_WINDOW + std::time::Duration::from_millis(150));

        {
            let _request1 = push_request_state(Some(Arc::new(())));
            let (_, io1) =
                measure_project_io(|| project.is_bifrostignored(Path::new("a.rs")).unwrap());
            assert_eq!(io1.walks, 1);
            let (_, io1_again) =
                measure_project_io(|| project.is_bifrostignored(Path::new("a.rs")).unwrap());
            assert_eq!(io1_again.walks, 0);
        }

        {
            let _request2 = push_request_state(Some(Arc::new(())));
            let (_, io2) =
                measure_project_io(|| project.is_bifrostignored(Path::new("a.rs")).unwrap());
            assert_eq!(
                io2.walks, 0,
                "next request must reuse the refreshed non-racy snapshot with zero walks"
            );
        }
    }

    #[test]
    fn genuine_change_after_racy_window_invalidates_instead_of_refreshing_stale_rules() {
        let (_t, _e, root) = fixture();
        std::fs::write(root.join(".bifrostignore"), "nothing.rs\n").unwrap();
        let project = FilesystemProject::new(&root).unwrap();
        project.all_files_with_omissions().unwrap();

        std::thread::sleep(RACY_WINDOW + std::time::Duration::from_millis(150));

        std::fs::write(root.join(".bifrostignore"), "a.rs\n").unwrap();
        age_ignore_test_inputs(&root);

        assert!(
            project.is_bifrostignored(Path::new("a.rs")).unwrap(),
            "genuine edit after RACY_WINDOW must observe the new rules"
        );
        assert!(
            project.bifrost_ignore.lock().unwrap().snapshot.is_none(),
            "differing rules_digest must clear the stale snapshot instead of refreshing it"
        );
    }

    #[test]
    fn same_mtime_tick_rewrite_within_racy_window_is_observed_after_window_expires() {
        let (_t, _e, root) = fixture();
        let ignore_path = root.join(".bifrostignore");
        let tick = SystemTime::now();
        // Two distinct rulesets of identical byte length written with the exact
        // same mtime tick within the racy window.
        std::fs::write(&ignore_path, "b.rs\n").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&ignore_path)
            .unwrap()
            .set_modified(tick)
            .unwrap();

        let project = FilesystemProject::new(&root).unwrap();
        project.all_files_with_omissions().unwrap(); // captures racy snapshot of "b.rs\n"
        assert!(
            matches!(
                project.retained_ignore_observation(),
                RetainedIgnoreObservation::InputsUnconfirmed(_)
            ),
            "initial snapshot must be racy"
        );

        // Second write within the same timestamp tick (same byte length and mtime).
        std::fs::write(&ignore_path, "a.rs\n").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&ignore_path)
            .unwrap()
            .set_modified(tick)
            .unwrap();

        std::thread::sleep(RACY_WINDOW + std::time::Duration::from_millis(150));

        assert!(
            project.is_bifrostignored(Path::new("a.rs")).unwrap(),
            "observation past RACY_WINDOW must see the second same-tick write"
        );
        assert!(
            project.bifrost_ignore.lock().unwrap().snapshot.is_none(),
            "digest differs after same-tick rewrite, so old snapshot must be cleared, not refreshed"
        );
    }

    #[test]
    fn workspace_file_change_while_racy_does_not_certify_stale_snapshot_receipt_or_listing() {
        let (_t, _e, root) = fixture();
        std::fs::write(root.join(".bifrostignore"), "nothing.rs\n").unwrap();
        let project = FilesystemProject::new(&root).unwrap();
        // Hold the initial listing so `bind_listing` can still bind to it.
        let initial_listing = project.all_files_with_omissions().unwrap();
        assert!(
            matches!(
                project.retained_ignore_observation(),
                RetainedIgnoreObservation::InputsUnconfirmed(_)
            ),
            "freshly written .bifrostignore must start racy"
        );

        // Alter the workspace file set without changing `.bifrostignore`.
        std::fs::write(root.join("extra.rs"), "pub fn extra() {}\n").unwrap();
        std::thread::sleep(RACY_WINDOW + std::time::Duration::from_millis(150));

        // Private observation sees the same `.bifrostignore` rules digest and
        // enumeration non-racily, but a different file inventory.
        assert!(!project.is_bifrostignored(Path::new("a.rs")).unwrap());

        assert!(
            matches!(
                project.retained_ignore_observation(),
                RetainedIgnoreObservation::InputsUnconfirmed(_)
            ),
            "stale snapshot must not be certified when workspace file inventory changed"
        );
        let bound = project
            .bind_listing(&initial_listing)
            .expect("initial listing still matches retained snapshot pointer");
        assert!(
            matches!(
                bound.ignore_observation,
                RetainedIgnoreObservation::InputsUnconfirmed(_)
            ),
            "bind_listing must not report Ok for the stale listing"
        );
        assert!(
            project.cached_bifrost_ignore_matcher().unwrap().is_none(),
            "cached_bifrost_ignore_matcher must not publish the stale snapshot receipt"
        );
    }

    #[test]
    fn omission_may_hide_source_states_every_reason() {
        use WorkspaceFileOmissionReason as Reason;
        // No wildcard: a new reason fails to compile until it is stated here.
        fn hides(reason: Reason) -> bool {
            match reason {
                Reason::Unknown
                | Reason::NotSelected
                | Reason::WalkError
                | Reason::NonUtf8GitPath
                | Reason::NonUtf8Directory
                | Reason::SymlinkToDirectory
                | Reason::UnreadableSymlink
                | Reason::BoundedTree => true,
                Reason::NotSupplied
                | Reason::Symlink
                | Reason::DanglingSymlink
                | Reason::NonRegular
                | Reason::NonUtf8Name => false,
            }
        }
        for reason in [
            Reason::Unknown,
            Reason::NotSupplied,
            Reason::WalkError,
            Reason::NonUtf8GitPath,
            Reason::Symlink,
            Reason::SymlinkToDirectory,
            Reason::DanglingSymlink,
            Reason::UnreadableSymlink,
            Reason::NonRegular,
            Reason::NonUtf8Name,
            Reason::NonUtf8Directory,
            Reason::BoundedTree,
            Reason::NotSelected,
        ] {
            assert_eq!(
                omission_may_hide_source(reason),
                hides(reason),
                "{reason:?}"
            );
        }
        assert_eq!(
            omission_may_hide_source(Reason::NotSelected),
            omission_may_hide_source(Reason::Unknown)
        );
        // The persisted failure rows carry the reason's name.
        assert_eq!(format!("{:?}", Reason::NotSelected), "NotSelected");
    }

    #[cfg(unix)]
    #[test]
    fn classify_symlink_splits_dangling_from_unreadable_and_omission_may_hide_source() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();

        let dangling = root.join("dangling-link");
        std::os::unix::fs::symlink(root.join("does-not-exist"), &dangling).unwrap();
        let dangling_record = classify_symlink(&root, &dangling, PathBuf::from("dangling-link"));
        assert_eq!(
            dangling_record.reason,
            WorkspaceFileOmissionReason::DanglingSymlink
        );

        let loop_a = root.join("loop-a");
        let loop_b = root.join("loop-b");
        std::os::unix::fs::symlink(&loop_b, &loop_a).unwrap();
        std::os::unix::fs::symlink(&loop_a, &loop_b).unwrap();
        let loop_record = classify_symlink(&root, &loop_a, PathBuf::from("loop-a"));
        assert_eq!(
            loop_record.reason,
            WorkspaceFileOmissionReason::UnreadableSymlink
        );

        assert!(!omission_may_hide_source(
            WorkspaceFileOmissionReason::DanglingSymlink
        ));
        assert!(omission_may_hide_source(
            WorkspaceFileOmissionReason::UnreadableSymlink
        ));
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14723: absence probes consulted an outside directory's gitignore"
    )]
    fn absence_probe_refuses_an_outside_gitignore_ancestor() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join(".gitignore"), "*.rs\n").unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("sub")).unwrap();
        let rel = Path::new("sub/missing.rs");

        assert_eq!(
            is_path_gitignored_for_absence_probe(root.path(), rel),
            Err(())
        );
        let project = FilesystemProject::new(root.path()).unwrap();
        assert_eq!(
            project.probe_exact_path_absence(rel),
            ProjectPathAbsence::PresentOrUnproven
        );
    }

    #[test]
    #[hardwon(
        "#14723: replacing libgit2's ambient ignore lookup must preserve linked-worktree exclude inputs"
    )]
    fn absence_probe_preserves_gitignore_layers_in_a_linked_worktree() {
        let temp = tempfile::tempdir().unwrap();
        let repo_root = temp.path().join("repo");
        let repo = crate::gitblob::test_repo::init_repo(&repo_root);
        let custom_excludes = temp.path().join("custom-ignore");
        std::fs::write(&custom_excludes, "*.CONFIG-IGNORED\n").unwrap();
        let mut config = repo.config().unwrap();
        config
            .set_str("core.excludesfile", custom_excludes.to_str().unwrap())
            .unwrap();
        config.set_bool("core.ignorecase", true).unwrap();
        let info_exclude = repo.commondir().join("info").join("exclude");
        std::fs::create_dir_all(info_exclude.parent().unwrap()).unwrap();
        std::fs::write(info_exclude, "*.INFO-IGNORED\n").unwrap();
        std::fs::write(
            repo_root.join(".gitignore"),
            "\u{feff}/ANCHORED.rs\r\n# comment\r\n*.tmp\r\n!keep.tmp\r\nGenerated/\r\n",
        )
        .unwrap();
        crate::gitblob::test_repo::commit_all(&repo, "ignore inputs");
        let linked = temp.path().join("linked");
        repo.worktree("linked", &linked, None).unwrap();

        for (relative, ignored) in [
            ("present.config-ignored", true),
            ("present.info-ignored", true),
            ("anchored.rs", true),
            ("sub/anchored.rs", false),
            ("sub/drop.tmp", true),
            ("sub/keep.tmp", false),
            ("sub/generated/missing.rs", true),
            ("sub/generated", false),
        ] {
            assert_eq!(
                is_path_gitignored_for_absence_probe(&linked, Path::new(relative)),
                Ok(ignored),
                "{relative}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#14723: GitignoreBuilder brace alternation must not disagree with Git literal braces in absence proofs"
    )]
    fn absence_probe_fails_closed_on_brace_gitignore_rules() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::write(root.join(".gitignore"), "{foo,bar}.rs\n").unwrap();
        let project = FilesystemProject::new(root).unwrap();
        assert_eq!(
            is_path_gitignored_for_absence_probe(root, Path::new("{foo,bar}.rs")),
            Err(())
        );
        assert_eq!(
            project.probe_exact_path_absence(Path::new("{foo,bar}.rs")),
            ProjectPathAbsence::PresentOrUnproven
        );

        std::fs::write(root.join(".gitignore"), "*.rs\n!{foo,bar}.rs\n").unwrap();
        assert_eq!(
            is_path_gitignored_for_absence_probe(root, Path::new("foo.rs")),
            Err(())
        );
        assert_eq!(
            project.probe_exact_path_absence(Path::new("foo.rs")),
            ProjectPathAbsence::PresentOrUnproven
        );

        std::fs::write(root.join(".gitignore"), "generated-[[:digit:]].rs\n").unwrap();
        assert_eq!(
            is_path_gitignored_for_absence_probe(root, Path::new("generated-7.rs")),
            Err(())
        );
        assert_eq!(
            project.probe_exact_path_absence(Path::new("generated-7.rs")),
            ProjectPathAbsence::PresentOrUnproven
        );
    }

    #[test]
    fn probe_exact_path_absence_fails_closed_on_existing_ancestor_case_fold_sibling() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("src/foo")).unwrap();
        std::fs::create_dir_all(root.join("src/FOO")).unwrap();
        std::fs::write(root.join("src/FOO/generated.inc"), "pub fn x() {}\n").unwrap();
        std::fs::create_dir_all(root.join("src/bar")).unwrap();

        let project = FilesystemProject::new(&root).unwrap();
        assert_eq!(
            project.probe_exact_path_absence(Path::new("src/foo/generated.inc")),
            ProjectPathAbsence::PresentOrUnproven,
            "existing ancestor `foo` with case-fold sibling `FOO` must fail closed"
        );
        assert_eq!(
            project.probe_exact_path_absence(Path::new("src/bar/generated.inc")),
            ProjectPathAbsence::ProvenAbsent,
            "absent leaf under non-colliding ancestor `bar` is proven absent"
        );
    }

    #[test]
    fn multi_root_project_accepts_linked_worktrees_and_submodules_while_refusing_git_symlink() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();

        // Main repository with info/exclude + .gitignore + a tracked ignored file.
        let main_root = base.join("main");
        std::fs::create_dir_all(&main_root).unwrap();
        let repo = git2::Repository::init(&main_root).unwrap();
        std::fs::create_dir_all(main_root.join(".git/info")).unwrap();
        std::fs::write(main_root.join(".git/info/exclude"), "*.excluded\n").unwrap();
        std::fs::write(main_root.join(".gitignore"), "*.ignored\n").unwrap();
        std::fs::write(main_root.join("lib.rs"), "pub fn main_lib() {}\n").unwrap();
        std::fs::write(main_root.join("kept.ignored"), "pub fn kept() {}\n").unwrap();
        {
            let mut index = repo.index().unwrap();
            index.add_path(Path::new(".gitignore")).unwrap();
            index.add_path(Path::new("lib.rs")).unwrap();
            index.add_path(Path::new("kept.ignored")).unwrap();
            index.write().unwrap();
            let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
            let sig = git2::Signature::now("Test", "test@example.com").unwrap();
            repo.commit(Some("HEAD"), &sig, &sig, "init", &tree, &[])
                .unwrap();
        }

        // Linked worktree (`.git` is a regular file pointing to main/.git/worktrees/linked).
        let linked = base.join("linked");
        repo.worktree("linked", &linked, None).unwrap();
        std::fs::write(linked.join("drop.excluded"), "pub fn drop_e() {}\n").unwrap();
        std::fs::write(linked.join("drop.ignored"), "pub fn drop_i() {}\n").unwrap();

        // Initialized submodule checkout (`.git` is a regular file pointing to a
        // primary gitdir with a reciprocal `core.worktree` backlink).
        let sub_gitdir = base.join("sub-gitdir");
        std::fs::create_dir_all(sub_gitdir.join("info")).unwrap();
        std::fs::create_dir_all(sub_gitdir.join("objects")).unwrap();
        std::fs::create_dir_all(sub_gitdir.join("refs")).unwrap();
        std::fs::write(sub_gitdir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(sub_gitdir.join("config"), "[core]\n\tworktree = ../sub\n").unwrap();
        std::fs::write(sub_gitdir.join("info/exclude"), "*.subexcluded\n").unwrap();
        let sub = base.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join(".git"), "gitdir: ../sub-gitdir\n").unwrap();
        std::fs::write(sub.join("sub.rs"), "pub fn sub_lib() {}\n").unwrap();
        std::fs::write(sub.join("skip.subexcluded"), "pub fn skip() {}\n").unwrap();

        let project = MultiRootProject::new(vec![linked.clone(), sub.clone()])
            .expect("linked worktree and submodule gitfiles must construct MultiRootProject");
        let rels: BTreeSet<PathBuf> = project
            .all_files()
            .unwrap()
            .into_iter()
            .map(|file| file.rel_path().to_path_buf())
            .collect();
        assert!(rels.contains(Path::new("linked/lib.rs")), "{rels:?}");
        assert!(rels.contains(Path::new("linked/kept.ignored")), "{rels:?}");
        assert!(rels.contains(Path::new("sub/sub.rs")), "{rels:?}");
        assert!(
            !rels.contains(Path::new("linked/drop.excluded")),
            "{rels:?}"
        );
        assert!(!rels.contains(Path::new("linked/drop.ignored")), "{rels:?}");
        assert!(
            !rels.contains(Path::new("sub/skip.subexcluded")),
            "{rels:?}"
        );

        // Exact-absence probe on the linked worktree respects commondir info/exclude.
        assert_eq!(
            project.probe_exact_path_absence(Path::new("linked/missing.excluded")),
            ProjectPathAbsence::PresentOrUnproven
        );
        assert_eq!(
            project.probe_exact_path_absence(Path::new("linked/missing.rs")),
            ProjectPathAbsence::ProvenAbsent
        );

        // Negative control 1: crafted `.git` pointer to an unrelated external
        // directory or repo without a reciprocal backlink is refused.
        let crafted = base.join("crafted-gitfile");
        std::fs::create_dir_all(&crafted).unwrap();
        std::fs::write(
            crafted.join(".git"),
            format!("gitdir: {}\n", main_root.join(".git").display()),
        )
        .unwrap();
        let crafted_err = MultiRootProject::new(vec![linked.clone(), crafted]).unwrap_err();
        assert!(
            contained_read::refusal(&crafted_err).is_some(),
            "expected containment refusal for unverified `.git` pointer, got {crafted_err:?}"
        );

        // Negative controls 2 & 3: a `.git` symlink or a `.git` pointer
        // traversing a symlink is refused.
        #[cfg(unix)]
        {
            let linked_bad = base.join("symlink-git");
            std::fs::create_dir_all(&linked_bad).unwrap();
            std::os::unix::fs::symlink(&sub_gitdir, linked_bad.join(".git")).unwrap();
            let err = MultiRootProject::new(vec![linked.clone(), linked_bad]).unwrap_err();
            assert!(
                contained_read::refusal(&err).is_some(),
                "expected containment refusal for `.git` symlink, got {err:?}"
            );

            let alias_dir = base.join("gitdir-alias");
            std::os::unix::fs::symlink(&sub_gitdir, &alias_dir).unwrap();
            let symlinked_pointer = base.join("symlinked-pointer");
            std::fs::create_dir_all(&symlinked_pointer).unwrap();
            std::fs::write(
                symlinked_pointer.join(".git"),
                format!("gitdir: {}\n", alias_dir.display()),
            )
            .unwrap();
            let err = MultiRootProject::new(vec![linked.clone(), symlinked_pointer]).unwrap_err();
            assert!(
                contained_read::refusal(&err).is_some(),
                "expected containment refusal for symlinked gitdir target, got {err:?}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[hardwon(
        "#17352: an undecodable directory concealed its subtree without a source-hiding omission"
    )]
    fn held_listing_omits_non_utf8_names_and_tolerates_non_utf8_gitignore_patterns() {
        use std::os::unix::ffi::OsStrExt;
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let first = base.join("first");
        let second = base.join("second");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        std::fs::write(
            first.join(".gitignore"),
            b"bad\xffpattern\n*.ignored\nignored*/\n!ignored\xff/\n",
        )
        .unwrap();
        std::fs::write(first.join("good.rs"), "pub fn good() {}\n").unwrap();
        std::fs::write(first.join("drop.ignored"), "pub fn drop() {}\n").unwrap();
        let non_utf8 = first.join(std::ffi::OsStr::from_bytes(b"non\xffutf8.rs"));
        std::fs::write(&non_utf8, "pub fn raw() {}\n").unwrap();
        let raw = |bytes: &[u8]| first.join(std::ffi::OsStr::from_bytes(bytes));
        std::fs::create_dir(raw(b"pkg\xff")).unwrap();
        std::fs::write(raw(b"pkg\xff").join("A.java"), "class A {}\n").unwrap();
        std::fs::write(raw(b"x\xff.py"), "pass\n").unwrap();
        std::fs::write(raw(b"n\xff"), "").unwrap();
        // `ignored*/` matches this directory, but the unreadable byte-valued
        // `!ignored\xff/` exception re-includes it, so its row must remain.
        std::fs::create_dir(raw(b"ignored\xff")).unwrap();
        std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(b"pkg\xff"), raw(b"ld\xff"))
            .unwrap();
        std::os::unix::fs::symlink("good.rs", raw(b"lf\xff")).unwrap();
        std::os::unix::fs::symlink("missing", raw(b"dd\xff")).unwrap();
        std::fs::write(second.join("other.rs"), "pub fn other() {}\n").unwrap();

        let project = MultiRootProject::new(vec![first, second])
            .expect("non-UTF-8 gitignore lines and filenames must not abort MultiRootProject");
        let (files, omissions, _) = project.all_files_with_omissions().unwrap().into_parts();
        let rels: BTreeSet<PathBuf> = files.iter().map(|f| f.rel_path().to_path_buf()).collect();
        assert!(rels.contains(Path::new("first/good.rs")), "{rels:?}");
        assert!(rels.contains(Path::new("second/other.rs")), "{rels:?}");
        assert!(!rels.contains(Path::new("first/drop.ignored")), "{rels:?}");
        assert!(
            rels.iter().all(|rel| rel.to_str().is_some()),
            "non-UTF-8 path must not enter held file set: {rels:?}"
        );
        use WorkspaceFileOmissionReason as Reason;
        let actual: BTreeSet<_> = omissions
            .iter()
            .filter(|o| o.path.to_str().is_none())
            .map(|o| (o.path.clone(), format!("{:?}", o.reason)))
            .collect();
        let expected: BTreeSet<_> = [
            (b"non\xffutf8.rs".as_slice(), Reason::NonUtf8Name),
            (b"pkg\xff", Reason::NonUtf8Directory),
            (b"x\xff.py", Reason::NonUtf8Name),
            (b"n\xff", Reason::NonUtf8Name),
            (b"ignored\xff", Reason::NonUtf8Directory),
            (b"ld\xff", Reason::SymlinkToDirectory),
            (b"lf\xff", Reason::Symlink),
            (b"dd\xff", Reason::DanglingSymlink),
        ]
        .into_iter()
        .map(|(name, reason)| {
            (
                Path::new("first").join(std::ffi::OsStr::from_bytes(name)),
                format!("{reason:?}"),
            )
        })
        .collect();
        assert_eq!(actual, expected);
        assert!(
            omissions
                .iter()
                .any(|o| o.reason == WorkspaceFileOmissionReason::NonUtf8Name),
            "expected NonUtf8Name omission, got {omissions:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn held_listing_ignores_symlinked_gitignore_files() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let outside = base.join("outside.ignore");
        std::fs::write(&outside, "*.rs\n").unwrap();

        // In-checkout symlinked `.gitignore` must not hide untracked source.
        let first = base.join("first");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::write(first.join("rules.txt"), "*.rs\n").unwrap();
        std::os::unix::fs::symlink("rules.txt", first.join(".gitignore")).unwrap();
        std::fs::write(first.join("keep.rs"), "pub fn keep() {}\n").unwrap();

        // Escaping symlinked `.gitignore` must be skipped rather than failing enumeration.
        let second = base.join("second");
        std::fs::create_dir_all(&second).unwrap();
        std::os::unix::fs::symlink(&outside, second.join(".gitignore")).unwrap();
        std::fs::write(second.join("also_keep.rs"), "pub fn also_keep() {}\n").unwrap();

        let project = MultiRootProject::new(vec![first, second])
            .expect("symlinked .gitignore files must be skipped, not followed or fatal");
        let rels: BTreeSet<PathBuf> = project
            .all_files()
            .unwrap()
            .into_iter()
            .map(|f| f.rel_path().to_path_buf())
            .collect();
        assert!(rels.contains(Path::new("first/keep.rs")), "{rels:?}");
        assert!(rels.contains(Path::new("second/also_keep.rs")), "{rels:?}");
    }
}

#[cfg(test)]
mod git_ignore_parity_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    /// A repository whose only ignore input is the `.gitignore` written here.
    fn repository_with_gitignore(rules: &[u8]) -> tempfile::TempDir {
        let temp = tempfile::tempdir().unwrap();
        crate::gitblob::test_repo::init_repo(temp.path());
        std::fs::write(temp.path().join(".gitignore"), rules).unwrap();
        temp
    }

    /// `git check-ignore --no-index`, the oracle for what Git ignores.
    fn git_ignores(root: &Path, rel: &str) -> bool {
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["check-ignore", "--no-index", "-q", "--", rel])
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .unwrap();
        match output.status.code() {
            Some(0) => true,
            Some(1) => false,
            _ => panic!("git check-ignore {rel}: {output:?}"),
        }
    }

    fn probe(root: &Path, rel: &str) -> Result<bool, ()> {
        is_path_gitignored_for_absence_probe(root, Path::new(rel))
    }

    #[test]
    fn accepted_rules_agree_with_git_check_ignore() {
        let cases: &[(&str, &[&str])] = &[
            (
                "*.py[cod]\n",
                &["a.pyc", "a.pyo", "a.pyd", "a.pyx", "d/x.pyc"],
            ),
            ("*.[oa]\n", &["x.o", "x.a", "x.b", "d/x.o", "d/e/x.a"]),
            ("[0-9]*\n", &["1", "5a", "a5", "d/7", "d/a7"]),
            ("[a-zA-Z]x\n", &["ax", "Zx", "1x", "d/Qx", "d/_x", "[x"]),
            ("[a-c][0-3]\n", &["a0", "c3", "d0", "a4", "x/b2"]),
            ("*\n!keep\n", &["keep", "other", "d/keep", "d/other"]),
            ("?x\n", &["ax", "abx", "d/ax", "x"]),
            ("**/foo\n", &["foo", "a/foo", "a/b/foo", "foo/a"]),
            ("foo/**\n", &["foo/a", "foo/a/b", "foo", "x/foo/a"]),
            ("a/**/b\n", &["a/b", "a/x/b", "a/x/y/b", "b", "x/a/b"]),
            ("/rooted\n", &["rooted", "d/rooted", "rooted/x"]),
            ("dir/\n", &["dir", "dir/x", "a/dir/x", "a/dir"]),
            (
                "logs\n!logs/keep.log\n",
                &["logs/keep.log", "logs/other.log", "logs"],
            ),
            (
                "logs/*\n!logs/keep.log\n",
                &["logs/keep.log", "logs/other.log", "logs/d/keep.log"],
            ),
            (
                "*.log\n!important.log\n",
                &["important.log", "a/important.log", "x.log", "a/x.log"],
            ),
            (
                "*.tmp\r\n!keep.tmp\r\n",
                &["keep.tmp", "drop.tmp", "d/keep.tmp"],
            ),
            ("\u{feff}*.tmp\n!keep.tmp\n", &["keep.tmp", "drop.tmp"]),
            (
                "*.tmp   \n!keep.tmp \n",
                &["keep.tmp", "drop.tmp", "keep.tmp "],
            ),
            ("# comment\n\n   \n*.o\n", &["x.o", "x.c", "# comment"]),
            ("foo/bar\n", &["foo/bar", "x/foo/bar", "foo/bar/baz"]),
            ("a/*/c\n", &["a/b/c", "a/b/d/c", "a/c"]),
            (
                "*.inc\n!missing.inc\n",
                &["missing.inc", "other.inc", "d/missing.inc"],
            ),
            ("a b\n", &["a b", "a", "b", "d/a b"]),
            ("a-b\n", &["a-b", "d/a-b"]),
            (".hidden\n", &[".hidden", "d/.hidden"]),
            (
                "src/**/gen/*.rs\n",
                &[
                    "src/gen/a.rs",
                    "src/x/gen/a.rs",
                    "src/x/y/gen/a.rs",
                    "src/x/gen/b/a.rs",
                ],
            ),
            ("**\n", &["a", "a/b"]),
            ("**/\n", &["a", "a/b"]),
            ("*\n", &["a", "a/b"]),
            ("*.rs\n!/src/\n", &["src/a.rs", "lib/a.rs", "a.rs"]),
        ];
        for (rules, paths) in cases {
            let repo = repository_with_gitignore(rules.as_bytes());
            let root = repo.path().canonicalize().unwrap();
            for rel in *paths {
                // A path with a trailing space cannot be a git argument check
                // in the same way, so every path here is compared as given.
                assert_eq!(
                    probe(&root, rel),
                    Ok(git_ignores(&root, rel)),
                    "rules {rules:?} path {rel:?}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#15494: `!missing.inc<TAB>` un-ignored missing.inc for ignore but not for Git")]
    fn rules_where_ignore_and_git_diverge_fail_the_proof_closed() {
        let rules: &[(&str, &str)] = &[
            // Trailing white space other than the space.
            ("*.inc\n!missing.inc\t\n", "tab"),
            ("*.inc\n!missing.inc\u{b}\n", "vertical tab"),
            ("*.inc\n!missing.inc\u{c}\n", "form feed"),
            ("*.inc\n!missing.inc\u{a0}\n", "no-break space"),
            ("*.inc\n!missing.inc\u{2003}\n", "em space"),
            ("*.inc\n!missing.inc\r\r\n", "carriage return before CRLF"),
            ("*.inc\n!missing\r.inc\n", "carriage return inside a rule"),
            ("*.inc\n!mis\tsing.inc\n", "tab inside a rule"),
            // Escapes.
            ("*.inc\n!missing.inc\\ \n", "escaped trailing space"),
            ("*.inc\n!missing.inc\\\\ \n", "escaped backslash then space"),
            ("*.inc\n!missing.inc\\\n", "trailing backslash"),
            ("\\#*.inc\n", "escaped comment"),
            ("*.inc\n!miss\\ing.inc\n", "escaped letter"),
            // Negation with nothing to negate, and slashes.
            ("*.inc\n!\n", "bare negation"),
            ("*.inc\n! \n", "negation then space"),
            ("*.inc\n/\n", "a lone slash"),
            ("*.inc\n!/\n", "a negated lone slash"),
            ("*.inc\na//b\n", "doubled slash"),
            // Bytes.
            ("*.inc\n!missing.inc\0\n", "NUL"),
            ("*.inc\n!missing\0.inc\n", "NUL inside a rule"),
            ("\u{feff}\u{feff}*.inc\n", "doubled byte-order mark"),
            ("*.inc\n!missing.\u{ef}nc\n", "non-ASCII letter"),
            ("*.inc\n!\u{1}missing.inc\n", "control byte"),
            ("*.inc\n!missing.inc\u{7f}\n", "delete byte"),
            // Braces.
            ("{missing,x}.inc\n", "braces"),
            // Star runs.
            ("***\n", "three stars"),
            ("a/***/b\n", "three stars between slashes"),
            ("a**b\n", "double star inside a component"),
            ("**a\n", "double star before a letter"),
            ("a**\n", "double star after a letter"),
            // Classes.
            ("[.-0]issing.inc\n", "range containing the slash"),
            ("[+-9]issing.inc\n", "range containing the slash"),
            ("x[!y]z\n", "negated class"),
            ("x[^y]z\n", "caret-negated class"),
            ("[-a]issing.inc\n", "leading hyphen"),
            ("[a-]issing.inc\n", "trailing hyphen"),
            ("[a-c-e]issing.inc\n", "chained range"),
            ("[a--]issing.inc\n", "double hyphen"),
            ("[c-a]issing.inc\n", "reversed range"),
            ("[[a]issing.inc\n", "nested open bracket"),
            ("[]a]issing.inc\n", "leading close bracket"),
            ("[!]a]issing.inc\n", "negated leading close bracket"),
            ("missing]inc\n", "unmatched close bracket"),
            ("[missing.inc\n", "unclosed class"),
            ("[]issing.inc\n", "empty class"),
            ("[!]issing.inc\n", "empty negated class"),
            ("[^]issing.inc\n", "empty caret class"),
            ("a[/]b\n", "slash in a class"),
            ("a[b/c]d\n", "slash among members"),
            ("[:alpha:]issing.inc\n", "POSIX-looking class"),
            ("[[:alpha:]]issing.inc\n", "POSIX class"),
            ("[[.a.]]issing.inc\n", "collating symbol"),
            ("[[=a=]]issing.inc\n", "equivalence class"),
            ("[\u{1}]issing.inc\n", "control byte in a class"),
        ];
        for (text, label) in rules {
            let repo = repository_with_gitignore(text.as_bytes());
            let root = repo.path().canonicalize().unwrap();
            assert_eq!(probe(&root, "missing.inc"), Err(()), "{label}: {text:?}");
            let project = FilesystemProject::new(&root).unwrap();
            assert_eq!(
                project.probe_exact_path_absence(Path::new("missing.inc")),
                ProjectPathAbsence::PresentOrUnproven,
                "{label}: {text:?}"
            );
        }

        // The case that made the proof unsound: Git ignores `missing.inc`
        // because `!missing.inc<TAB>` names another file.
        let repo = repository_with_gitignore(b"*.inc\n!missing.inc\t\n");
        let root = repo.path().canonicalize().unwrap();
        assert!(git_ignores(&root, "missing.inc"));
    }

    #[test]
    #[hardwon(
        "#15494: ignore's globset matches a slash with a negated or slash-spanning class; Git does not"
    )]
    fn globset_and_git_disagree_about_classes_and_slashes() {
        let repo = repository_with_gitignore(b"");
        let root = repo.path().canonicalize().unwrap();
        for rule in ["x/a[!y]b", "x/a[^y]b", "x/a[.-0]b", "x/a[+-9]b"] {
            let mut builder = GitignoreBuilder::new(&root);
            builder.add_line(None, rule).unwrap();
            let matcher = builder.build().unwrap();
            let globset_ignores = matcher
                .matched_path_or_any_parents(root.join("x/a/b"), false)
                .is_ignore();
            std::fs::write(root.join(".gitignore"), format!("{rule}\n")).unwrap();
            assert!(globset_ignores, "{rule}: globset lets the class match `/`");
            assert!(
                !git_ignores(&root, "x/a/b"),
                "{rule}: Git's class does not match `/`"
            );
        }
    }

    #[test]
    #[hardwon("#15494: an oversized ignore file was read whole")]
    fn an_oversized_ignore_file_fails_the_proof_closed() {
        let repo = repository_with_gitignore(b"");
        let root = repo.path().canonicalize().unwrap();
        let at_limit = format!("#{}\n", "x".repeat(MAX_IGNORE_FILE_BYTES as usize - 2));
        assert_eq!(at_limit.len() as u64, MAX_IGNORE_FILE_BYTES);
        std::fs::write(root.join(".gitignore"), &at_limit).unwrap();
        assert_eq!(probe(&root, "missing.inc"), Ok(false));
        let over = format!("#{}\n", "x".repeat(MAX_IGNORE_FILE_BYTES as usize - 1));
        std::fs::write(root.join(".gitignore"), over).unwrap();
        assert_eq!(probe(&root, "missing.inc"), Err(()));
        // The same bound applies to a file outside the checkout.
        std::fs::write(root.join(".gitignore"), "").unwrap();
        let info = root.join(".git/info");
        std::fs::create_dir_all(&info).unwrap();
        std::fs::write(
            info.join("exclude"),
            "x".repeat(MAX_IGNORE_FILE_BYTES as usize + 1),
        )
        .unwrap();
        assert_eq!(probe(&root, "missing.inc"), Err(()));
    }

    #[test]
    #[hardwon("#15494: a non-UTF-8 ignore file must fail the proof closed")]
    fn a_file_that_is_not_utf8_fails_the_proof_closed() {
        let repo = repository_with_gitignore(b"# \xff\n*.o\n");
        let root = repo.path().canonicalize().unwrap();
        assert_eq!(probe(&root, "missing.inc"), Err(()));
    }

    #[test]
    fn git_strips_one_byte_order_mark_and_one_carriage_return() {
        assert_eq!(
            git_ignore_rules("\u{feff}*.o\r\n!keep.o  \r\n#c\r\n\r\n").as_deref(),
            Ok(["*.o", "!keep.o"].as_slice())
        );
        // No newline at the end of the file: the final carriage return still
        // ends the line.
        assert_eq!(git_ignore_rules("*.o\r").as_deref(), Ok(["*.o"].as_slice()));
    }

    #[test]
    #[hardwon("#15494: a relative core.excludesfile was opened relative to the process directory")]
    fn a_relative_excludes_file_is_read_from_the_working_tree() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = crate::gitblob::test_repo::init_repo(&root);
        std::fs::create_dir(root.join("config")).unwrap();
        std::fs::write(root.join("config/excludes"), "*.cfg\n").unwrap();
        repo.config()
            .unwrap()
            .set_str("core.excludesfile", "config/excludes")
            .unwrap();
        // Whatever the process directory is, the file beside the checkout's
        // own paths is the one read.
        assert_eq!(probe(&root, "a.cfg"), Ok(true));
        assert_eq!(probe(&root, "a.txt"), Ok(false));
        std::fs::write(root.join("config/excludes"), "!bad\t\n").unwrap();
        assert_eq!(probe(&root, "a.txt"), Err(()));
    }

    #[test]
    fn git_config_paths_expand_the_home_directory_before_they_are_relative() {
        let temp = tempfile::tempdir().unwrap();
        let repo = crate::gitblob::test_repo::init_repo(temp.path());
        let mut config = repo.config().unwrap();
        config
            .set_str("core.excludesfile", "~/my-excludes")
            .unwrap();
        let path = config.get_path("core.excludesfile").unwrap();
        assert!(
            path.is_absolute() && path.ends_with("my-excludes"),
            "libgit2 expands `~/` itself: {path:?}"
        );
        config.set_str("core.excludesfile", "my-excludes").unwrap();
        assert!(config.get_path("core.excludesfile").unwrap().is_relative());
    }
}
#[cfg(all(test, unix))]
mod analyzer_owned_path_regressions {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16276: held-root reuse kept the old spelling after the root moved behind a link"
    )]
    fn a_root_moved_behind_a_link_is_respelled_like_a_fresh_open() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let root = base.join("workspace");
        let moved = base.join("moved");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/main.rs"), "fn main() {}").unwrap();
        let project = FilesystemProject::new(&root).unwrap();
        assert_eq!(project.source_path_refusal(Path::new("src/main.rs")), None);

        // The old path now links to the new location, so a fresh open spells
        // the root as `moved` and accepts an absolute link into it; the held
        // root, which still spells the root as `workspace`, would refuse it.
        std::fs::rename(&root, &moved).unwrap();
        symlink(&moved, &root).unwrap();
        symlink(moved.join("src/main.rs"), moved.join("abs.rs")).unwrap();
        let fresh = live_source_path_refusal(
            AnalyzerOwnedPaths::new(&root).live_path_class(Path::new("abs.rs")),
        );
        assert_eq!(fresh, None);
        let before = crate::contained_read::opens_on_this_thread();
        assert_eq!(project.source_path_refusal(Path::new("abs.rs")), fresh);
        assert!(
            project
                .check_source_read_admission(Path::new("abs.rs"))
                .is_ok()
        );
        assert!(crate::contained_read::opens_on_this_thread() > before);

        // A known owned path is refused lexically, without any open, even
        // while the root is not the one the project holds.
        let opened = crate::contained_read::opens_on_this_thread();
        assert!(matches!(
            project.source_path_refusal(Path::new(".bifrost/bifrost_cache.db")),
            Some(SourcePathRefusal::Owned(_))
        ));
        assert_eq!(crate::contained_read::opens_on_this_thread(), opened);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16276: held-root reuse admitted paths after the process lost read access to the root"
    )]
    fn a_root_that_can_no_longer_be_read_is_refused_like_a_fresh_open() {
        use std::os::unix::fs::PermissionsExt;
        // Permission bits do not bind a privileged process, so there is
        // nothing to compare: skip rather than assert something untrue.
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("running as root: directory permissions do not apply; skipped");
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap().join("workspace");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/main.rs"), "fn main() {}").unwrap();
        let project = FilesystemProject::new(&root).unwrap();
        assert_eq!(project.source_path_refusal(Path::new("src/main.rs")), None);

        // Search without read: a fresh open(O_RDONLY) is denied, while a path
        // lookup through the directory still works.
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o311)).unwrap();
        let restore = scopeguard_mode(&root);
        let fresh = live_source_path_refusal(
            AnalyzerOwnedPaths::new(&root).live_path_class(Path::new("src/main.rs")),
        );
        assert_eq!(fresh, Some(SourcePathRefusal::Unresolvable));
        assert_eq!(project.source_path_refusal(Path::new("src/main.rs")), fresh);
        assert!(
            project
                .check_source_read_admission(Path::new("src/main.rs"))
                .is_err()
        );
        drop(restore);

        struct RestoreMode(PathBuf);
        impl Drop for RestoreMode {
            fn drop(&mut self) {
                // The tempdir cleanup needs the directory readable again.
                std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755))
                    .expect("restore the root's mode");
            }
        }
        fn scopeguard_mode(root: &Path) -> RestoreMode {
            RestoreMode(root.to_path_buf())
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16276: held-root reuse kept the old mount tree after a bind mount over the root"
    )]
    fn a_bind_mount_over_the_root_is_seen_like_a_fresh_open() {
        struct Unmount(PathBuf);
        impl Drop for Unmount {
            fn drop(&mut self) {
                let status = std::process::Command::new("umount")
                    .arg("-l")
                    .arg(&self.0)
                    .status()
                    .expect("umount ran");
                if !status.success() {
                    let message = format!("umount -l {} failed: {status}", self.0.display());
                    // A panic while unwinding would abort the test process.
                    if std::thread::panicking() {
                        eprintln!("{message}");
                    } else {
                        panic!("{message}");
                    }
                }
            }
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap().join("workspace");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/main.rs"), "fn main() {}").unwrap();
        let project = FilesystemProject::new(&root).unwrap();
        let before = crate::contained_read::opens_on_this_thread();
        assert_eq!(project.source_path_refusal(Path::new("src/main.rs")), None);
        let reuse = ContainedRoot::reuse_is_supported(&root);
        assert_eq!(
            crate::contained_read::opens_on_this_thread() == before,
            reuse
        );

        // The same directory, now under a new mount: same device and inode,
        // other nested mounts.
        let mounted = std::process::Command::new("mount")
            .arg("--bind")
            .arg(&root)
            .arg(&root)
            .status();
        if !mounted.as_ref().is_ok_and(|status| status.success()) {
            eprintln!(
                "bind mounts are not permitted here ({mounted:?}); the mount-id comparison is covered in contained_read"
            );
            return;
        }
        let _unmount = Unmount(root.clone());
        assert_eq!(project.source_path_refusal(Path::new("src/main.rs")), None);
        assert!(crate::contained_read::opens_on_this_thread() > before);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16276: source_path_refusal reopened the root for every Python file probe"
    )]
    fn source_path_refusal_reuses_the_held_root_and_sees_a_replaced_one() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let root = base.join("workspace");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(base.join("outside")).unwrap();
        std::fs::write(root.join("src/main.rs"), "fn main() {}").unwrap();
        std::fs::write(base.join("outside/private.rs"), "fn private() {}").unwrap();
        symlink("../outside/private.rs", root.join("escape.rs")).unwrap();
        symlink("src/main.rs", root.join("inside.rs")).unwrap();
        // A store file reached through a link is refused by what it resolves to.
        symlink(".bifrost/bifrost_cache.db", root.join("store.rs")).unwrap();
        let project = FilesystemProject::new(&root).unwrap();
        let paths = [
            "src/main.rs",
            "inside.rs",
            "escape.rs",
            "store.rs",
            ".bifrost/bifrost_cache.db",
            "../outside/private.rs",
            "missing.rs",
        ];
        // The per-call open is the oracle: it is what every call did before.
        let fresh = |relative: &str| {
            live_source_path_refusal(
                AnalyzerOwnedPaths::new(&root).live_path_class(Path::new(relative)),
            )
        };
        let refusals: Vec<_> = paths.iter().map(|path| fresh(path)).collect();
        assert!(refusals.iter().any(Option::is_none));
        assert!(refusals.iter().filter(|refusal| refusal.is_some()).count() >= 3);

        let before = crate::contained_read::opens_on_this_thread();
        for _ in 0..64 {
            for (path, expected) in paths.iter().zip(&refusals) {
                assert_eq!(
                    &project.source_path_refusal(Path::new(path)),
                    expected,
                    "{path}"
                );
                assert_eq!(
                    project.check_source_read_admission(Path::new(path)).is_ok(),
                    expected.is_none(),
                    "{path}"
                );
            }
        }
        if ContainedRoot::reuse_is_supported(&root) {
            assert_eq!(crate::contained_read::opens_on_this_thread(), before);
        } else {
            // No reuse here: every call opens afresh and decides the same.
            assert!(crate::contained_read::opens_on_this_thread() > before);
        }

        // Replace the root directory under the same path: the held root no
        // longer names it, so the answer comes from opening the path afresh.
        std::fs::rename(&root, base.join("workspace-old")).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/main.rs"), "fn main() {}").unwrap();
        symlink("../outside/private.rs", root.join("inside.rs")).unwrap();
        let after_replace = fresh("inside.rs");
        assert!(after_replace.is_some());
        assert_eq!(
            project.source_path_refusal(Path::new("inside.rs")),
            after_replace
        );
        assert!(crate::contained_read::opens_on_this_thread() > before);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15649: every source read boundary must reject held handles after ownership changes"
    )]
    fn all_project_read_routes_refuse_new_catalogs() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let child = root.join("one");
        std::fs::create_dir_all(child.join("catalog")).unwrap();
        std::fs::create_dir(root.join("two")).unwrap();
        let absolute = child.join("catalog/source.rs");
        std::fs::write(&absolute, "fn source() {}").unwrap();
        let projects: Vec<Arc<dyn Project>> = vec![
            Arc::new(FilesystemProject::new(&child).unwrap()),
            Arc::new(FileSetProject::new(&child, ["catalog/source.rs".into()])),
            Arc::new(
                FileSetProject::new(&child, ["catalog/source.rs".into()])
                    .with_project_build(Arc::new(FilesystemProject::new(&child).unwrap())),
            ),
            Arc::new(MultiRootProject::new([child.clone(), root.join("two")]).unwrap()),
        ];
        for project in projects {
            let file = project.file_by_abs_path_allow_missing(&absolute).unwrap();
            assert!(project.read_source(&file).is_ok());
            assert!(project.read_source_limited(&file, 1024).unwrap().is_some());
            assert!(project.read_file_snapshot(&file).is_ok());
            assert!(project.read_source_snapshot(&file).is_ok());
            assert!(
                project
                    .read_source_snapshot_limited(&file, 1024)
                    .unwrap()
                    .is_some()
            );
            project.configure_generated_directories(&[child.join("catalog")]);
            assert!(project.read_source(&file).is_err());
            assert!(project.read_source_limited(&file, 1024).is_err());
            assert!(project.read_file_snapshot(&file).is_err());
            assert!(project.read_source_snapshot(&file).is_err());
            assert!(project.read_source_snapshot_limited(&file, 1024).is_err());
            if project.root() == root {
                assert!(project.file_by_abs_path_allow_missing(&absolute).is_none());
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#15649: old ProjectFiles cannot bypass new ownership")]
    fn retained_files_refuse_new_catalogs() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir(root.join("catalog")).unwrap();
        std::fs::write(root.join("catalog/source.rs"), "fn disk() {}").unwrap();
        let project = Arc::new(FilesystemProject::new(root).unwrap());
        let file = project
            .file_by_rel_path(Path::new("catalog/source.rs"))
            .unwrap();
        assert!(project.read_file_snapshot(&file).is_ok());
        assert!(
            project
                .read_source_snapshot_limited(&file, 1024)
                .unwrap()
                .is_some()
        );
        project.configure_generated_directories(&[root.join("catalog")]);
        assert!(project.read_file_snapshot(&file).is_err());
        assert!(project.read_source_snapshot_limited(&file, 1024).is_err());
        assert!(project.read_source(&file).is_err());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15649: selected source sets must enforce ownership updates on reads and inventories"
    )]
    fn file_sets_enforce_current_generated_ownership() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("catalog")).unwrap();
        for path in ["catalog/private.rs", "normal.rs"] {
            std::fs::write(root.join(path), "fn source() {}").unwrap();
        }
        let repo = crate::gitblob::test_repo::init_repo(&root);
        crate::gitblob::test_repo::commit_all(&repo, "tracked catalog fixture");
        let delegate = Arc::new(FilesystemProject::new(&root).unwrap());
        for project in [
            FileSetProject::new(&root, ["catalog/private.rs".into(), "normal.rs".into()]),
            FileSetProject::new(&root, ["catalog/private.rs".into(), "normal.rs".into()])
                .with_project_build(delegate.clone()),
        ] {
            let private = ProjectFile::new(&root, "catalog/private.rs");
            assert!(project.read_source(&private).is_ok());
            let before_stamp = project.file_listing_stamp();
            project.configure_generated_directories(&[root.join("catalog")]);
            assert_ne!(before_stamp, project.file_listing_stamp());
            assert!(!project.all_files().unwrap().contains(&private));
            assert!(
                !project
                    .all_files_with_omissions()
                    .unwrap()
                    .files()
                    .contains(&private)
            );
            assert!(project.file_by_rel_path(private.rel_path()).is_none());
            assert!(project.read_file_snapshot(&private).is_err());
            assert!(project.read_source_snapshot(&private).is_err());
            assert!(
                project
                    .read_source_snapshot_limited(&private, 1024)
                    .is_err()
            );
            assert!(project.read_source(&private).is_err());
            assert!(
                project
                    .read_source(&ProjectFile::new(&root, "normal.rs"))
                    .is_ok()
            );
        }
        let historical =
            FileSetProject::new(&root, ["catalog/private.rs".into(), "normal.rs".into()])
                .with_missing_revision_build_authority();
        historical.configure_generated_directories(&[root.join("catalog")]);
        assert!(
            historical
                .file_by_rel_path(Path::new("catalog/private.rs"))
                .is_none()
        );
        assert!(
            !historical
                .all_files()
                .unwrap()
                .contains(&ProjectFile::new(&root, "catalog/private.rs"))
        );
        let ancestor = AnalyzerOwnedPaths::lexical_namespace(&root)
            .with_generated_directory(temp.path().parent().unwrap().to_path_buf());
        assert!(ancestor.contains(&root.join("normal.rs")));
        let sibling = AnalyzerOwnedPaths::lexical_namespace(&root)
            .with_generated_directory(root.with_file_name("disjoint"));
        assert!(!sibling.contains(&root.join("normal.rs")));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15649: parent aliases and late catalog aliases must retire source"
    )]
    fn parent_alias_and_late_catalog_are_excluded() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = crate::gitblob::test_repo::init_repo(&root);
        std::fs::create_dir(root.join("dir")).unwrap();
        std::fs::write(root.join("dir/a.rs"), "fn old() {}").unwrap();
        crate::gitblob::test_repo::commit_all(&repo, "seed");
        std::fs::remove_file(root.join("dir/a.rs")).unwrap();
        std::fs::remove_dir(root.join("dir")).unwrap();
        std::fs::create_dir_all(root.join(".bifrost/cache")).unwrap();
        std::fs::write(root.join(".bifrost/cache/a.rs"), "private").unwrap();
        symlink(".bifrost/cache", root.join("dir")).unwrap();
        let owned = AnalyzerOwnedPaths::new(&root);
        let listing =
            git_workspace_listing(&root, &owned, &root, &root, ["dir/a.rs".to_string()], [])
                .unwrap();
        assert!(listing.files.is_empty());
        assert!(!listing.omissions.is_empty());
        let state = AnalyzerOwnedPathsState::from_base(owned);
        let catalog = root.join("cat_link");
        assert!(state.configure(std::slice::from_ref(&catalog)));
        std::fs::create_dir(root.join("real_dir")).unwrap();
        std::fs::write(root.join("real_dir/file.rs"), "private").unwrap();
        symlink("real_dir", &catalog).unwrap();
        assert!(state.configure(std::slice::from_ref(&catalog)));
        assert!(state.snapshot().contains(&root.join("real_dir/file.rs")));
        assert!(!state.configure(&[catalog]));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15649: aggregate generated roots must reach child inventories"
    )]
    fn multiroot_generated_directory_reaches_children() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        for child in ["one", "two"] {
            std::fs::create_dir(root.join(child)).unwrap();
            std::fs::write(root.join(child).join("source.rs"), "fn source() {}").unwrap();
        }
        let project = MultiRootProject::new([root.join("one"), root.join("two")]).unwrap();
        let generated = root.join("one/generated");
        std::fs::create_dir(&generated).unwrap();
        std::fs::write(generated.join("private.rs"), "private").unwrap();
        project.configure_generated_directories(&[generated]);
        let relative = Path::new("one/generated/private.rs");
        assert!(!project.admits_source_path(relative));
        assert!(project.file_by_rel_path(relative).is_none());
        let file = ProjectFile::new(&root, relative);
        assert!(!project.all_files().unwrap().contains(&file));
        assert!(
            !project
                .all_files_with_omissions()
                .unwrap()
                .files()
                .contains(&file)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15649: live getters admitted aliases into generated state"
    )]
    fn concrete_getters_and_git_listing_refuse_private_aliases() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = crate::gitblob::test_repo::init_repo(&root);
        for (path, source) in [
            ("src/main.rs", "fn main() {}"),
            (".bifrost/cache/private.rs", "private"),
            (".bifrost/bifrost_cache.db", "private"),
            ("catalog/model.rs", "private"),
            (".bifrost/policies/rule.rqlp", "tracked config"),
            (".bifrost/cachex/main.rs", "fn control() {}"),
        ] {
            std::fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
            std::fs::write(root.join(path), source).unwrap();
        }
        symlink(".git", root.join("link_dir")).unwrap();
        for suffix in crate::cache_db::STORE_FILE_SUFFIXES {
            let target = format!(".bifrost/bifrost_cache.db{suffix}");
            std::fs::write(root.join(&target), "private").unwrap();
            symlink(target, root.join(format!("database{suffix}.rs"))).unwrap();
        }
        symlink(temp.path().parent().unwrap(), root.join("outside")).unwrap();
        symlink("loop.rs", root.join("loop.rs")).unwrap();
        symlink("missing.rs", root.join("missing-link.rs")).unwrap();
        for (alias, target) in [
            ("git.rs", ".git/config"),
            ("cache.rs", ".bifrost/cache/private.rs"),
            ("db.rs", ".bifrost/bifrost_cache.db"),
            ("catalog.rs", "catalog/model.rs"),
            ("indirect.rs", "git.rs"),
        ] {
            symlink(target, root.join(alias)).unwrap();
        }
        symlink(root.join("catalog/model.rs"), root.join("absolute.rs")).unwrap();
        crate::gitblob::test_repo::commit_all(&repo, "track private aliases and controls");
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let filesystem = FilesystemProject::with_cached_listing(&root, cache.clone()).unwrap();
        let fixture = TestProject::new(&root, Language::Rust);
        for project in [&filesystem as &dyn Project, &fixture as &dyn Project] {
            project.configure_generated_directories(&[root.join("catalog")]);
            assert_eq!(
                project.all_files().unwrap(),
                project.authoritative_files().unwrap(),
                "configured ownership must agree between cached and authoritative scans"
            );

            for path in [
                "git.rs",
                "cache.rs",
                "db.rs",
                "catalog.rs",
                "indirect.rs",
                "absolute.rs",
                "link_dir/config",
                ".git/config",
                "../escape.rs",
            ] {
                assert!(
                    project.file_by_rel_path(Path::new(path)).is_none(),
                    "{path}"
                );
            }
            for suffix in crate::cache_db::STORE_FILE_SUFFIXES {
                let alias = PathBuf::from(format!("database{suffix}.rs"));
                assert!(project.file_by_rel_path(&alias).is_none());
            }
            for relative in ["outside/private.rs", "loop.rs", "missing-link.rs"] {
                assert!(project.file_by_rel_path(Path::new(relative)).is_none());
            }
            for path in [
                "src/main.rs",
                ".bifrost/cachex/main.rs",
                ".bifrost/policies/rule.rqlp",
            ] {
                assert!(
                    project.file_by_rel_path(Path::new(path)).is_some(),
                    "{path}"
                );
            }
        }
        let files = cache.files().unwrap();
        assert!(!files.iter().any(|file| matches!(
            file.rel_path().to_str(),
            Some("git.rs" | "indirect.rs" | "absolute.rs" | "catalog/model.rs")
        )));
        // Revalidation must not revive a previously private target; replacing
        // it with a public target must agree with a fresh listing.
        std::fs::remove_file(root.join("git.rs")).unwrap();
        symlink("src/main.rs", root.join("git.rs")).unwrap();
        cache.revalidate_symlink_omissions(&BTreeSet::from([ProjectFile::new(&root, "git.rs")]));
        assert!(
            cache
                .files()
                .unwrap()
                .contains(&ProjectFile::new(&root, "git.rs"))
        );
        std::fs::remove_file(root.join("git.rs")).unwrap();
        symlink(".git/config", root.join("git.rs")).unwrap();
        cache.revalidate_symlink_omissions(&BTreeSet::from([ProjectFile::new(&root, "git.rs")]));
        assert!(
            !cache
                .files()
                .unwrap()
                .contains(&ProjectFile::new(&root, "git.rs"))
        );
    }
}

#[cfg(test)]
mod d1_selected_path_absence_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::Arc;

    /// Pin D1 (#14723): the refusal-aware selected-path absence probe must
    /// distinguish presence, genuine absence, a contained refusal and an
    /// unprovable observation, so an old `PathAbsent` receipt can never
    /// replay across a disk refusal.
    #[test]
    #[hardwon("#14723: an old PathAbsent receipt replayed after a disk refusal")]
    fn filesystem_backed_projects_report_typed_absence_outcomes() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("dir")).unwrap();
        std::fs::write(root.join("present.rs"), b"fn present() {}\n").unwrap();

        let filesystem = FilesystemProject::new(&root).unwrap();
        let test_project = TestProject::new(&root, Language::Rust);
        for project in [&filesystem as &dyn Project, &test_project as &dyn Project] {
            assert_eq!(
                project.probe_selected_path_absence(Path::new("present.rs")),
                SelectedPathAbsence::Present,
            );
            assert_eq!(
                project.probe_selected_path_absence(Path::new("missing.rs")),
                SelectedPathAbsence::Absent,
            );
            assert_eq!(
                project.probe_selected_path_absence(Path::new("dir")),
                SelectedPathAbsence::Absent,
                "a directory is not a selected file"
            );
            for escaping in [Path::new("../outside.rs"), Path::new("/etc/passwd")] {
                assert_eq!(
                    project.probe_selected_path_absence(escaping),
                    SelectedPathAbsence::Unavailable,
                    "{} is rejected, never probed",
                    escaping.display()
                );
            }
        }

        // An escaping symlink is a refusal, which is Unavailable, never
        // Absent or Present.
        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            std::fs::write(outside.path().join("secret.rs"), b"fn secret() {}\n").unwrap();
            std::os::unix::fs::symlink(outside.path().join("secret.rs"), root.join("link.rs"))
                .unwrap();
            for project in [&filesystem as &dyn Project, &test_project as &dyn Project] {
                assert_eq!(
                    project.probe_selected_path_absence(Path::new("link.rs")),
                    SelectedPathAbsence::Unavailable,
                );
            }
        }
    }

    #[test]
    #[hardwon("#14723: an old PathAbsent receipt replayed after a disk refusal")]
    fn file_set_project_defers_to_membership_then_live_inventory() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("listed.rs"), b"fn listed() {}\n").unwrap();
        std::fs::write(root.join("live.rs"), b"fn live() {}\n").unwrap();

        // Membership alone: the declared set answers, disk is not consulted.
        let set = FileSetProject::new(&root, [PathBuf::from("declared.rs")]);
        assert_eq!(
            set.probe_selected_path_absence(Path::new("declared.rs")),
            SelectedPathAbsence::Present,
            "a declared file is present even with no disk bytes"
        );
        assert_eq!(
            set.probe_selected_path_absence(Path::new("live.rs")),
            SelectedPathAbsence::Absent,
        );

        // Build authority without a frozen inventory: membership still owns
        // the answer.
        let delegate = Arc::new(FilesystemProject::new(&root).unwrap());
        let build_only = FileSetProject::new(&root, [PathBuf::from("declared.rs")])
            .with_project_build(Arc::clone(&delegate));
        assert_eq!(
            build_only.probe_selected_path_absence(Path::new("live.rs")),
            SelectedPathAbsence::Absent,
            "an unfrozen build authority does not admit unlisted live files"
        );

        // A frozen diff image answers from its live owner.
        let inventory = Arc::new(delegate.all_files().unwrap());
        let image = FileSetProject::new(&root, [PathBuf::from("declared.rs")])
            .with_live_delegate(delegate, inventory);
        assert_eq!(
            image.probe_selected_path_absence(Path::new("live.rs")),
            SelectedPathAbsence::Present,
        );
        assert_eq!(
            image.probe_selected_path_absence(Path::new("missing.rs")),
            SelectedPathAbsence::Absent,
        );
        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            std::fs::write(outside.path().join("secret.rs"), b"fn secret() {}\n").unwrap();
            std::os::unix::fs::symlink(outside.path().join("secret.rs"), root.join("escape.rs"))
                .unwrap();
            assert_eq!(
                image.probe_selected_path_absence(Path::new("escape.rs")),
                SelectedPathAbsence::Unavailable,
                "the live owner's refusal is carried, never read as absence"
            );
        }
    }

    #[test]
    #[hardwon("#14723: an old PathAbsent receipt replayed after a disk refusal")]
    fn multi_root_project_routes_through_the_owning_child() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("a")).unwrap();
        std::fs::create_dir(temp.path().join("b")).unwrap();
        let root_a = temp.path().join("a").canonicalize().unwrap();
        let root_b = temp.path().join("b").canonicalize().unwrap();
        std::fs::write(root_b.join("kept.rs"), b"fn kept() {}\n").unwrap();

        let project = MultiRootProject::new([root_a.clone(), root_b.clone()]).unwrap();
        assert_eq!(
            project.probe_selected_path_absence(Path::new("b/kept.rs")),
            SelectedPathAbsence::Present,
        );
        assert_eq!(
            project.probe_selected_path_absence(Path::new("a/missing.rs")),
            SelectedPathAbsence::Absent,
        );
        assert_eq!(
            project.probe_selected_path_absence(Path::new("nowhere/x.rs")),
            SelectedPathAbsence::Unknown,
            "a path under no child root is never proven absent"
        );
    }

    #[test]
    #[hardwon("#14723: an old PathAbsent receipt replayed after a disk refusal")]
    fn unproved_views_fail_closed_to_unknown() {
        // The trait default: a project that cannot prove anything about the
        // path answers Unknown, never Absent.
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        struct Bare(TestProject);
        impl Project for Bare {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(rel_path)
            }
        }
        std::fs::write(root.join("present.rs"), b"fn present() {}\n").unwrap();
        let project = Bare(TestProject::new(&root, Language::Rust));
        assert_eq!(
            project.probe_selected_path_absence(Path::new("present.rs")),
            SelectedPathAbsence::Unknown,
        );
        assert_eq!(
            project.probe_selected_path_absence(Path::new("missing.rs")),
            SelectedPathAbsence::Unknown,
        );
    }
    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18352: empty configuration proofs require listings to account for skipped entries"
    )]
    fn filesystem_configuration_listing_accounts_for_skipped_entries() {
        use std::os::unix::ffi::OsStringExt;
        use std::os::unix::fs::{PermissionsExt, symlink};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir(root.join("directory")).unwrap();
        std::fs::write(root.join("directory/config.json"), b"{}").unwrap();
        std::fs::write(root.join("file.json"), b"{}").unwrap();
        symlink("file.json", root.join("file-link.json")).unwrap();
        symlink("directory", root.join("dir-link")).unwrap();
        symlink("absent.json", root.join("dangling.json")).unwrap();
        let non_utf = PathBuf::from(std::ffi::OsString::from_vec(b"bad\xff.json".to_vec()));
        let non_utf_created = match std::fs::write(root.join(&non_utf), b"{}") {
            Ok(()) => true,
            // APFS refuses non-UTF-8 names with EILSEQ (#10379). The rest of
            // the listing contract still holds there.
            Err(error) if error.raw_os_error() == Some(libc::EILSEQ) => false,
            Err(error) => panic!("non-UTF-8 name: {error:?}"),
        };
        std::fs::create_dir(root.join("unreadable")).unwrap();
        std::fs::write(root.join("unreadable/inside.json"), b"{}").unwrap();
        let check = || {
            let project = match FilesystemProject::new(root.to_path_buf()) {
                Ok(project) => project,
                Err(error) => {
                    // An unreadable directory makes construction refuse
                    // rather than publish a listing that could certify an
                    // empty configuration scope. The partial listing still
                    // names the files the walk reached, so callers cannot
                    // mistake the failure for an empty workspace.
                    let files = PartialWorkspaceListing::files_of(&error)
                        .unwrap_or_else(|| panic!("unexpected project error: {error:?}"));
                    for path in ["directory/config.json", "file.json"] {
                        assert!(
                            files.iter().any(|file| file.rel_path() == Path::new(path)),
                            "{path}: {error:?}"
                        );
                    }
                    assert!(error.to_string().contains("unreadable"), "{error:?}");
                    return;
                }
            };
            assert!(project.configuration_listing_omissions_complete());
            let (files, omissions, _) = project.all_files_with_omissions().unwrap().into_parts();
            let accounted = |path: &Path| {
                files.iter().any(|file| file.rel_path() == path)
                    || omissions.iter().any(|omission| omission.path == path)
            };
            let mut skipped = vec![
                Path::new("file-link.json"),
                Path::new("dir-link"),
                Path::new("dangling.json"),
            ];
            if non_utf_created {
                skipped.push(non_utf.as_path());
            }
            for path in skipped {
                assert!(
                    accounted(path),
                    "unaccounted {path:?}; files={files:?}, omissions={omissions:?}"
                );
            }
            assert!(omissions.iter().any(|o| o.path == Path::new("dir-link")
                && o.reason == WorkspaceFileOmissionReason::SymlinkToDirectory));
            assert!(
                omissions
                    .iter()
                    .any(|o| o.path == Path::new("dangling.json")
                        && o.reason == WorkspaceFileOmissionReason::DanglingSymlink)
            );
            if std::fs::read_dir(root.join("unreadable")).is_err() {
                assert!(omissions.iter().any(|o| o.path == Path::new("unreadable") || o.path.as_os_str().is_empty()), "{omissions:?}");
            }
        };
        std::fs::set_permissions(
            root.join("unreadable"),
            std::fs::Permissions::from_mode(0o0),
        )
        .unwrap();
        check();
        std::fs::set_permissions(
            root.join("unreadable"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let status = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(root)
            .status()
            .unwrap();
        assert!(status.success());
        let status = std::process::Command::new("git")
            .args([
                "add",
                "file.json",
                "file-link.json",
                "directory",
                "dir-link",
                "dangling.json",
                "unreadable",
            ])
            .current_dir(root)
            .status()
            .unwrap();
        assert!(status.success());
        check();
    }
}

/// #19773 PR 2: the ignore-inputs witness each immutable listing value carries.
#[cfg(test)]
mod ignore_witness_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    fn fixture() -> (tempfile::TempDir, IgnoreTestEnvironment, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let root = temp.path().join("repo");
        git2::Repository::init(&root).unwrap();
        // Product roots are normalized. On Windows `canonicalize` returns a
        // verbatim `\\?\C:\` spelling, while the listing witness binds the
        // requested root spelling and the fresh cache walk normalizes it.
        let root = root.canonicalize().unwrap().normalize();
        std::fs::write(root.join("a.rs"), "fn a() {}\n").unwrap();
        std::fs::write(root.join(".gitignore"), "hidden.rs\n").unwrap();
        age_ignore_test_inputs(&root);
        (temp, env, root)
    }

    fn future(path: &Path) {
        open_for_timestamp(path)
            .set_modified(SystemTime::now() + std::time::Duration::from_secs(3600))
            .unwrap();
    }

    fn fresh_witness(root: &Path) -> Option<[u8; 32]> {
        WorkspaceFileListingCache::new(root.to_path_buf())
            .listing_with_ignore_observation()
            .unwrap()
            .listing
            .witness()
    }

    #[test]
    #[hardwon(
        "#19773: a revalidated listing kept or gained a witness its outer handle was not built with"
    )]
    fn revalidation_with_a_changed_or_dropped_witness_gets_a_new_outer_handle() {
        let (_t, _e, root) = fixture();
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let first = cache.listing_with_ignore_observation().unwrap();
        let w1 = first
            .listing
            .witness()
            .expect("a confirmed receipt certifies");
        // An unreported edit that changes no membership: the equal-content
        // revalidation path.
        std::fs::write(root.join(".gitignore"), "hidden.rs\n# unrelated\n").unwrap();
        age_ignore_test_inputs(&root);
        cache.revalidate_symlink_omissions(&BTreeSet::new());
        let second = cache.listing_with_ignore_observation().unwrap();
        assert_eq!(second.listing, first.listing, "membership is equal");
        assert!(!second.listing.ptr_eq(&first.listing));
        assert!(Arc::ptr_eq(second.listing.files(), first.listing.files()));
        let w2 = second.listing.witness().expect("confirmed again");
        assert_ne!(w1, w2);
        assert_eq!(
            first.listing.witness(),
            Some(w1),
            "the old handle never changes"
        );
        assert!(!first.listing.same_ignore_witness(&second.listing));
        assert!(
            cache
                .current_observed()
                .unwrap()
                .listing
                .ptr_eq(&second.listing),
            "the owner recognizes only its current handle"
        );
        // The receipt becomes racy: the witness is dropped, again on a new handle.
        std::fs::write(root.join(".gitignore"), "hidden.rs\n# racy\n").unwrap();
        future(&root.join(".gitignore"));
        cache.revalidate_symlink_omissions(&BTreeSet::new());
        let third = cache.listing_with_ignore_observation().unwrap();
        assert_eq!(third.listing, second.listing);
        assert!(!third.listing.ptr_eq(&second.listing));
        assert_eq!(third.listing.witness(), None);
        assert!(!matches!(
            third.ignore_observation,
            RetainedIgnoreObservation::Ok
        ));
        assert_eq!(second.listing.witness(), Some(w2));
    }

    #[test]
    fn revalidation_keeps_the_handle_only_for_an_equal_present_or_absent_witness() {
        let (_t, _e, root) = fixture();
        let cache = WorkspaceFileListingCache::new(root.clone());
        let current = cache.listing_with_ignore_observation().unwrap().listing;
        let aliases = (**current.aliases()).clone();
        let witness = current.witness();
        assert!(witness.is_some());
        assert!(revalidated_listing(&current, aliases.clone(), false, witness).ptr_eq(&current));
        let changed = revalidated_listing(&current, aliases.clone(), false, Some([7; 32]));
        assert!(!changed.ptr_eq(&current));
        assert_eq!(changed.witness(), Some([7; 32]));
        assert!(Arc::ptr_eq(changed.files(), current.files()));
        let dropped = revalidated_listing(&current, aliases.clone(), false, None);
        assert!(!dropped.ptr_eq(&current));
        assert_eq!(dropped.witness(), None);
        // Absent before and after is not a change.
        assert!(revalidated_listing(&dropped, aliases.clone(), false, None).ptr_eq(&dropped));
        // Absent before and present now is a change: the old handle cannot gain it.
        let gained = revalidated_listing(&dropped, aliases, false, witness);
        assert!(!gained.ptr_eq(&dropped));
        assert_eq!(dropped.witness(), None);
        assert_eq!(gained.witness(), witness);
    }

    #[test]
    #[hardwon(
        "#19773: a fresh walk of unchanged inputs must reproduce the witness; edits to ignore inputs must change it"
    )]
    fn witness_is_stable_for_unchanged_inputs_and_follows_every_input_class() {
        let (_t, _e, root) = fixture();
        let base = fresh_witness(&root).expect("certified");
        assert_eq!(fresh_witness(&root), Some(base));
        // A tracked-source edit is not an ignore input.
        std::fs::write(root.join("a.rs"), "fn a() { let _ = 1; }\n").unwrap();
        assert_eq!(fresh_witness(&root), Some(base));
        // The root .gitignore.
        std::fs::write(root.join(".gitignore"), "hidden.rs\nmore.rs\n").unwrap();
        age_ignore_test_inputs(&root);
        let gitignore = fresh_witness(&root).expect("certified");
        assert_ne!(gitignore, base);
        // Repository exclude rules.
        std::fs::write(root.join(".git/info/exclude"), "excluded.rs\n").unwrap();
        age_ignore_test_inputs(&root);
        let exclude = fresh_witness(&root).expect("certified");
        assert_ne!(exclude, gitignore);
        // Index membership, but not its stat state.
        let repo = git2::Repository::open(&root).unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("a.rs")).unwrap();
        index.write().unwrap();
        age_ignore_test_inputs(&root);
        let staged = fresh_witness(&root).expect("certified");
        assert_ne!(staged, exclude);
        // A tracked edit changes neither the index membership nor any input.
        std::fs::write(root.join("a.rs"), "fn a() { let _ = 2; }\n").unwrap();
        assert_eq!(
            fresh_witness(&root),
            Some(staged),
            "a tracked edit keeps the index digest"
        );
    }

    #[test]
    #[hardwon(
        "#19773: Git environment overrides must change the witness or leave it absent, never be skipped"
    )]
    fn git_environment_overrides_change_or_remove_the_witness() {
        let (_t, _e, root) = fixture();
        let base = fresh_witness(&root).expect("certified");
        let set = |name: &str, value: &std::ffi::OsStr| unsafe { std::env::set_var(name, value) };
        let unset = |name: &str| unsafe { std::env::remove_var(name) };
        let original = std::env::var_os("GIT_CONFIG_GLOBAL").unwrap();
        // Hashed variables: the witness stays present and moves.
        for (name, value) in [
            ("GIT_EXEC_PATH", root.join("exec").into_os_string()),
            ("AN_UNRELATED_VARIABLE", "1".into()),
            ("GIT_NOGLOB_PATHSPECS", "1".into()),
            ("GIT_GLOB_PATHSPECS", "1".into()),
            ("GIT_LITERAL_PATHSPECS", "1".into()),
            ("GIT_ICASE_PATHSPECS", "1".into()),
            ("GIT_DISCOVERY_ACROSS_FILESYSTEM", "1".into()),
            ("GIT_CEILING_DIRECTORIES", root.parent().unwrap().into()),
            ("GIT_CONFIG", root.join("alternate-config").into_os_string()),
            (
                "GIT_CONFIG_GLOBAL",
                root.join("other-global").into_os_string(),
            ),
            ("HOMEDRIVE", "C:".into()),
            ("HOMEPATH", "\\home".into()),
        ] {
            let before = std::env::var_os(name);
            set(name, &value);
            let moved = fresh_witness(&root);
            match before {
                Some(before) => set(name, &before),
                None => unset(name),
            }
            let moved = moved.unwrap_or_else(|| panic!("{name} left no witness"));
            assert_ne!(moved, base, "{name} did not change the witness");
            assert_eq!(fresh_witness(&root), Some(base), "{name} was not restored");
        }
        assert_eq!(std::env::var_os("GIT_CONFIG_GLOBAL").unwrap(), original);
        // Configuration injected from unwatched sources cannot be certified:
        // fail closed, while the retained observation stays usable.
        for (name, value) in [
            ("GIT_CONFIG_COUNT", "0"),
            ("GIT_CONFIG_PARAMETERS", "'core.abbrev=9'"),
        ] {
            set(name, std::ffi::OsStr::new(value));
            let observed = WorkspaceFileListingCache::new(root.clone())
                .listing_with_ignore_observation()
                .unwrap();
            unset(name);
            assert_eq!(observed.listing.witness(), None, "{name}");
            assert!(
                matches!(observed.ignore_observation, RetainedIgnoreObservation::Ok),
                "{name}"
            );
        }
        assert_eq!(fresh_witness(&root), Some(base));
        // A redirected index leaves the receipt itself unavailable.
        set("GIT_INDEX_FILE", root.join(".git/index").as_os_str());
        let index = fresh_witness(&root);
        unset("GIT_INDEX_FILE");
        assert_eq!(index, None);
    }

    #[test]
    #[hardwon(
        "#19773: a receipt captured with GIT_CONFIG_COUNT=0 stayed valid after the environment injected core.excludesFile"
    )]
    fn injected_configuration_pairs_refuse_receipt_reuse() {
        let (_t, _e, root) = fixture();
        let excludes = _t.path().join("injected-excludes");
        std::fs::write(&excludes, "a.rs\n").unwrap();
        unsafe { std::env::set_var("GIT_CONFIG_COUNT", "0") };
        let listing = collect_workspace_files_with_omissions(&root);
        let receipt = listing.unwrap().ignore_inputs.expect("captured receipt");
        assert!(receipt.valid().unwrap(), "the unchanged environment");
        unsafe {
            std::env::set_var("GIT_CONFIG_COUNT", "1");
            std::env::set_var("GIT_CONFIG_KEY_0", "core.excludesFile");
            std::env::set_var("GIT_CONFIG_VALUE_0", &excludes);
        }
        let injected = receipt.valid();
        unsafe {
            std::env::remove_var("GIT_CONFIG_COUNT");
            std::env::remove_var("GIT_CONFIG_KEY_0");
            std::env::remove_var("GIT_CONFIG_VALUE_0");
        }
        assert!(
            !injected.unwrap(),
            "the injection selects an unsampled file"
        );
    }

    #[test]
    #[hardwon(
        "#19773: a Git environment variable with a non-UTF-8 value was skipped by the witness"
    )]
    #[cfg(unix)]
    fn non_utf8_environment_values_change_the_witness() {
        use std::os::unix::ffi::OsStrExt;
        let (_t, _e, root) = fixture();
        let base = fresh_witness(&root).expect("certified");
        let value = std::ffi::OsStr::from_bytes(b"\xff\xfe-alternate");
        unsafe { std::env::set_var("GIT_CEILING_DIRECTORIES", value) };
        let moved = fresh_witness(&root);
        unsafe { std::env::remove_var("GIT_CEILING_DIRECTORIES") };
        assert!(moved.is_some_and(|moved| moved != base));
    }

    #[test]
    #[hardwon("#19773: confirmation overlooked Git index membership changes")]
    fn confirmation_rejects_an_index_membership_change() {
        let (_t, _e, root) = fixture();
        let repo = git2::Repository::open(&root).unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("a.rs")).unwrap();
        index.write().unwrap();
        age_ignore_test_inputs(&root);
        let changed_root = root.clone();
        FORCE_LISTING_CONFIRMATION.with(|force| force.set(true));
        BEFORE_LISTING_CONFIRMATION.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                let result =
                    ignore_inputs::git(&changed_root, &["update-index", "--skip-worktree", "a.rs"])
                        .unwrap();
                assert!(result.status.success());
                age_ignore_test_inputs(&changed_root);
            }));
        });
        let listing = collect_workspace_files_with_omissions(&root).unwrap();
        let error = listing.ignore_inputs.as_ref().unwrap_err();
        assert!(
            error.to_string().contains("changed during confirmation"),
            "{error}"
        );
        assert_eq!(listing.witness(), None);
    }

    #[test]
    #[hardwon("#19773: confirmation overlooked Git environment changes")]
    fn confirmation_rejects_an_environment_change() {
        let (_t, _e, root) = fixture();
        FORCE_LISTING_CONFIRMATION.with(|force| force.set(true));
        BEFORE_LISTING_CONFIRMATION.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(|| unsafe {
                std::env::set_var("GIT_CONFIG_PARAMETERS", "'core.abbrev=9'");
            }));
        });
        let listing = collect_workspace_files_with_omissions(&root);
        unsafe { std::env::remove_var("GIT_CONFIG_PARAMETERS") };
        let error = listing.unwrap().ignore_inputs.unwrap_err();
        assert!(
            error.to_string().contains("changed during confirmation"),
            "{error}"
        );
    }

    #[test]
    #[hardwon(
        "#19773: confirmation compared witnesses, so GIT_CONFIG_COUNT left every listing unconfirmed"
    )]
    fn confirmation_under_an_ineligible_environment_still_confirms_identical_inputs() {
        let (_t, _e, root) = fixture();
        unsafe { std::env::set_var("GIT_CONFIG_COUNT", "0") };
        FORCE_LISTING_CONFIRMATION.with(|force| force.set(true));
        let listing = collect_workspace_files_with_omissions(&root);
        unsafe { std::env::remove_var("GIT_CONFIG_COUNT") };
        let listing = listing.unwrap();
        assert!(
            listing.ignore_inputs.is_ok(),
            "both passes saw identical inputs: {:?}",
            listing.ignore_inputs.as_ref().err()
        );
        assert!(listing.identity_digest().is_some());
        assert_eq!(
            listing.witness(),
            None,
            "injected configuration never certifies"
        );
    }

    #[test]
    fn confirmation_of_unchanged_inputs_keeps_the_witness() {
        let (_t, _e, root) = fixture();
        FORCE_LISTING_CONFIRMATION.with(|force| force.set(true));
        let listing = collect_workspace_files_with_omissions(&root).unwrap();
        assert!(listing.ignore_inputs.is_ok());
        assert_eq!(listing.witness(), fresh_witness(&root));
        assert!(listing.witness().is_some());
    }

    #[test]
    #[hardwon("#19773: a partially certified multi-root listing must carry no witness")]
    fn multi_root_witness_requires_every_child_to_certify() {
        let temp = tempfile::tempdir().unwrap();
        let _env = IgnoreTestEnvironment::new(&temp.path().join("home"));
        let make = |name: &str| {
            let root = temp.path().join(name);
            std::fs::create_dir_all(&root).unwrap();
            std::fs::write(root.join("source.rs"), "fn f() {}\n").unwrap();
            root.canonicalize().unwrap()
        };
        let project = MultiRootProject::new([make("first"), make("second")]).unwrap();
        // Held children never certify, so the whole listing is uncertified.
        assert_eq!(
            project
                .all_files_with_ignore_observation()
                .unwrap()
                .listing
                .witness(),
            None
        );
        let child = |witness: Option<[u8; 32]>| {
            SharedWorkspaceFileListing::from_parts_witnessed(
                Arc::default(),
                Arc::default(),
                Arc::default(),
                witness,
            )
        };
        let combined = project
            .combined_witness(&[child(Some([1; 32])), child(Some([2; 32]))])
            .expect("every child certifies");
        assert_eq!(
            project.combined_witness(&[child(Some([1; 32])), child(Some([2; 32]))]),
            Some(combined)
        );
        // Either child's witness moving moves the combined one.
        assert_ne!(
            project.combined_witness(&[child(Some([1; 32])), child(Some([3; 32]))]),
            Some(combined)
        );
        assert_ne!(
            project.combined_witness(&[child(Some([3; 32])), child(Some([2; 32]))]),
            Some(combined)
        );
        // Swapping the children's witnesses binds each to its own root.
        assert_ne!(
            project.combined_witness(&[child(Some([2; 32])), child(Some([1; 32]))]),
            Some(combined)
        );
        // One uncertified child leaves the whole uncertified, in either position.
        assert_eq!(
            project.combined_witness(&[child(Some([1; 32])), child(None)]),
            None
        );
        assert_eq!(
            project.combined_witness(&[child(None), child(Some([2; 32]))]),
            None
        );
        assert_eq!(project.combined_witness(&[child(None), child(None)]), None);
    }

    #[test]
    #[hardwon(
        "#19773: point updates must keep the listing's ignore witness while the receipt is unchanged"
    )]
    fn point_updates_keep_the_witness_of_an_unchanged_receipt() {
        let (_t, _e, root) = fixture();
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let base = cache.listing_with_ignore_observation().unwrap();
        let base_witness = base.listing.witness().expect("certified");
        let calls = ignore_inputs::WITNESS_CALLS.with(|calls| calls.get());
        let mut previous = base.listing.clone();
        for name in ["c.rs", "d.rs"] {
            let file = ProjectFile::new(&root, name);
            std::fs::write(file.abs_path(), "fn c() {}\n").unwrap();
            assert!(cache.update_path(&file, true));
            let after = cache
                .cached
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .listing
                .clone();
            assert!(!after.ptr_eq(&previous));
            assert!(after.files().contains(&file));
            assert_eq!(after.witness(), Some(base_witness));
            previous = after;
        }
        assert_eq!(
            ignore_inputs::WITNESS_CALLS.with(|calls| calls.get()),
            calls
        );
        assert_eq!(base.listing.witness(), Some(base_witness));
        unsafe { std::env::set_var("GIT_CONFIG_COUNT", "0") };
        let file = ProjectFile::new(&root, "e.rs");
        std::fs::write(file.abs_path(), "fn e() {}\n").unwrap();
        assert!(cache.update_path(&file, true));
        assert_eq!(
            cache
                .cached
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .listing
                .witness(),
            None
        );
        unsafe { std::env::remove_var("GIT_CONFIG_COUNT") };
        assert_eq!(
            ignore_inputs::WITNESS_CALLS.with(|calls| calls.get()),
            calls
        );
    }

    #[test]
    #[hardwon(
        "#19773: request binding must not trust a witness the request's own listing did not earn, and must not refuse the owner's handle"
    )]
    fn request_binding_keeps_the_owner_handle_and_distrusts_a_missing_witness() {
        use super::super::carried_context::push_request_state;
        let (_t, _e, root) = fixture();
        // The seed is certified at construction.
        let project = FilesystemProject::new(&root).unwrap();
        // Rewrite the rule file with the same rules but a stat identity the
        // receipt did not see, and keep it racy: this request's private walk
        // cannot certify, yet it reads the same rules and members.
        std::fs::write(root.join(".gitignore"), "hidden.rs\n").unwrap();
        future(&root.join(".gitignore"));
        let _request = push_request_state(Some(Arc::new(())));
        assert!(!project.is_bifrostignored(Path::new("a.rs")).unwrap());
        let held = request_held_listing_for(&project).expect("a private walk is held");
        assert_eq!(held.listing.witness(), None);
        let bound =
            sharing_workspace_listing(|| project.all_files_with_ignore_observation()).unwrap();
        assert!(bound.listing.witness().is_some(), "the owner's own witness");
        assert!(
            !matches!(bound.ignore_observation, RetainedIgnoreObservation::Ok),
            "this request's earlier reads did not earn the witness"
        );
        // The owner still recognizes the handle the request returned.
        let rebound = project.bind_listing(&bound.listing).expect("owner handle");
        assert!(rebound.listing.ptr_eq(&bound.listing));
    }

    #[test]
    #[hardwon(
        "#19773: a private refresh attached its newly confirmed evidence to the published snapshot's old listing"
    )]
    fn private_refresh_never_gives_the_snapshots_old_handle_a_witness() {
        use super::super::carried_context::push_request_state;
        let (_t, _e, root) = fixture();
        // Fresh rules leave the seed's receipt racy: no witness.
        std::fs::write(root.join(".bifrostignore"), "nothing.rs\n").unwrap();
        let project = FilesystemProject::new(&root).unwrap();
        let seed = project.all_files_with_omissions().unwrap();
        assert_eq!(seed.witness(), None);
        std::thread::sleep(RACY_WINDOW + std::time::Duration::from_millis(150));
        let private = {
            let _request = push_request_state(Some(Arc::new(())));
            project.all_files_with_ignore_observation().unwrap()
        };
        // The private walk confirmed the same inputs and certifies its OWN value.
        assert!(matches!(
            private.ignore_observation,
            RetainedIgnoreObservation::Ok
        ));
        assert!(private.listing.witness().is_some());
        assert!(!private.listing.ptr_eq(&seed));
        // The refreshed receipt is not attached to the snapshot's old handle.
        assert_eq!(seed.witness(), None);
        let bound = project.bind_listing(&seed).expect("the owner's handle");
        assert!(bound.listing.ptr_eq(&seed));
        assert_eq!(bound.listing.witness(), None);
        // The private handle is not the owner's.
        assert!(project.bind_listing(&private.listing).is_err());
    }

    fn request_held_listing_for(
        project: &FilesystemProject,
    ) -> Option<ObservedWorkspaceFileListing> {
        let generation = project.bifrost_ignore.lock().unwrap().generation;
        super::super::carried_context::request_held_listing((project.view_id, generation))
    }
}
