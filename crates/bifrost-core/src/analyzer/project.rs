pub(crate) mod ignore_inputs;
use super::project_reads::{
    ProjectReadReceipt, ProjectReadSlot, ReadCapability, listing_read, publish_directory,
    publish_file_set, publish_git_ignore_presence_only, publish_ignore_rules, publish_receipt,
};
use crate::analyzer::common::{language_for_file, workspace_language_for_file};
use crate::analyzer::{Language, ProjectFile};
use crate::gitblob;
use crate::path_normalization::NormalizePath;
use crate::util::throttled_log::ThrottledLog;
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
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime};

/// Default upper bound (8 MiB) on the size of a single in-memory overlay.
/// Picked to cover all hand-written source comfortably while bounding the
/// blast radius of an editor that opens a multi-MB minified bundle or vendor
/// blob — tree-sitter still parses such files, but holding many of them in
/// memory simultaneously across an LSP session quickly becomes expensive.
/// `OverlayProject::set` rejects content above this cap (and logs once per
/// path per `OVERLAY_REJECTION_LOG_THROTTLE`); reads fall through to disk
/// instead.
pub const DEFAULT_MAX_OVERLAY_BYTES: usize = 8 * 1024 * 1024;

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
        let mut hash =
            crate::analyzer::canonical_hash::CanonicalHasher::new(b"revision-image-view:v2");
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

/// Minimum interval between stderr lines reporting an oversized overlay for
/// the same path. didChange fires per-keystroke, so an editor parked on a
/// >8 MB file would otherwise spam thousands of identical log lines.
const OVERLAY_REJECTION_LOG_THROTTLE: Duration = Duration::from_secs(60);

/// Soft cap on the throttle map's entry count. The map only grows on
/// rejections, which are rare in practice — this exists to bound the
/// pathological case (a client sending many unique oversized URIs over a
/// session) so the cap-the-memory module isn't itself unbounded. When the
/// limit is exceeded, stale entries past the throttle window are pruned;
/// if that doesn't reclaim enough, the rest are dropped wholesale (worst
/// case: a few paths emit one redundant log line each).
const OVERLAY_REJECTION_LOG_MAX_ENTRIES: usize = 256;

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

/// Git ignores a byte-order mark at the start of an ignore file, and so does
/// the `ignore` crate's own file reader. Rules fed line by line must too.
const UTF8_BOM: &str = "\u{feff}";

/// Candidate directories are shared by compilation and retained-matcher reuse.
fn ignore_rule_directories(root: &Path, files: &BTreeSet<ProjectFile>) -> HashSet<PathBuf> {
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
    /// the only source of rule bytes: nothing here reads the filesystem.
    pub fn build_with(
        root: &Path,
        files: &BTreeSet<ProjectFile>,
        mut read_ignore_file: impl FnMut(&Path) -> io::Result<Option<String>>,
    ) -> io::Result<Self> {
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
        Self::build_with(root, files, |path| {
            let rel = path
                .strip_prefix(root)
                .expect("ignore-file candidates lie beneath the root");
            match super::project_reads::workspace_path_kind(root, rel) {
                super::project_reads::WorkspacePathKind::File => {}
                // A candidate whose own directory leaves the workspace names
                // no workspace directory, so it holds no rules. One that
                // escapes from a contained directory is read, and refused.
                super::project_reads::WorkspacePathKind::Refused
                    if super::project_reads::workspace_path_kind(
                        root,
                        rel.parent().expect("an ignore file has a parent"),
                    ) != super::project_reads::WorkspacePathKind::Refused => {}
                _ => return Ok(None),
            }
            #[cfg(any(test, feature = "test-support"))]
            super::project_reads::count_project_io(super::project_reads::ProjectIo::Rule);
            let bytes = crate::contained_read::read(root, rel)?;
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
        let paths = files
            .iter()
            .map(|file| {
                (
                    crate::path_utils::rel_path_string(file),
                    self.is_ignored(file),
                    false,
                )
            })
            .collect::<Vec<_>>();
        let selected = files
            .iter()
            .filter(|file| {
                Language::ANALYZABLE.contains(&file.language()) && !self.is_ignored(file)
            })
            .map(|file| (crate::path_utils::rel_path_string(file), false))
            .collect::<Vec<_>>();
        super::project_reads::file_set_receipt_from_entries(
            paths,
            selected,
            Vec::new(),
            self.rules_digest,
        )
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

        Self::last_match_is_ignored(&active, &file.abs_path(), false)
    }

    /// Whether `rel_path` is ignored beneath this matcher's workspace root.
    pub fn is_ignored_path(&self, rel_path: &Path) -> bool {
        self.is_ignored(&ProjectFile::new(self.root.clone(), rel_path.to_path_buf()))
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

/// Opaque, process-local revision assigned whenever an overlay is accepted.
///
/// Revisions are monotonic across live [`OverlayProject`] snapshots. Source
/// consumers use them only as identity tokens; source content remains the
/// authoritative semantic revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OverlayRevision(u64);

impl OverlayRevision {
    /// Construct a token from a producer-owned monotonic counter.
    ///
    /// Project implementations, rather than consumers, assign these values.
    pub const fn from_monotonic_counter(value: u64) -> Self {
        assert!(value != 0, "overlay revisions start at one");
        Self(value)
    }

    pub const fn get(self) -> u64 {
        self.0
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

/// Evaluate `.gitignore` rules (workspace/repo hierarchy, `.git/info/exclude`,
/// and global gitignore) for a possibly absent `rel_path` and all of its
/// ancestor directories. Returns `Ok(true)` if ignored, `Ok(false)` if not
/// ignored, or `Err(())` if any ignore rule file could not be read/parsed.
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
            for (index, line) in rules.lines().enumerate() {
                let line = if index == 0 {
                    line.trim_start_matches(UTF8_BOM)
                } else {
                    line
                };
                if !line.starts_with('#')
                    && (line.contains(['{', '}'])
                        || line.contains("[:")
                        || line.contains("[.")
                        || line.contains("[="))
                {
                    return Err(());
                }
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
        use std::io::Read as _;
        let mut file = match crate::content_digest::open_regular_file(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(()),
        };
        let mut rules = String::new();
        file.read_to_string(&mut rules).map_err(|_| ())?;
        Ok(Some(rules))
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
    let default_global = ignore::gitignore::gitconfig_excludes_path();
    let distinct_configured = configured_excludes
        .as_deref()
        .filter(|path| default_global.as_deref() != Some(*path));
    for external_path in [default_global.as_deref(), distinct_configured]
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
        let rules = String::from_utf8(checkout.read(rel).map_err(|_| ())?).map_err(|_| ())?;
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
    Overlay(OverlayRevision),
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

    pub fn overlay(source: impl Into<Arc<str>>, revision: OverlayRevision) -> Self {
        let source = source.into();
        Self {
            oid: Oid::hash_object(ObjectType::Blob, source.as_bytes())
                .expect("hashing project overlay text"),
            source,
            origin: ProjectSourceOrigin::Overlay(revision),
        }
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
    fn merge(self, observation: Self) -> Self {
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
    pub selection: CapturedWorkspaceSelection,
}

impl ObservedWorkspaceFileListing {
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
        let selection_files = if additional_files.is_subset(&listing.0) {
            Arc::clone(&listing.0)
        } else {
            Arc::new(listing.0.union(additional_files).cloned().collect())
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
    Overlay {
        delegate: Box<CapturedWorkspaceSelection>,
        overlays: BTreeSet<ProjectFile>,
    },
    Observed {
        root: PathBuf,
        files: Arc<BTreeSet<ProjectFile>>,
        observation: Result<IgnoreObservation, IgnoreObservationError>,
    },
}

enum CapturedSelectionHint {
    Selected,
    IgnoredByRules,
    Other,
}

impl CapturedWorkspaceSelection {
    /// Cheap captured facts used only to avoid an overlay's disk probe.
    /// Custom exclusions and failures stay Other, leaving admission to the
    /// single probe and existing selection without failing the inventory.
    fn selection_hint(&self, file: &ProjectFile) -> CapturedSelectionHint {
        use CapturedSelectionHint::{IgnoredByRules, Other, Selected};

        let source = file.language() != Language::None;
        match self {
            Self::Matcher {
                matcher: Ok(matcher),
                ..
            } => {
                if matcher.is_ignored(file) {
                    IgnoredByRules
                } else if source {
                    Selected
                } else {
                    Other
                }
            }
            Self::Matcher {
                matcher: Err(_), ..
            } => Other,
            Self::Unignored(_) => {
                if source {
                    Selected
                } else {
                    Other
                }
            }
            // Explicit sources override a known rule exclusion. Unknown
            // classification still takes the conservative single probe.
            Self::ExplicitSources(delegate) => match delegate.selection_hint(file) {
                Selected | IgnoredByRules if source => Selected,
                _ => Other,
            },
            Self::Observed {
                files,
                observation: Ok(observation),
                ..
            } if files.contains(file) && observation.selected.contains(file) => Selected,
            // Positional ignore decisions and subtree projection would need
            // a workspace scan. Preserve the original selection instead.
            Self::Observed { .. } | Self::Overlay { .. } | Self::Roots { .. } => Other,
        }
    }

    /// Whether this selection's listing is Git-backed (see
    /// [`CapturedWorkspaceSelection::Matcher`]). Every other shape (a walk,
    /// explicit sources, overlays, multiple roots) is not.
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
            Self::Overlay { delegate, .. } => delegate.rules_evidence(),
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

            Self::Overlay { delegate, overlays } => {
                let mut observation = delegate.into_observation(files)?;
                for (file, ignored) in files.iter().zip(&observation.ignored) {
                    if !ignored && file.language() != Language::None && overlays.contains(file) {
                        observation.selected.insert(file.clone());
                    }
                }
                Ok(observation)
            }
            Self::Roots { root, children } => {
                let mut selected = BTreeSet::new();
                let mut ignored = BTreeSet::new();
                for (child, selection) in children {
                    let child_files = files
                        .iter()
                        .filter_map(|file| {
                            let absolute = file.abs_path();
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
        .into_observation(&observed.listing.0)
        .map_err(io::Error::from)?;
    super::project_reads::publish_observed_file_set(project, &observed.listing.0, &observation)?;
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
        .0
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
            project,
            &observed.listing.0,
            &observed.selection,
        )?;
    }
    Ok(observation.selected)
}

/// Build inventory available independently of the source-analysis membership.
pub enum ProjectBuildAuthority<'a> {
    Current,
    Full {
        project: &'a FilesystemProject,
        inventory: Option<&'a BTreeSet<ProjectFile>>,
    },
    /// Historical source bytes have no full revision build authority (#12427).
    MissingRevision,
}

pub trait Project: AsProject + Send + Sync {
    fn build_authority(&self) -> ProjectBuildAuthority<'_> {
        ProjectBuildAuthority::Current
    }

    fn project_read_slot(&self) -> Option<&ProjectReadSlot> {
        None
    }
    fn install_read_recorder(&self, _capability: ReadCapability) -> bool {
        false
    }

    /// Adopt the retention budget of the analyzer capturing this project's
    /// membership, for state the project retains on that analyzer's behalf.
    fn adopt_retention_budget(&self, _budget: &crate::retention_budget::RetentionBudget) {}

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
        Ok(ObservedWorkspaceFileListing::from_uncertified_listing(
            self.as_project(),
            self.all_files_with_omissions()?,
            additional_files,
        ))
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

    /// Published module identity for this project's exact selected revision.
    /// Raw projects return None while building the initial file projection.
    fn selected_module_name(&self, _file: &ProjectFile) -> io::Result<Option<String>> {
        Ok(None)
    }

    /// Resolve a published module using the caller's existing store read.
    /// Implementations backed by the analyzer store must reuse this connection.
    fn selected_module_name_with_conn(
        &self,
        _conn: &rusqlite::Connection,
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
        _conn: &rusqlite::Connection,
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

    /// Retained proof only; callers first perform outer-update validation.
    /// Custom selections and overlays without this proof use full observation.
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
        self.all_files_shared().map(|files| {
            (
                files,
                Arc::new(vec![WorkspaceFileOmission {
                    path: PathBuf::new(),
                    reason: WorkspaceFileOmissionReason::Unknown,
                    bounded: None,
                }]),
            )
        })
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

    /// Whether the workspace could hold a directory at `rel_path` (the empty
    /// path meaning the workspace root itself).
    ///
    /// This exists so callers that only need "is this target a container?" can
    /// ask it without materializing the whole workspace file set. The answer is
    /// allowed to be conservative in one direction only: `false` is
    /// authoritative — no workspace file lives beneath `rel_path` — while
    /// `true` merely means a listing is worth computing. Callers must therefore
    /// still treat an empty listing as "not a directory", exactly as they do
    /// when they filter the file set themselves.
    ///
    /// The default answers by scanning `all_files()`, which is the semantics
    /// every caller had before the pre-check existed; filesystem-backed
    /// projects override it with a single `stat` (#1325).
    fn has_directory(&self, rel_path: &Path) -> bool {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.directory(self.as_project(), rel_path));
        let exists = self.all_files().is_ok_and(|files| {
            files.iter().any(|file| {
                file.rel_path()
                    .strip_prefix(rel_path)
                    .is_ok_and(|remainder| remainder.components().next().is_some())
            })
        });
        publish_directory(exists);
        exists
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
        Some(ProjectFile::new(self.root().to_path_buf(), rel_path))
    }

    fn persistence_root(&self) -> Option<&Path> {
        Some(self.root())
    }

    fn is_gitignored(&self, _rel_path: &Path) -> bool {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.git_ignore(self.as_project(), _rel_path));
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

    /// Read the source text of `file`. Default reads from disk and decodes it
    /// with [`decode_source_bytes`].
    /// The LSP server overrides this via `OverlayProject` to serve unsaved
    /// buffer content pushed in by `textDocument/did{Open,Change}`
    /// notifications.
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

    /// Capture source text and its disk/overlay identity in one read.
    ///
    /// The default preserves custom `read_source` implementations and hashes
    /// their supplied UTF-8 text. Disk-backed projects override this to retain
    /// the raw byte identity before decoding. Overlay projects capture their
    /// text and opaque revision under the same read lock.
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

    /// True when an in-memory overlay is shadowing `file`'s disk content.
    /// Analyzer persistence consults this to skip baseline writes for files
    /// whose parsed state was computed against unsaved content — otherwise the
    /// on-disk mtime would not change but the baseline row would be wrong.
    /// The unsaved buffers this project layers over its files, if it layers
    /// any.
    ///
    /// A project with no overlay concept answers `None`, which is the same
    /// statement as an empty set and costs no allocation on the path every
    /// non-editor caller takes. See [`WorkspaceOverlayContent`] for why a
    /// content-keyed cache must ask the project rather than the analyzer's
    /// live path map.
    fn overlay_content(&self) -> Option<Arc<WorkspaceOverlayContent>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.overlays(self.as_project()));
        let answer = None;
        super::project_reads::publish_overlays(&answer);
        answer
    }

    fn has_overlay(&self, file: &ProjectFile) -> bool {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.overlay_membership(self.as_project(), file.rel_path()));
        let answer = false;
        super::project_reads::publish_overlay_membership(answer);
        answer
    }

    /// Pin, in one atomic step, every source overlay this project layers over
    /// its files. The view is immutable: later edits to the project never reach
    /// it, and it answers overlay content only, never disk or a delegate.
    ///
    /// A request calls this while it holds its own entry map, so an
    /// implementation must not publish to the project-read receipt or call back
    /// into a query. A project that advertises no overlay gets an empty view.
    /// One that advertises overlays and cannot pin them fails closed with
    /// `ErrorKind::Unsupported` rather than pin a partial set.
    ///
    /// The view is a captured request input. Its identity and content metadata
    /// name what the request will read; they are never a validation receipt,
    /// certificate or proof that anything was checked.
    fn capture_source_overlays(&self) -> io::Result<Arc<PinnedSourceOverlayView>> {
        // The probe runs in its own suppressed frame: a nested read depth keeps
        // every recorder callback from firing, and the caller's open project-read
        // receipt is saved and restored, so the probe's `publish_overlays` cannot
        // overwrite it.
        match super::project_reads::with_project_read_suppression(true, || self.overlay_content()) {
            Some(content) if !content.entries().is_empty() => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "project layers source overlays but cannot pin them as one immutable view",
            )),
            _ => Ok(PinnedSourceOverlayView::empty()),
        }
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
    ANALYZER_INPUT_EPOCH.load(Ordering::Acquire)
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
    let root = project.root();
    let owned = AnalyzerOwnedPaths::new(root);
    let repo = crate::gitblob::discover(root);
    let membership = repo
        .as_ref()
        .map(crate::gitblob::WorkingTreeMembership::new)
        .transpose()
        .map_err(io::Error::other)?;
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
        if let Some(repo) = &repo
            && entry.file_type().is_some_and(|kind| kind.is_file())
        {
            let workdir = repo
                .workdir()
                .ok_or_else(|| io::Error::other("repository has no working directory"))?;
            let workdir_relative = path.strip_prefix(workdir).map_err(io::Error::other)?;
            if !membership
                .as_ref()
                .expect("repository membership")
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
    resolve_update_paths_with_listing_refresh(project, changed, listing, explicitly_read, || {
        project.all_files_with_omissions()
    })
}

/// Keep the refreshed listing and its own ignore observation together.
pub fn resolve_observed_update_paths_with_refresh(
    project: &dyn Project,
    changed: &BTreeSet<ProjectFile>,
    observed: &mut ObservedWorkspaceFileListing,
    explicitly_read: &dyn Fn(&ProjectFile) -> bool,
) -> io::Result<BTreeSet<ProjectFile>> {
    resolve_update_paths_with_listing_refresh(
        project,
        changed,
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

fn resolve_update_paths_with_listing_refresh(
    project: &dyn Project,
    changed: &BTreeSet<ProjectFile>,
    listing: &mut SharedWorkspaceFileListing,
    explicitly_read: &dyn Fn(&ProjectFile) -> bool,
    mut refresh_listing: impl FnMut() -> io::Result<SharedWorkspaceFileListing>,
) -> io::Result<BTreeSet<ProjectFile>> {
    let (resolved, mut refresh, explicit_inputs) =
        resolve_update_paths_with_explicit_inputs(project, changed, &listing.0, explicitly_read)?;
    // Patch watcher deletions before capture so removed configuration inputs
    // leave cached membership without walking the workspace again.
    let mut patched = false;
    let mut removed = Vec::new();
    for file in &resolved {
        if !listing.0.contains(file) || project.has_overlay(file) {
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
    for file in resolved.iter().filter(|file| {
        !listing.0.contains(*file) && !explicit_inputs.contains(*file) && !project.has_overlay(file)
    }) {
        // A directory deletion or replacement may name only the directory.
        // Its former children are not in `resolved`, so re-list unless the
        // batch already accounts for every child. Omissions have no batch
        // removal and always need enumeration.
        if listing.0.iter().any(|listed| {
            listed.rel_path().starts_with(file.rel_path())
                && !removed_paths.contains(listed.rel_path())
        }) || listing
            .1
            .iter()
            .any(|omission| omission.path.starts_with(file.rel_path()))
        {
            refresh = true;
        }
    }
    for file in resolved.iter().filter(|file| {
        !listing.0.contains(*file) && file.exists() && !explicit_inputs.contains(*file)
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
    if !refresh {
        if patched {
            *listing = refresh_listing()?;
        }
        return Ok(resolved);
    }
    project.invalidate_cached_file_listing();
    *listing = refresh_listing()?;
    Ok(resolve_update_paths_with_explicit_inputs(project, changed, &listing.0, explicitly_read)?.0)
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
        if listed.contains(file) || project.has_overlay(file) || !file.exists() {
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
            let mut matched = false;
            for entry in entries.iter() {
                if listed.contains(entry)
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

fn open_disk_source(file: &ProjectFile) -> io::Result<std::fs::File> {
    use crate::contained_read::NonRegularFile;

    crate::contained_read::open_file(file.root(), file.rel_path()).map_err(|error| {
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
    #[cfg(any(test, feature = "test-support"))]
    super::project_reads::count_project_io(super::project_reads::ProjectIo::Source);
    let mut source = Vec::new();
    let max = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let opened = open_disk_source(file)?;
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

impl Project for TestProject {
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
        if *observed.listing.0 == *listing.0 && *observed.listing.1 == *listing.1 {
            Ok(observed)
        } else {
            Err(stale_listing_error())
        }
    }

    fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
        self.all_files_with_omissions()
            .map(|(files, _)| (*files).clone())
    }

    fn all_files_with_omissions(&self) -> io::Result<SharedWorkspaceFileListing> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        self.listing_count.fetch_add(1, Ordering::Relaxed);
        let listing = collect_workspace_files_with_omissions(&self.root)?;
        publish_file_set(self, &listing.files)?;
        Ok((Arc::new(listing.files), Arc::new(listing.omissions)))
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
        let file = ProjectFile::new(self.root.clone(), rel_path.to_path_buf());
        (super::project_reads::observed_path_kind(file.root(), file.rel_path())
            == super::project_reads::WorkspacePathKind::File)
            .then_some(file)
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
    files: Arc<BTreeSet<ProjectFile>>,
    omissions: Arc<Vec<WorkspaceFileOmission>>,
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
            cached.as_ref().map_or(0, |cached| cached.files.len()) as u64,
            cached.as_ref().map_or(0, |cached| cached.files.len()) as u64,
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
        census.record_arc_allocation(
            Arc::clone(&cached.files),
            family,
            lifetime,
            "workspace_listing_file_set_header",
            std::mem::size_of_val(cached.files.as_ref()) as u64,
            accounting,
        );
        census.record_unknown(
            family,
            lifetime,
            UnknownKind::Coverage,
            "btree_node_capacity_and_shared_project_file_backing_unavailable",
        );
        let omissions = std::mem::size_of_val(cached.omissions.as_ref())
            + cached.omissions.capacity() * std::mem::size_of::<WorkspaceFileOmission>()
            + cached
                .omissions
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
            Arc::clone(&cached.omissions),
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
        self.listing().map(|(files, _)| files)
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
        .then(|| (Arc::clone(&cached.files), Arc::clone(&cached.omissions)))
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
        if !Arc::ptr_eq(&cached.files, &listing.0) || !Arc::ptr_eq(&cached.omissions, &listing.1) {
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
        self.project_reads.cached_inventory(&self.root, || {
            self.listing_with_ignore_observation()
                .map(|observed| observed.listing)
        })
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
            listing: (Arc::clone(&cached.files), Arc::clone(&cached.omissions)),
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
                        Arc::clone(&cached.files),
                        (
                            Arc::clone(&cached.omissions),
                            retained_ignore_observation_of(&cached.matcher, &cached.ignore_inputs),
                            self.captured_selection_of(cached),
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
                let mut listing = match collect_workspace_files_with_omissions(&self.root) {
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
                    && *cached.files == listing.files
                    && *cached.omissions == listing.omissions
                    && let (Ok(old), Some(Ok(new))) = (&cached.matcher, &listing.matcher)
                    && cached
                        .files
                        .iter()
                        .all(|file| old.is_ignored(file) == new.is_ignored(file))
                {
                    // A rule change that leaves every listed decision equal still
                    // replaces the matcher and receipt. The pair's identity is what
                    // binds a caller's old listing, so it must not survive that
                    // replacement: the old handle gets a refusal, not newer rules.
                    let rules_changed = old.rules_digest() != new.rules_digest();
                    if rules_changed {
                        cached.files = Arc::new((*cached.files).clone());
                        cached.omissions = Arc::new((*cached.omissions).clone());
                    }
                    // Equal membership can still switch Git/Walk ownership.
                    // Future point updates must use this capture's mode.
                    cached.enumeration = listing.enumeration;
                    cached.symlinks = Arc::new(listing.symlinks);
                    cached.matcher = listing.matcher.expect("listing captured its matcher");
                    cached.receipt = ignore_matcher_receipt(&cached.matcher, &cached.files);
                    cached.ignore_inputs = listing.ignore_inputs;
                    cached.revalidation_pending = false;
                    publish_receipt(cached.receipt.clone());
                    return Ok((
                        Arc::clone(&cached.files),
                        (
                            Arc::clone(&cached.omissions),
                            retained_ignore_observation_of(&cached.matcher, &cached.ignore_inputs),
                            self.captured_selection_of(cached),
                        ),
                    ));
                }
                self.walk_lineage.fetch_add(1, Ordering::Release);
                let files = Arc::new(listing.files);
                let omissions = Arc::new(listing.omissions);
                let symlinks = Arc::new(listing.symlinks);
                let matcher = listing.matcher.expect("listing captured its matcher");
                let receipt = ignore_matcher_receipt(&matcher, &files);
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
                    files: Arc::clone(&files),
                    omissions: Arc::clone(&omissions),
                    symlinks,
                    matcher,
                    receipt: receipt.clone(),
                    enumeration: listing.enumeration,
                    ignore_inputs: listing.ignore_inputs,
                    input_slot: next_project_view_id(),
                    revalidation_pending: false,
                });
                let selection =
                    self.captured_selection_of(slot.as_ref().expect("published listing"));
                publish_receipt(receipt);
                Ok((files, (omissions, ignore_observation, selection)))
            })
            .map(|(files, (omissions, ignore_observation, selection))| {
                ObservedWorkspaceFileListing {
                    selection,
                    listing: (files, omissions),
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
                    && Arc::ptr_eq(&cached.files, &listing.0)
                    && Arc::ptr_eq(&cached.omissions, &listing.1)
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
            (Arc::clone(&cached.omissions), Arc::clone(&cached.symlinks))
        };
        let changed = symlinks.affected_by(changed).any(|link| {
            #[cfg(any(test, feature = "test-support"))]
            super::project_reads::count_project_io(super::project_reads::ProjectIo::SymlinkRecheck);
            let absolute = self.root.join(&link.path);
            !absolute
                .symlink_metadata()
                .is_ok_and(|metadata| metadata.is_symlink())
                || {
                    let now =
                        classify_symlink(&symlinks.canonical_root, &absolute, link.path.clone());
                    now.reason != link.reason
                        || now.target != link.target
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
            .is_some_and(|cached| Arc::ptr_eq(&cached.omissions, &omissions))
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
        if listed {
            let files = {
                let slot = self
                    .cached
                    .lock()
                    .expect("workspace file listing cache poisoned");
                slot.as_ref().map(|cached| Arc::clone(&cached.files))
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
            if !cached.files.contains(file)
                && cached
                    .files
                    .iter()
                    .any(|listed| listed.rel_path().starts_with(file.rel_path()))
            {
                return false;
            }
        }
        let mut files = (*cached.files).clone();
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
        cached.files = files;
        cached.generation = self.generation.fetch_add(1, Ordering::Release) + 1;
        true
    }

    fn update_resolved_path(&self, file: &ProjectFile, listed: bool) -> bool {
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
        if cached.files.contains(file) == listed {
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
                .files
                .iter()
                .any(|listed| listed.rel_path().starts_with(file.rel_path()) && listed != file)
        {
            return false;
        }
        let mut files = (*cached.files).clone();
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
                .files
                .iter()
                .any(|existing| existing.rel_path().parent() == file.rel_path().parent())
        {
            return false;
        }
        let files = Arc::new(files);
        let receipt = matcher.receipt_for(&files);
        cached.files = files;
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
    files: Arc<BTreeSet<ProjectFile>>,
    omissions: Arc<Vec<WorkspaceFileOmission>>,
    matcher: Result<Arc<BifrostIgnoreMatcher>, IgnoreObservationError>,
    receipt: ProjectReadReceipt,
}

#[derive(Debug, Clone)]
struct IgnoreRulesSnapshot {
    /// The files and omissions of the walk that produced this snapshot, held
    /// weakly: a listing is bound to these rules only while BOTH are that
    /// walk's own, so another acquisition's omissions never ride on them.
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
    project_reads: ProjectReadSlot,
    view_id: u64,
    root: PathBuf,
    languages: BTreeSet<Language>,
    listing_count: Arc<AtomicUsize>,
    cached_listing: Option<Arc<WorkspaceFileListingCache>>,
    /// The constructor's discovery walk is a useful build seed, but only for
    /// the first consumer. Manual sessions deliberately return to fresh walks
    /// after that one use rather than retaining a stale cache.
    initial_listing: Arc<Mutex<InitialListing>>,
    bifrost_ignore: Arc<Mutex<IgnoreRulesSlot>>,
}

#[derive(Debug)]
struct InitialListing {
    files: Option<Arc<BTreeSet<ProjectFile>>>,
    omissions: Arc<Vec<WorkspaceFileOmission>>,
    epoch: u64,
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
        let omissions = Arc::new(Vec::new());
        let witness = (Arc::downgrade(&files), Arc::downgrade(&omissions));
        Self {
            project_reads: ProjectReadSlot::default(),
            view_id: next_project_view_id(),
            root: root.to_path_buf(),
            languages: detect_languages_in_files(&files),
            listing_count: Arc::new(AtomicUsize::new(0)),
            cached_listing: None,
            initial_listing: Arc::new(Mutex::new(InitialListing {
                files: Some(files),
                omissions,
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

        let listing = collect_workspace_files_with_omissions(&root)?;
        let files = Arc::new(listing.files);
        // Reuse the listing's decision, including its unreadable symlink paths.
        // A second compile reads every .bifrostignore again (#13313).
        let matcher = listing
            .matcher
            .expect("workspace listing captured its ignore matcher")
            .map_err(io::Error::from)?;
        let project = Self::from_listing_and_matcher(&root, Arc::clone(&files), matcher);
        let mut slot = project
            .bifrost_ignore
            .lock()
            .expect("Bifrost ignore matcher lock poisoned");
        let snapshot = slot
            .snapshot
            .as_mut()
            .expect("constructor captured matcher");
        snapshot.enumeration = listing.enumeration;
        snapshot.ignore_inputs = listing.ignore_inputs;
        drop(slot);
        project.set_initial_omissions(Arc::new(listing.omissions));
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
        let (files, omissions) = listing.listing()?;
        let matcher = listing.matcher()?;
        let mut project = Self::from_listing_and_matcher(&root, files, matcher);
        project.set_initial_omissions(omissions);
        project.cached_listing = Some(listing);
        Ok(project)
    }

    /// The construction seed's real omissions, replacing the placeholder the
    /// constructor started with; the retained walk's witness follows them, so
    /// the seed pair binds as a whole.
    fn set_initial_omissions(&self, omissions: Arc<Vec<WorkspaceFileOmission>>) {
        let witness = Arc::downgrade(&omissions);
        self.initial_listing
            .lock()
            .expect("initial listing lock")
            .omissions = omissions;
        if let Some((_, slot_omissions)) = self
            .bifrost_ignore
            .lock()
            .expect("Bifrost ignore matcher lock poisoned")
            .snapshot
            .as_mut()
            .and_then(|snapshot| snapshot.listing.as_mut())
        {
            *slot_omissions = witness;
        }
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
        let (generation, listing, files, omissions, matcher, receipt) = self.observe_listing()?;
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
        if slot.generation == generation {
            slot.replace(Some(IgnoreRulesSnapshot {
                listing: Some((Arc::downgrade(&files), Arc::downgrade(&omissions))),
                matcher: matcher.clone(),
                receipt: receipt.clone(),
                enumeration: listing.enumeration,
                ignore_inputs: listing.ignore_inputs,
            }));
        } else {
            slot.replace(None);
        }
        drop(slot);
        let selection = CapturedWorkspaceSelection::Matcher {
            matcher: matcher.clone(),
            lineage: None,
            git_backed: listing.enumeration == WorkspaceEnumeration::Git,
        };
        Ok(WalkedListing {
            selection,
            ignore_observation,
            files,
            omissions,
            matcher,
            receipt,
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
        Arc<BTreeSet<ProjectFile>>,
        Arc<Vec<WorkspaceFileOmission>>,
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
        let mut listing =
            collect_workspace_files_with_retained_matcher(&self.root, retained.as_ref())?;
        let files = Arc::new(std::mem::take(&mut listing.files));
        let omissions = Arc::new(std::mem::take(&mut listing.omissions));
        let matcher = listing.matcher.take().expect("listing matcher captured");
        let receipt = ignore_matcher_receipt(&matcher, &files);
        Ok((generation, listing, files, omissions, matcher, receipt))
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
            let (observed_generation, listing, files, omissions, matcher, receipt) =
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
                        .is_none_or(|(weak_files, weak_omissions)| {
                            weak_files
                                .upgrade()
                                .is_none_or(|old_files| *old_files == *files)
                                && weak_omissions
                                    .upgrade()
                                    .is_none_or(|old_omissions| *old_omissions == *omissions)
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
                    selection: CapturedWorkspaceSelection::Matcher {
                        matcher,
                        lineage: None,
                        git_backed: listing.enumeration == WorkspaceEnumeration::Git,
                    },
                    listing: (files, omissions),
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

    /// Consume the seed once, consistent as of construction. Every later
    /// uncached walk guards matcher reuse with the ignore-input receipt.
    fn take_initial_listing(&self) -> Option<(ObservedWorkspaceFileListing, ProjectReadReceipt)> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        let mut initial = self
            .initial_listing
            .lock()
            .expect("initial workspace listing mutex poisoned");
        let files = initial.files.take()?;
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
                selection: CapturedWorkspaceSelection::Matcher {
                    matcher: snapshot.matcher.clone(),
                    lineage: None,
                    git_backed: snapshot.enumeration == WorkspaceEnumeration::Git,
                },
                listing: (files, Arc::clone(&initial.omissions)),
                ignore_observation: retained_ignore_observation_of(
                    &snapshot.matcher,
                    &snapshot.ignore_inputs,
                ),
            },
            receipt,
        ))
    }
}

impl Project for FilesystemProject {
    fn preflight_ignore_input_timestamps(
        &self,
        changed: &BTreeSet<ProjectFile>,
        directory_scopes: &BTreeSet<ProjectFile>,
    ) -> Result<IgnoreInputPreflight, InputReceiptUnavailable> {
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
        ignore_inputs::preflight(&self.root, enumeration, receipt, changed, directory_scopes)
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
        disk_has_exact_directory_entry(file)
    }

    fn directory_entries(&self, parent: &Path) -> io::Result<BTreeSet<ProjectFile>> {
        disk_directory_entries(self, parent)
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
        collect_workspace_files(&self.root)
    }

    fn all_files_shared(&self) -> io::Result<Arc<BTreeSet<ProjectFile>>> {
        self.all_files_with_omissions().map(|(files, _)| files)
    }

    fn cached_omissions_if_available(&self) -> io::Result<Option<Arc<Vec<WorkspaceFileOmission>>>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        Ok(self
            .cached_listing
            .as_ref()
            .and_then(|cache| cache.cached_listing().map(|(_, omissions)| omissions)))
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
        self.all_files_with_ignore_observation()
            .map(|observed| observed.listing)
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
        if let Some((observed, receipt)) = self.take_initial_listing() {
            publish_receipt(receipt);
            return Ok(observed);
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
            publish_receipt(walked.receipt);
            Ok(ObservedWorkspaceFileListing {
                selection: walked.selection,
                listing: (walked.files, walked.omissions),
                ignore_observation: walked.ignore_observation,
            })
        } else {
            let (observed, receipt) = self.private_observation()?;
            publish_receipt(receipt);
            Ok(observed)
        }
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
                .filter(|observed| {
                    Arc::ptr_eq(&observed.listing.0, &listing.0)
                        && Arc::ptr_eq(&observed.listing.1, &listing.1)
                })
                .ok_or_else(stale_listing_error);
        }
        let slot = self
            .bifrost_ignore
            .lock()
            .expect("Bifrost ignore matcher lock poisoned");
        let walk = slot.snapshot.as_ref().and_then(|snapshot| {
            let (files, omissions) = snapshot.listing.as_ref()?;
            let (files, omissions) = (files.upgrade()?, omissions.upgrade()?);
            (Arc::ptr_eq(&files, &listing.0) && Arc::ptr_eq(&omissions, &listing.1)).then(|| {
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
                listing: (Arc::clone(&listing.0), Arc::clone(&listing.1)),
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
        self.cached_listing
            .as_ref()
            .is_some_and(|cache| cache.update_resolved_path(file, true))
    }

    fn update_cached_listing_for_removed_paths(&self, files: &[ProjectFile]) -> bool {
        self.cached_listing
            .as_ref()
            .is_some_and(|cache| cache.remove_paths(files))
    }

    fn update_cached_listing_for_path(&self, rel_path: &Path) -> bool {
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
        initial.files = None;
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
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.path(self.as_project(), rel_path));
        let file = ProjectFile::new(self.root.clone(), rel_path.to_path_buf());
        (super::project_reads::observed_path_kind(file.root(), file.rel_path())
            == super::project_reads::WorkspacePathKind::File)
            .then_some(file)
    }

    /// Both ignore probes read the listing and never keep it, so they take the
    /// shared handle: a per-probe `all_files` clone copies the whole workspace
    /// listing to answer one path.
    fn is_gitignored(&self, rel_path: &Path) -> bool {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.git_ignore(self.as_project(), rel_path));
        let file = ProjectFile::new(self.root.clone(), rel_path.to_path_buf());
        if super::project_reads::observed_path_kind(file.root(), file.rel_path())
            == super::project_reads::WorkspacePathKind::Absent
        {
            publish_git_ignore_presence_only();
            return false;
        }
        self.all_files_shared()
            .map(|files| !files.contains(&file))
            .unwrap_or(false)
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

/// A [`Project`] backed by an explicit, fixed set of files rather than a
/// directory walk. One-shot CLI paths can use this to parse only requested
/// files instead of indexing the whole workspace: building a
/// `WorkspaceAnalyzer` over it analyzes exactly
/// these files and nothing else.
#[derive(Debug, Clone)]
pub struct FileSetProject {
    view_id: u64,
    membership_digest: [u8; 32],
    missing_revision_build_authority: bool,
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
        let files: BTreeSet<ProjectFile> = rel_paths
            .into_iter()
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
        let languages = detect_languages_in_files(&files);
        let receipt = BifrostIgnoreMatcher::build_with(&root, &files, |_| Ok(None))
            .expect("explicit file set has no ignore-rule inputs")
            .listing_receipt();
        Self {
            view_id: next_project_view_id(),
            membership_digest,
            missing_revision_build_authority: false,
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

    /// This project, reporting the shared `omissions` as what its listing left
    /// out, in place of those it was built with. A bounded revision image
    /// states its typed bounded-tree record this way.
    pub fn with_omissions(mut self, omissions: Arc<Vec<WorkspaceFileOmission>>) -> Self {
        self.omissions = omissions;
        self
    }

    /// Mark a historical subset whose full revision build is unavailable.
    pub fn with_missing_revision_build_authority(mut self) -> Self {
        assert!(self.live_delegate.is_none());
        self.view_id = next_project_view_id();
        self.missing_revision_build_authority = true;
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
        self.live_delegate = Some(delegate);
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
                project: delegate,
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

    fn view_stamp(&self) -> Option<ProjectViewStamp> {
        let mut stamp = ProjectViewStamp::own(self.view_id, 0);
        stamp.content = Some(self.membership_digest);
        Some(stamp.over(self.live_delegate.as_ref()?.view_stamp()?))
    }

    fn file_listing_stamp(&self) -> Option<Vec<ProjectViewStamp>> {
        let mut own = ProjectViewStamp::own(self.view_id, 0);
        own.content = Some(self.membership_digest);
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
        publish_receipt(self.receipt.clone());
        Ok(self.files.clone())
    }

    fn all_files_with_omissions(&self) -> io::Result<SharedWorkspaceFileListing> {
        // Live-backed views record selected and live inventories separately
        // (#13799). An enclosing frame would suppress the live owner's read
        // and attribute its final receipt to the selected owner instead.
        let _project_read = if self.live_delegate.is_some() && self.live_inventory.is_some() {
            None
        } else {
            self.project_read_slot()
                .map(|slot| slot.inventory(self.as_project()))
        };
        self.all_files_with_ignore_observation()
            .map(|observed| observed.listing)
    }

    /// A fixed file set owns immutable files and omissions: a pair equal to
    /// them by value is its own listing, and any other pair is foreign.
    fn bind_listing(
        &self,
        listing: &SharedWorkspaceFileListing,
    ) -> io::Result<ObservedWorkspaceFileListing> {
        let observed = self.all_files_with_ignore_observation()?;
        if *observed.listing.0 == *listing.0 && *observed.listing.1 == *listing.1 {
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
            let ignore_observation =
                if full_inventory && observed.listing.0.as_ref() == inventory.as_ref() {
                    observed.ignore_observation
                } else {
                    RetainedIgnoreObservation::Unavailable
                };
            let omissions = if full_inventory {
                observed.listing.1
            } else {
                Arc::clone(&self.omissions)
            };
            return Ok(ObservedWorkspaceFileListing {
                selection,
                listing: (files, omissions),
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
            selection: CapturedWorkspaceSelection::Unignored(rules_evidence),
            listing: (files, Arc::clone(&self.omissions)),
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
        Ok(self.files.clone())
    }

    fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
        let _project_read = listing_read(self);
        publish_receipt(self.receipt.clone());
        Ok(files_for_language(&self.files, language, language_for_file))
    }

    fn analyzable_files_from(
        &self,
        files: &BTreeSet<ProjectFile>,
        language: Language,
    ) -> io::Result<BTreeSet<ProjectFile>> {
        let _project_read = listing_read(self);
        publish_file_set(self, files)?;
        Ok(files_for_language(files, language, language_for_file))
    }

    fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.path(self.as_project(), rel_path));
        let file = ProjectFile::new(self.root.clone(), rel_path.to_path_buf());
        publish_receipt(self.receipt.clone());
        self.files.contains(&file).then_some(file)
    }

    fn persistence_root(&self) -> Option<&Path> {
        None
    }
}

/// A [`Project`] backed by several filesystem roots. File enumeration is
/// delegated to each root's own [`FilesystemProject`] so root-local ignore files
/// still decide what belongs to the analyzer.
type WeakWorkspaceFileListing = (
    Weak<BTreeSet<ProjectFile>>,
    Weak<Vec<WorkspaceFileOmission>>,
);

struct MultiRootListingParts {
    files: Weak<BTreeSet<ProjectFile>>,
    omissions: Weak<Vec<WorkspaceFileOmission>>,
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

#[derive(Debug, Clone)]
pub struct MultiRootProject {
    project_reads: ProjectReadSlot,
    root: PathBuf,
    roots: Vec<FilesystemProject>,
    listing_parts: Arc<Mutex<MultiRootListingState>>,
    languages: BTreeSet<Language>,
    persistence_dir: Option<PathBuf>,
}

impl MultiRootProject {
    pub fn new(roots: impl IntoIterator<Item = PathBuf>) -> io::Result<Self> {
        Self::build(roots, None)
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
        Self::build(roots, Some(cache_root.into_os_string()))
    }

    fn build(
        roots: impl IntoIterator<Item = PathBuf>,
        cache_root: Option<std::ffi::OsString>,
    ) -> io::Result<Self> {
        let mut roots = roots
            .into_iter()
            .map(|root| root.canonicalize().map(NormalizePath::normalize))
            .collect::<io::Result<Vec<_>>>()?;
        roots.sort();
        roots.dedup();
        if roots.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "multi-root project requires at least one root",
            ));
        }

        let root = common_ancestor(&roots).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "multi-root project roots do not share a filesystem ancestor",
            )
        })?;
        // The parsed facts of N repositories share one database safely: a blob
        // row is keyed by content oid, language storage key and generation, and
        // never by the repository a file came from, so the same file analyzed
        // from two checkouts is one row and a differing file is two. The rows
        // that *are* workspace-shaped key on `WorkspaceId::for_root`, which
        // this project reports as its common ancestor, so they cannot collide
        // with another workspace's. A different set of roots hashes to a
        // different directory and therefore to a different database.
        let persistence_dir = gitblob::multiroot_persistence_dir_with_overrides(&roots, cache_root);
        let roots = roots
            .iter()
            .map(FilesystemProject::new)
            .collect::<io::Result<Vec<_>>>()?;
        let languages = roots
            .iter()
            .flat_map(|root| root.languages.iter().copied())
            .collect();
        Ok(Self {
            project_reads: ProjectReadSlot::default(),
            root,
            roots,
            listing_parts: Arc::new(Mutex::new(MultiRootListingState::default())),
            languages,
            persistence_dir,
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
            files: Arc::downgrade(&listing.0),
            omissions: Arc::downgrade(&listing.1),
            parts: parts
                .iter()
                .map(|part| (Arc::downgrade(&part.0), Arc::downgrade(&part.1)))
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
        let mut stamps = Vec::new();
        for root in &self.roots {
            stamps.extend(root.file_listing_stamp()?);
        }
        Some(stamps)
    }

    fn listing_ignore_inputs_verified(&self, listing: &SharedWorkspaceFileListing) -> bool {
        let parts = self
            .listing_parts
            .lock()
            .expect("multi-root listing parts lock poisoned");
        let Some(parts) = parts.parts.as_ref() else {
            return false;
        };
        if !Weak::ptr_eq(&parts.files, &Arc::downgrade(&listing.0))
            || !Weak::ptr_eq(&parts.omissions, &Arc::downgrade(&listing.1))
        {
            return false;
        }
        self.roots
            .iter()
            .zip(&parts.parts)
            .all(|(root, (files, omissions))| {
                let (Some(files), Some(omissions)) = (files.upgrade(), omissions.upgrade()) else {
                    return false;
                };
                root.listing_ignore_inputs_verified(&(files, omissions))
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

    fn root(&self) -> &Path {
        &self.root
    }

    fn workspace_root_for_file(&self, file: &ProjectFile) -> PathBuf {
        let abs_path = file.abs_path();
        self.roots
            .iter()
            .filter(|root| abs_path.starts_with(root.root()))
            .max_by_key(|root| root.root().components().count())
            .map(|root| root.root().to_path_buf())
            .unwrap_or_else(|| self.root.clone())
    }

    fn analyzer_languages(&self) -> BTreeSet<Language> {
        self.project_reads
            .languages(self.as_project(), || self.languages.clone())
    }

    fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        let mut files = BTreeSet::new();
        for root in &self.roots {
            for file in root.all_files()? {
                files.insert(self.common_file_for_root_file(file));
            }
        }
        publish_file_set(self, &files)?;
        Ok(files)
    }

    fn cached_omissions_if_available(&self) -> io::Result<Option<Arc<Vec<WorkspaceFileOmission>>>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        let mut omissions = Vec::new();
        for root in &self.roots {
            let Some(rows) = root.cached_omissions_if_available()? else {
                return Ok(None);
            };
            omissions.extend(rows.iter().map(|omission| {
                WorkspaceFileOmission {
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
        let generation = self.listing_generation();
        let mut files = BTreeSet::new();
        let mut omissions = Vec::new();
        let mut parts = Vec::with_capacity(self.roots.len());
        for root in &self.roots {
            let Some((root_files, rows)) = root.cached_listing_if_available()? else {
                return Ok(None);
            };
            files.extend(
                root_files
                    .iter()
                    .cloned()
                    .map(|file| self.common_file_for_root_file(file)),
            );
            parts.push((Arc::clone(&root_files), Arc::clone(&rows)));
            omissions.extend(rows.iter().map(|omission| {
                WorkspaceFileOmission {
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
        let listing = (Arc::new(files), Arc::new(omissions));
        self.record_listing_parts(generation, &listing, &parts, None);
        Ok(Some(listing))
    }
    fn cached_analyzable_files_from(
        &self,
        files: &BTreeSet<ProjectFile>,
        language: Language,
    ) -> io::Result<Option<BTreeSet<ProjectFile>>> {
        let _project_read = listing_read(self);
        let mut analyzable = BTreeSet::new();
        for root in &self.roots {
            let root_files = files
                .iter()
                .filter_map(|file| {
                    let abs_path = file.abs_path();
                    let rel = abs_path.strip_prefix(root.root()).ok()?;
                    Some(ProjectFile::new(
                        root.root().to_path_buf(),
                        rel.to_path_buf(),
                    ))
                })
                .collect();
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
        self.all_files_with_ignore_observation()
            .map(|observed| observed.listing)
    }

    /// Binds only the combined listing this project last produced under a
    /// captured selection, by the identity of that listing, to the per-root
    /// rules it was captured under. Any other pair is refused.
    fn bind_listing(
        &self,
        listing: &SharedWorkspaceFileListing,
    ) -> io::Result<ObservedWorkspaceFileListing> {
        let parts = self
            .listing_parts
            .lock()
            .expect("multi-root listing parts lock poisoned");
        let (selection, ignore_observation) = parts
            .parts
            .as_ref()
            .filter(|parts| {
                Weak::ptr_eq(&parts.files, &Arc::downgrade(&listing.0))
                    && Weak::ptr_eq(&parts.omissions, &Arc::downgrade(&listing.1))
            })
            .and_then(|parts| parts.captured.clone())
            .ok_or_else(stale_listing_error)?;
        Ok(ObservedWorkspaceFileListing {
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
        let generation = self.listing_generation();
        let mut children = Vec::with_capacity(self.roots.len());
        let mut ignore_observation = RetainedIgnoreObservation::Ok;
        let mut files = BTreeSet::new();
        let mut omissions = Vec::new();
        let mut parts = Vec::with_capacity(self.roots.len());
        for root in &self.roots {
            let root_additions = additional_files
                .iter()
                .filter_map(|file| {
                    let absolute = file.abs_path();
                    relative_path_from_normalized_root(&absolute, root.root())
                        .map(|relative| ProjectFile::new(root.root(), relative))
                })
                .collect();
            let observed = root.all_files_with_ignore_observation_for(&root_additions)?;
            children.push((root.root().to_path_buf(), observed.selection));
            ignore_observation = ignore_observation.merge(observed.ignore_observation);
            let (root_files, root_omissions) = observed.listing;
            files.extend(
                root_files
                    .iter()
                    .cloned()
                    .map(|file| self.common_file_for_root_file(file)),
            );
            parts.push((Arc::clone(&root_files), Arc::clone(&root_omissions)));
            omissions.extend(root_omissions.iter().map(|omission| {
                WorkspaceFileOmission {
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
        super::project_reads::publish_captured_file_set(self, &files, &selection)?;
        let listing = (Arc::new(files), Arc::new(omissions));
        self.record_listing_parts(
            generation,
            &listing,
            &parts,
            Some((selection.clone(), ignore_observation.clone())),
        );
        Ok(ObservedWorkspaceFileListing {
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
        let mut analyzable = BTreeSet::new();
        for root in &self.roots {
            let root_files = files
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
            for file in root.analyzable_files_from(&root_files, language)? {
                analyzable.insert(self.common_file_for_root_file(file));
            }
        }
        publish_file_set(self, files)?;
        Ok(analyzable)
    }

    fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.path(self.as_project(), rel_path));
        self.file_by_abs_path(&self.root.join(rel_path))
    }

    fn file_by_abs_path(&self, abs_path: &Path) -> Option<ProjectFile> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.absolute_path(self.as_project(), abs_path));
        let abs_path = abs_path.to_path_buf().normalize();
        for root in &self.roots {
            let Some(root_rel_path) = relative_path_from_normalized_root(&abs_path, root.root())
            else {
                continue;
            };
            if let Some(file) = root.file_by_rel_path(root_rel_path) {
                return Some(self.common_file_for_root_file(file));
            }
        }
        None
    }

    fn file_by_abs_path_allow_missing(&self, abs_path: &Path) -> Option<ProjectFile> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.absolute_path(self.as_project(), abs_path));
        let abs_path = abs_path.to_path_buf().normalize();
        let rel_path = relative_path_from_normalized_root(&abs_path, &self.root)?;
        for root in &self.roots {
            if relative_path_from_normalized_root(&abs_path, root.root()).is_some() {
                return Some(ProjectFile::new(self.root.clone(), rel_path.to_path_buf()));
            }
        }
        None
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

    fn is_bifrostignored(&self, rel_path: &Path) -> Result<bool, IgnoreObservationError> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.ignore_rules(self.as_project()));
        let abs_path = self.root.join(rel_path);
        let mut ignored = false;
        for root in &self.roots {
            if let Ok(root_rel_path) = abs_path.strip_prefix(root.root()) {
                ignored |= root.is_bifrostignored(root_rel_path)?;
            }
        }
        self.ignore_rules_digest().map_err(|cause| {
            IgnoreObservationError::new(&self.root, IgnoreObservationOperation::Matcher, cause)
        })?;
        Ok(ignored)
    }

    fn probe_exact_path_absence(&self, rel_path: &Path) -> ProjectPathAbsence {
        let abs_path = self.root.join(rel_path);
        let mut matched_root = false;
        for root in &self.roots {
            if let Ok(root_rel_path) = abs_path.strip_prefix(root.root()) {
                matched_root = true;
                if root.probe_exact_path_absence(root_rel_path) != ProjectPathAbsence::ProvenAbsent
                {
                    return ProjectPathAbsence::PresentOrUnproven;
                }
            }
        }
        if matched_root {
            ProjectPathAbsence::ProvenAbsent
        } else {
            ProjectPathAbsence::PresentOrUnproven
        }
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
        let mut ignored = vec![false; files.len()];
        let mut selected = BTreeSet::new();
        let mut hash = crate::analyzer::canonical_hash::CanonicalHasher::new(
            b"bifrost-multiroot-ignore-rules:v1",
        );
        let mut unavailable = None;
        for root in &self.roots {
            let mut positions = Vec::new();
            let mut child_files = BTreeSet::new();
            for (index, file) in files.iter().enumerate() {
                if let Ok(rel_path) = file.abs_path().strip_prefix(root.root()) {
                    child_files.insert(ProjectFile::new(
                        root.root().to_path_buf(),
                        rel_path.to_path_buf(),
                    ));
                    positions.push((index, rel_path.to_path_buf()));
                }
            }
            let observation = root.ignore_observation_for_files(&child_files)?;
            // Like `analyzable_files_from`, the selection is the union of the
            // children's, named under the common root: a file one root
            // selects is selected even when an overlapping root ignores it.
            selected.extend(
                observation
                    .selected
                    .iter()
                    .cloned()
                    .map(|file| self.common_file_for_root_file(file)),
            );
            let decided = child_files
                .iter()
                .map(|file| file.rel_path().to_path_buf())
                .zip(observation.ignored)
                .collect::<HashMap<_, _>>();
            for (index, rel_path) in &positions {
                ignored[*index] |= decided[rel_path];
            }
            hash.field(
                "root",
                crate::path_utils::workspace_relative_slash_path(
                    root.root()
                        .strip_prefix(&self.root)
                        .expect("child root belongs to common root"),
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

/// Analyzer-owned files beneath the selected workspace root. Construction
/// resolves every spelling once: the root and each cache directory in lexical
/// and canonical form, so a symlinked workspace root or cache directory
/// matches. `contains` is then a lexical prefix test with no filesystem access,
/// because it runs for every walked path.
#[derive(Clone)]
pub struct AnalyzerOwnedPaths {
    cache_dirs: Vec<PathBuf>,
    legacy_dirs: [PathBuf; 2],
}

impl AnalyzerOwnedPaths {
    pub fn new(root: &Path) -> Self {
        Self::with_cache_dir(root, gitblob::cache_dir_path(root))
    }

    fn with_cache_dir(root: &Path, effective_cache: PathBuf) -> Self {
        let root = root.to_path_buf().normalize();
        let canonical_root = root
            .canonicalize()
            .unwrap_or_else(|_| root.clone())
            .normalize();
        let default_root = gitblob::discover(&root)
            .as_ref()
            .and_then(gitblob::primary_repo_root)
            .unwrap_or_else(|| root.clone());
        let default_cache = default_root
            .join(gitblob::PROJECT_DIR_NAME)
            .join(gitblob::CACHE_SUBDIR_NAME);
        let mut cache_dirs = Vec::new();
        // The open-pack download cache is machine-wide, but a workspace rooted
        // at an ancestor of it (for example `$HOME`) must not list the cached
        // pack fixtures as source.
        for dir in [
            Some(effective_cache),
            Some(default_cache),
            gitblob::default_open_pack_cache_dir(),
        ]
        .into_iter()
        .flatten()
        {
            add_directory_spellings(&mut cache_dirs, &root, &canonical_root, dir);
        }
        cache_dirs.sort_unstable();
        cache_dirs.dedup();
        Self {
            cache_dirs,
            legacy_dirs: [
                root.join(gitblob::PROJECT_DIR_NAME),
                canonical_root.join(gitblob::PROJECT_DIR_NAME),
            ],
        }
    }

    /// Extend the owned paths with one generated-state directory beneath
    /// `root`. A workspace-local semantic-pack catalog is opened read-write by
    /// the engine, so its SQLite files are analyzer state and must not look
    /// like workspace edits to the watcher.
    pub fn with_extra_directory(mut self, root: &Path, directory: PathBuf) -> Self {
        let root = root.to_path_buf().normalize();
        let canonical_root = root
            .canonicalize()
            .unwrap_or_else(|_| root.clone())
            .normalize();
        add_directory_spellings(&mut self.cache_dirs, &root, &canonical_root, directory);
        self.cache_dirs.sort_unstable();
        self.cache_dirs.dedup();
        self
    }

    pub fn contains(&self, path: &Path) -> bool {
        let path = path.to_path_buf().normalize();
        self.cache_dirs.iter().any(|dir| path.starts_with(dir))
            // A live store this process holds open, wherever it sits. Opening
            // it from a listing read would drop SQLite's locks (#13703).
            || crate::cache_db::is_open_store_file(&path)
            || (path
                .parent()
                .is_some_and(|parent| self.legacy_dirs.iter().any(|dir| parent == dir))
                && path
                    .file_name()
                    .is_some_and(crate::cache_db::is_legacy_project_cache_file_name))
    }
}

fn add_directory_spellings(
    owned_dirs: &mut Vec<PathBuf>,
    root: &Path,
    canonical_root: &Path,
    dir: PathBuf,
) {
    let dir = if dir.is_absolute() {
        dir
    } else {
        std::env::current_dir()
            .expect("workspace collection has a current directory")
            .join(dir)
    }
    .normalize();
    let canonical = dir.canonicalize().map(NormalizePath::normalize);
    // A directory that does not exist yet has no canonical form; rebasing it
    // onto the other root spelling covers the paths a walk or a watcher
    // reports once it is created.
    for spelling in [Some(dir), canonical.ok()].into_iter().flatten() {
        for (from, to) in [(root, canonical_root), (canonical_root, root)] {
            if let Ok(relative) = spelling.strip_prefix(from) {
                owned_dirs.push(spelling.clone());
                owned_dirs.push(to.join(relative));
            }
        }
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
    /// Err means input enumeration was unavailable: every outer update re-lists.
    enumeration: WorkspaceEnumeration,
    pub(crate) ignore_inputs: ignore_inputs::InputReceipt,
    matcher: Option<Result<Arc<BifrostIgnoreMatcher>, IgnoreObservationError>>,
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

pub type SharedWorkspaceFileListing = (Arc<BTreeSet<ProjectFile>>, Arc<Vec<WorkspaceFileOmission>>);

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
    NonUtf8Name,
    /// A bounded revision image holds some files of a Git tree and leaves the
    /// rest out. The row's `bounded` record says which. Like `Unknown`, a
    /// consumer that cannot read the record must assume the left-out files
    /// include source, so this reason may hide source.
    BoundedTree,
}

/// Whether an omission can hide a workspace source for any language. A walk
/// error, an undecodable Git path, or a project that cannot say why
/// (`Unknown`, which is also the default listing's single row) may drop a
/// source this analyzer should have indexed. So may a symbolic link to a
/// directory, which the listing does not descend into, or an unreadable
/// symbolic link. A bounded revision image's `BoundedTree` row says only that
/// files of a Git tree were left out, so it may hide source too. Ignore rules,
/// configured excludes and other non-regular
/// entries are outside the analyzer's universe. A file at a known path
/// (`NotSupplied`, a file `Symlink`) hides a source only for a consumer whose
/// own files could live at that path; the language hook decides that.
pub fn omission_may_hide_source(reason: WorkspaceFileOmissionReason) -> bool {
    matches!(
        reason,
        WorkspaceFileOmissionReason::WalkError
            | WorkspaceFileOmissionReason::NonUtf8GitPath
            | WorkspaceFileOmissionReason::Unknown
            | WorkspaceFileOmissionReason::SymlinkToDirectory
            | WorkspaceFileOmissionReason::UnreadableSymlink
            | WorkspaceFileOmissionReason::BoundedTree
    )
}

/// The omission reason and resolved target of the symbolic link at `absolute`
/// in the workspace whose canonical root is `canonical_root`. The kind of the
/// target decides whether files may hide behind it. The walk and the
/// revalidation share this classifier, so they agree on every link.
fn classify_symlink(canonical_root: &Path, absolute: &Path, path: PathBuf) -> SymlinkRecord {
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
        && crate::contained_read::metadata(canonical_root, &path)
            .is_ok_and(|metadata| metadata.is_file());
    SymlinkRecord {
        path,
        reason,
        target,
        admitted,
    }
}

impl SymlinkRecord {
    fn omission(&self) -> WorkspaceFileOmission {
        WorkspaceFileOmission {
            path: self.path.clone(),
            reason: self.reason,
            bounded: None,
        }
    }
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
    canonical_root: &Path,
    canonical_workdir: &Path,
    active_paths: impl IntoIterator<Item = String>,
    non_utf8_paths: impl IntoIterator<Item = PathBuf>,
) -> Option<WorkspaceFileListing> {
    let owned_paths = AnalyzerOwnedPaths::new(root);
    let mut files = BTreeSet::new();
    let mut symlinks = Vec::new();
    // Git named a path here that the listing omits (a link, including one
    // that leaves the workspace, or a non-regular entry). That is still Git
    // membership: the caller must not fall back to a walk, which does not
    // apply an enclosing repository's ignore rules.
    let mut git_named_omission = false;
    let mut omissions: Vec<_> = non_utf8_paths
        .into_iter()
        .filter_map(|path| {
            canonical_workdir
                .join(path)
                .strip_prefix(canonical_root)
                .ok()
                .map(|rel| WorkspaceFileOmission {
                    path: rel.to_path_buf(),
                    reason: WorkspaceFileOmissionReason::NonUtf8GitPath,
                    bounded: None,
                })
        })
        .collect();
    for rel in active_paths {
        let absolute = canonical_workdir.join(rel);
        let Ok(project_rel) = absolute.strip_prefix(canonical_root) else {
            continue;
        };
        if owned_paths.contains(&absolute) {
            continue;
        }
        if let Ok(metadata) = absolute.symlink_metadata() {
            let mut target_inside = true;
            let reason = if metadata.file_type().is_symlink() {
                let record = classify_symlink(canonical_root, &absolute, project_rel.to_path_buf());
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
    (!files.is_empty() || git_named_omission).then(|| WorkspaceFileListing {
        files,
        omissions,
        symlinks: SymlinkTargets::new(canonical_root.to_path_buf(), symlinks),
        enumeration: WorkspaceEnumeration::Git,
        ignore_inputs: Err(ignore_inputs::unavailable(
            root,
            "identity scan has no ignore inputs",
        )),
        matcher: None,
    })
}

/// The listing `project` serves, taken from a working-tree identity scan that
/// is already in hand instead of from another `git status`.
///
/// A built analyzer took one [`crate::gitblob::WorkingTreeIdentity`] scan for
/// its generation. A consumer that needs only the workspace's membership, such
/// as dependency discovery looking for manifests inside a host policy request,
/// reads it here rather than listing the worktree again (#11890). The
/// membership is the one [`collect_workspace_files_with_omissions`] computes,
/// through the same Git-branch classification, and the source overlays
/// `project` layers on top are added by [`OverlayProject`]'s own rule: a
/// buffer is listed only where no file is on disk.
///
/// `Ok(None)` means the scan cannot reproduce `project`'s listing, and the
/// caller must ask `project` itself:
/// - `project` exposes an explicit subset of the workspace, which a worktree
///   scan knows nothing about;
/// - the scan holds a gitlink (see
///   [`crate::gitblob::WorkingTreeIdentity::working_tree_paths`]);
/// - Git names no file under the root, the case where the listing walks the
///   selected root instead.
pub fn workspace_listing_from_identity(
    project: &dyn Project,
    identity: &crate::gitblob::WorkingTreeIdentity,
) -> io::Result<Option<SharedWorkspaceFileListing>> {
    if project.coverage().subset().is_some() {
        return Ok(None);
    }
    let root = project.root();
    let canonical_root = root.canonicalize()?.normalize();
    let canonical_workdir = identity.workdir();
    let Some((active_paths, non_utf8_paths)) = identity.working_tree_paths(
        crate::gitblob::subtree_pathspec(canonical_workdir, &canonical_root).as_deref(),
    ) else {
        return Ok(None);
    };
    let Some(listing) = git_workspace_listing(
        root,
        &canonical_root,
        canonical_workdir,
        active_paths,
        non_utf8_paths,
    ) else {
        return Ok(None);
    };
    let mut files = listing.files;
    if let Some(overlays) = project.capture_source_overlays()?.content() {
        let buffers: Vec<ProjectFile> = OverlayProject::buffers_missing_from(
            overlays.entries().iter().map(|(file, _)| file.clone()),
            &files,
        )
        .collect();
        files.extend(buffers);
    }
    Ok(Some((Arc::new(files), Arc::new(listing.omissions))))
}

pub fn collect_workspace_files_with_omissions(root: &Path) -> io::Result<WorkspaceFileListing> {
    collect_workspace_files_with_retained_matcher(root, None)
}

fn collect_workspace_files_with_retained_matcher(
    root: &Path,
    retained: Option<&IgnoreRulesSnapshot>,
) -> io::Result<WorkspaceFileListing> {
    let first = collect_workspace_files_once(root, retained)?;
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
    // One confirmation, never a retry loop. Keep the second observation even
    // on disagreement so this request returns the freshest complete listing.
    let mut second = match collect_workspace_files_once(root, retained) {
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
        if !same_listing || !before.same_inputs(after) {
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
    let mut listing = collect_workspace_listing(root)?;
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
    pub(crate) static BEFORE_IGNORE_MATCHER_PUBLICATION: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

fn collect_workspace_listing(root: &Path) -> io::Result<WorkspaceFileListing> {
    // Before Git reads any rules, or WalkBuilder constructs its ignore layers.
    let started = SystemTime::now();
    #[cfg(any(test, feature = "test-support"))]
    super::project_reads::count_project_io(super::project_reads::ProjectIo::Walk);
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
            Some(&AnalyzerOwnedPaths::new(root)),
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
    let traversal = WorkspaceEnumeration::Walk.candidate_walk(root, |_| true)?;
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
        Symlink(SymlinkRecord),
    }
    let (tx, rx) = std::sync::mpsc::channel::<Walked>();
    let collector_root = canonical_root.clone();
    let collector = std::thread::spawn(move || {
        let mut files = BTreeSet::new();
        let mut omissions = Vec::new();
        let mut links = Vec::new();
        for item in rx {
            match item {
                Walked::File(file) => {
                    files.insert(file);
                }
                Walked::Omission(omission) => omissions.push(omission),
                Walked::Symlink(record) => {
                    omissions.push(record.omission());
                    links.push(record);
                }
            }
        }
        WorkspaceFileListing {
            files,
            omissions,
            symlinks: SymlinkTargets::new(collector_root.clone(), links),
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
                    let _ = tx.send(Walked::Omission(WorkspaceFileOmission {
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
                    Walked::Symlink(classify_symlink(
                        &canonical_root,
                        entry.path(),
                        rel.to_path_buf(),
                    ))
                } else {
                    Walked::Omission(WorkspaceFileOmission {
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

/// The content of every unsaved overlay a project currently layers over its
/// files, as (file, content digest) pairs in workspace-relative path order.
///
/// This exists so a derived value can be keyed by the content an analyzer will
/// actually see (#2449). An analyzer's own live path map learns an overlay's
/// identity lazily -- only once something parses that file -- so a cache that
/// asked the map would answer for the disk revision of a buffer the editor has
/// already changed. The project knows immediately, and it is the only thing
/// that does.
///
/// The digest is over content, never over the overlay revision counter: two
/// editors that arrive at the same buffer produce the same identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceOverlayContent {
    entries: Arc<[(ProjectFile, [u8; 32])]>,
    blob_ids: Arc<[Oid]>,
    digest: [u8; 32],
}

impl WorkspaceOverlayContent {
    const DOMAIN: &[u8] = b"bifrost-workspace-overlay-content:v1";

    pub fn new(entries: impl IntoIterator<Item = (ProjectFile, [u8; 32], Oid)>) -> Self {
        let mut entries = entries.into_iter().collect::<Vec<_>>();
        entries.sort_by(|left, right| {
            crate::path_utils::rel_path_string(&left.0)
                .cmp(&crate::path_utils::rel_path_string(&right.0))
        });
        let mut hasher = crate::analyzer::canonical_hash::CanonicalHasher::new(Self::DOMAIN);
        for (file, digest, _) in &entries {
            hasher.field(&crate::path_utils::rel_path_string(file), digest);
        }
        // Split only after canonical ordering; the immutable arrays share the
        // same entry order for their entire lifetime.
        let (entries, blob_ids): (Vec<_>, Vec<_>) = entries
            .into_iter()
            .map(|(file, digest, blob)| ((file, digest), blob))
            .unzip();
        Self {
            entries: entries.into(),
            blob_ids: blob_ids.into(),
            digest: hasher.finish(),
        }
    }

    /// Every overlaid file and its content digest, in workspace-relative path
    /// order.
    pub fn entries(&self) -> &[(ProjectFile, [u8; 32])] {
        &self.entries
    }

    /// The same ordered entries with their exact write-side Git blob identity.
    pub fn entries_with_blob_ids(
        &self,
    ) -> impl ExactSizeIterator<Item = (&ProjectFile, &[u8; 32], Oid)> {
        self.entries
            .iter()
            .zip(self.blob_ids.iter())
            .map(|((file, digest), blob)| (file, digest, *blob))
    }

    /// Whether `file` is currently overlaid, so a caller must take its content
    /// from here rather than from anything derived from disk.
    pub fn contains(&self, file: &ProjectFile) -> bool {
        self.entries.iter().any(|(candidate, _)| candidate == file)
    }

    /// The identity of the whole overlay set. Two projects with byte-equal
    /// buffers over the same relative paths agree.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

/// Process-monotonic identity of one [`PinnedSourceOverlayView`]. It comes from
/// the project-view counter, is never reused, and is neither an address nor a
/// content hash, so equal identities mean the same captured view. It names a
/// captured request input, not a validation receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PinnedSourceOverlayViewId(u64);

/// An immutable, overlay-only capture of a project's source overlays, taken by
/// [`Project::capture_source_overlays`]. It holds the overlays' shared entries
/// as they were at capture, so neither a later edit to the project nor a
/// replacement of an overlay changes what it answers, and reading it never
/// decodes or hashes source again.
///
/// This is a captured request input and nothing more. Its identity, content
/// metadata and source are what the request reads; they are never a validation
/// receipt, certificate or proof, and must not be converted into one.
pub struct PinnedSourceOverlayView {
    id: PinnedSourceOverlayViewId,
    content: Option<Arc<WorkspaceOverlayContent>>,
    entries: HashMap<PathBuf, Arc<OverlayEntry>>,
}

impl PinnedSourceOverlayView {
    fn new(
        content: Option<Arc<WorkspaceOverlayContent>>,
        entries: HashMap<PathBuf, Arc<OverlayEntry>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            id: PinnedSourceOverlayViewId(next_project_view_id()),
            content,
            entries,
        })
    }

    fn empty() -> Arc<Self> {
        Self::new(None, HashMap::new())
    }

    pub fn identity(&self) -> PinnedSourceOverlayViewId {
        self.id
    }

    /// The content identity of the pinned overlay set, or `None` when the
    /// project has no overlay concept. For a chain of overlay projects it
    /// covers the inherited and the outer overlays together (the outer one
    /// winning a shared path), unlike a single project's `overlay_content()`,
    /// which lists its own overlays only. An overlay outside the project root
    /// is pinned for `source_snapshot` but has no workspace path to list here.
    pub fn content(&self) -> Option<Arc<WorkspaceOverlayContent>> {
        self.content.clone()
    }

    /// The pinned overlay of `file` with its text, original blob identity and
    /// overlay revision, or `None` when `file` was not overlaid. Disk and
    /// delegate content are never consulted.
    pub fn source_snapshot(&self, file: &ProjectFile) -> Option<ProjectSourceSnapshot> {
        self.entries
            .get(&file.abs_path())
            .map(|entry| entry.snapshot())
    }
}

/// Complete metadata, never source: the identity, the content identity and each
/// overlay's path, revision, blob identity and content digest in path order.
impl std::fmt::Debug for PinnedSourceOverlayView {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut overlays = self
            .entries
            .iter()
            .map(|(path, entry)| (path, entry.revision, entry.blob_id, entry.content_digest))
            .collect::<Vec<_>>();
        overlays.sort();
        formatter
            .debug_struct("PinnedSourceOverlayView")
            .field("id", &self.id)
            .field("content", &self.content)
            .field("overlays", &overlays)
            .finish()
    }
}

/// The content identity of the overlays in `overlays`, keyed by workspace
/// relative path; an overlay outside `root` has no workspace path and is left
/// out, as it is from the project's own overlay content.
fn overlay_content_for(
    root: &Path,
    overlays: &HashMap<PathBuf, Arc<OverlayEntry>>,
) -> Arc<WorkspaceOverlayContent> {
    Arc::new(WorkspaceOverlayContent::new(overlays.iter().filter_map(
        |(abs_path, entry)| {
            let rel_path = abs_path.strip_prefix(root).ok()?;
            Some((
                ProjectFile::new(root.to_path_buf(), rel_path),
                entry.content_digest,
                entry.blob_id,
            ))
        },
    )))
}

/// A [`Project`] wrapper that layers an in-memory content overlay on top of a
/// delegate project. Reads consult the overlay first and fall back to the
/// delegate. Used by the LSP server to feed `textDocument/did{Open,Change}`
/// buffer content into the analyzer without writing to disk.
///
/// A buffer outlives the file beneath it: a branch switch, a rebase or a rename
/// deletes the file while the editor still holds (and still edits) its
/// contents, and `didClose` is the only point at which the editor gives it up.
/// This project therefore lists such a path -- the bytes exist, and the buffer
/// is the only place they are -- and resolves every path it serves from a
/// buffer, so the editor can go on editing that document and can finally close
/// it. Delegating both made a buffer that outlived its file serve content
/// nobody could enumerate: an analyzer built over this project skipped it while
/// an incrementally updated one kept it, `didChange` could no longer resolve it,
/// and `didClose` could not clear it, so the buffer leaked for the life of the
/// session.
///
/// Membership stops there. A buffer supplies bytes; it does not overrule the
/// delegate's membership rules. A path the delegate excludes while its file is
/// on disk -- ignored, out of scope -- stays excluded when an editor opens it,
/// exactly as it was before the buffer existed.
pub struct OverlayProject {
    project_reads: ProjectReadSlot,
    view_id: u64,
    /// The overlay content identity published for the map's current revision.
    /// Recomputing it hashes every open buffer, so it is derived once per
    /// accepted edit rather than once per query. The revision is a memo key
    /// only; it never enters the identity.
    overlay_content: Mutex<Option<(u64, Arc<WorkspaceOverlayContent>)>>,
    /// What the overlay remembers about its most recent listing (one, charged
    /// to the retention budget and released on replacement): the delegate pair
    /// it was built from and the buffers the capture admitted. A delegate that
    /// binds by the identity of its own walk recognizes the original pair, not
    /// a copy missing the buffers, and holds that pair only weakly, so the
    /// overlay keeps it alive for as long as the listing lives. Binding the
    /// listing reuses the admitted buffers instead of probing the disk again,
    /// so a file deleted after capture cannot change the bound selection.
    extended_listing: Mutex<Option<ExtendedListing>>,
    /// The budget the retained delegate listing above is charged to, adopted
    /// from the analyzer that captures this project's membership.
    retention_budget: Mutex<Option<crate::retention_budget::RetentionBudget>>,
    delegate: Arc<dyn Project>,
    /// Lock order: when overlay projects are nested, this map's lock is taken
    /// before the delegate's (outer, then inner). `view_stamp` and
    /// `capture_source_overlays` hold this guard while they call the delegate,
    /// and any path that holds both locks must follow that order. The delegate
    /// must never call back into this project or into a query while it is
    /// called under this lock.
    overlays: Arc<RwLock<HashMap<PathBuf, Arc<OverlayEntry>>>>,
    /// Process-local allocator shared by every snapshot descended from this
    /// view. Entry revisions must remain unique even when the live view and an
    /// older request snapshot are both mutated.
    revision_allocator: Arc<AtomicU64>,
    /// Generation published by mutations to this view's map. Unlike the
    /// allocator, a snapshot owns this value so later live edits cannot make
    /// its frozen source look stale midway through a request.
    published_generation: AtomicU64,
    max_overlay_bytes: usize,
    /// Last instant we emitted a rejection log for a given path. Kept on a
    /// separate throttle helper so the per-keystroke read path doesn't
    /// contend with rejection logging on the main overlay lock.
    last_rejection_log: ThrottledLog<PathBuf>,
}

struct ExtendedListing {
    extended: std::sync::Weak<BTreeSet<ProjectFile>>,
    /// The delegate's files, unless the listing is that very allocation (the
    /// holder of the listing then keeps it alive and nothing extra is pinned).
    delegate_files: Option<Arc<BTreeSet<ProjectFile>>>,
    delegate_omissions: Arc<Vec<WorkspaceFileOmission>>,
    admitted_buffers: BTreeSet<ProjectFile>,
    /// Every open buffer at capture; a bind after the set changed is stale.
    open_buffers: BTreeSet<ProjectFile>,
    /// Released when this entry is replaced or dropped; charged when a budget
    /// is adopted if none was yet when the entry was made.
    charge: Option<crate::retention_budget::AllocationCharge>,
}

impl ExtendedListing {
    fn charge_to(&mut self, budget: &crate::retention_budget::RetentionBudget) {
        // The returned listing is charged by the membership holding it; the
        // delegate's own allocation is charged here only when it is distinct.
        let omissions = self.delegate_omissions.capacity()
            * std::mem::size_of::<WorkspaceFileOmission>()
            + self
                .delegate_omissions
                .iter()
                .map(|omission| omission.path.capacity())
                .sum::<usize>();
        let bytes = omissions
            + self
                .delegate_files
                .iter()
                .flat_map(|files| files.iter())
                .chain(self.admitted_buffers.iter())
                .chain(self.open_buffers.iter())
                .map(|file| {
                    std::mem::size_of::<ProjectFile>()
                        + file.root().as_os_str().len()
                        + file.rel_path().as_os_str().len()
                })
                .sum::<usize>();
        self.charge = Some(crate::retention_budget::AllocationCharge::acquire_required(
            budget, bytes,
        ));
    }
}

#[derive(Debug)]
struct OverlayEntry {
    source: Arc<str>,
    revision: OverlayRevision,
    content_digest: [u8; 32],
    blob_id: Oid,
}

impl OverlayEntry {
    fn snapshot(&self) -> ProjectSourceSnapshot {
        ProjectSourceSnapshot {
            source: Arc::clone(&self.source),
            oid: self.blob_id,
            origin: ProjectSourceOrigin::Overlay(self.revision),
        }
    }
}

impl OverlayProject {
    pub fn new(delegate: Arc<dyn Project>) -> Self {
        Self::with_max_bytes(delegate, DEFAULT_MAX_OVERLAY_BYTES)
    }

    /// Construct with a custom per-overlay size cap. Reserved for tests and
    /// future tuning; production LSP wiring uses [`Self::new`].
    pub fn with_max_bytes(delegate: Arc<dyn Project>, max_overlay_bytes: usize) -> Self {
        Self {
            project_reads: ProjectReadSlot::default(),
            view_id: next_project_view_id(),
            overlay_content: Mutex::new(None),
            extended_listing: Mutex::new(None),
            retention_budget: Mutex::new(None),
            delegate,
            overlays: Arc::new(RwLock::new(HashMap::new())),
            revision_allocator: Arc::new(AtomicU64::new(0)),
            published_generation: AtomicU64::new(0),
            max_overlay_bytes,
            last_rejection_log: ThrottledLog::new(
                OVERLAY_REJECTION_LOG_THROTTLE,
                OVERLAY_REJECTION_LOG_MAX_ENTRIES,
            ),
        }
    }

    fn next_revision(&self) -> OverlayRevision {
        let previous = self
            .revision_allocator
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current.checked_add(1)
            })
            .expect("overlay revision space exhausted");
        OverlayRevision::from_monotonic_counter(
            previous
                .checked_add(1)
                .expect("successful overlay revision update cannot overflow"),
        )
    }

    /// Capture an independent read view of the current overlays.
    ///
    /// Subsequent editor changes mutate the live project's map without changing this
    /// snapshot, allowing background requests to use one coherent source generation.
    pub fn snapshot(&self) -> Self {
        let _project_read = self.project_reads.overlays(self.as_project());
        let overlays = self.overlays.read().expect("overlay lock poisoned");
        let frozen_overlays = overlays.clone();
        let frozen_generation = self.published_generation.load(Ordering::Acquire);
        let content = overlay_content_for(self.delegate.root(), &frozen_overlays);
        super::project_reads::publish_overlays(&Some(content));
        Self {
            project_reads: ProjectReadSlot::default(),
            view_id: next_project_view_id(),
            overlay_content: Mutex::new(None),
            extended_listing: Mutex::new(None),
            retention_budget: Mutex::new(None),
            delegate: Arc::clone(&self.delegate),
            overlays: Arc::new(RwLock::new(frozen_overlays)),
            revision_allocator: Arc::clone(&self.revision_allocator),
            published_generation: AtomicU64::new(frozen_generation),
            max_overlay_bytes: self.max_overlay_bytes,
            last_rejection_log: ThrottledLog::new(
                OVERLAY_REJECTION_LOG_THROTTLE,
                OVERLAY_REJECTION_LOG_MAX_ENTRIES,
            ),
        }
    }

    /// Replace (or insert) the overlay for `abs_path`. Returns `true` when
    /// the overlay was stored and `false` when it was rejected because
    /// `content` exceeded the configured per-overlay byte cap; in the reject
    /// case any prior overlay for the path is cleared so subsequent reads
    /// fall through to disk rather than serving stale content.
    pub fn set(&self, abs_path: PathBuf, content: String) -> bool {
        let abs_path = abs_path.normalize();
        if content.len() > self.max_overlay_bytes {
            self.log_rejection(&abs_path, content.len());
            // Drop any stale overlay so reads return disk content rather than
            // a now-misleading older version of the buffer.
            self.remove_overlay_with_revision_hook(&abs_path, || {});
            return false;
        }
        let mut overlays = self.overlays.write().expect("overlay lock poisoned");
        let revision = self.next_revision();
        overlays.insert(
            abs_path,
            Arc::new(OverlayEntry {
                content_digest: crate::analyzer::canonical_hash::sha256_bytes(content.as_bytes()),
                blob_id: Oid::hash_object(ObjectType::Blob, content.as_bytes())
                    .expect("hashing installed overlay"),
                source: Arc::from(content),
                revision,
            }),
        );
        self.published_generation
            .store(revision.get(), Ordering::Release);
        true
    }

    /// Remove an overlay, if present. Returns `true` when an overlay was
    /// actually removed — callers use this to decide whether reparse is needed.
    pub fn clear(&self, abs_path: &Path) -> bool {
        let abs_path = abs_path.to_path_buf().normalize();
        self.remove_overlay_with_revision_hook(&abs_path, || {})
    }

    fn remove_overlay_with_revision_hook(
        &self,
        abs_path: &Path,
        before_revision: impl FnOnce(),
    ) -> bool {
        let mut overlays = self.overlays.write().expect("overlay lock poisoned");
        let removed = overlays.remove(abs_path).is_some();
        if removed {
            // Publish the generation while the changed map is still hidden by
            // the write guard. Readers can observe either the old map and old
            // generation or the new map and new generation, never the removed
            // overlay under the old generation.
            before_revision();
            let revision = self.next_revision();
            self.published_generation
                .store(revision.get(), Ordering::Release);
        }
        removed
    }

    /// Drop every overlay. Not invoked by the LSP today; reserved for future
    /// session-reset paths.
    pub fn clear_all(&self) {
        let mut overlays = self.overlays.write().expect("overlay lock poisoned");
        if !overlays.is_empty() {
            overlays.clear();
            let revision = self.next_revision();
            self.published_generation
                .store(revision.get(), Ordering::Release);
        }
    }

    /// The buffers this project serves, as project files.
    ///
    /// An overlay is keyed by absolute path and installed by a caller that
    /// resolved it through this project, so in practice every key is under the
    /// root; a key that is not belongs to no workspace-relative path and is
    /// dropped rather than guessed at.
    fn overlay_project_files(&self) -> Vec<ProjectFile> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        let root = self.delegate.root();
        self.overlays
            .read()
            .expect("overlay lock poisoned")
            .keys()
            .filter_map(|abs_path| {
                let rel_path = abs_path.strip_prefix(root).ok()?;
                Some(ProjectFile::new(root.to_path_buf(), rel_path))
            })
            .collect()
    }

    /// The buffers among `candidates` this project must name itself, because
    /// `listed` does not name them and the delegate has no file there.
    ///
    /// This is the type's membership rule in one place: the existence probe is
    /// what keeps a buffer from carrying an ignored or out-of-scope path into
    /// the workspace, and it runs only for a path the delegate's own answer
    /// left out -- in a session whose files are all saved, none of them.
    fn buffers_missing_from<'a>(
        candidates: impl IntoIterator<Item = ProjectFile> + 'a,
        listed: &'a BTreeSet<ProjectFile>,
    ) -> impl Iterator<Item = ProjectFile> + 'a {
        Self::buffers_missing_on_disk(candidates.into_iter().filter(|file| !listed.contains(file)))
    }

    /// Freeze the disk-absence part of overlay admission at capture time.
    /// Selection can later union these candidates without reading the disk.
    fn buffers_missing_on_disk(
        candidates: impl IntoIterator<Item = ProjectFile>,
    ) -> impl Iterator<Item = ProjectFile> {
        candidates.into_iter().filter(|file| !file.exists())
    }

    /// Remember the delegate pair and the admitted buffers under a listing
    /// this overlay produced; only the most recent listing is kept, and it is
    /// charged to the adopted retention budget until replaced.
    fn remember_listing(
        &self,
        listing: &Arc<BTreeSet<ProjectFile>>,
        delegate: SharedWorkspaceFileListing,
        admitted_buffers: BTreeSet<ProjectFile>,
        open_buffers: BTreeSet<ProjectFile>,
    ) {
        let (delegate_files, delegate_omissions) = delegate;
        let mut entry = ExtendedListing {
            extended: Arc::downgrade(listing),
            delegate_files: (!Arc::ptr_eq(listing, &delegate_files)).then_some(delegate_files),
            delegate_omissions,
            admitted_buffers,
            open_buffers,
            charge: None,
        };
        if let Some(budget) = self
            .retention_budget
            .lock()
            .expect("overlay retention budget poisoned")
            .as_ref()
        {
            entry.charge_to(budget);
        }
        *self
            .extended_listing
            .lock()
            .expect("overlay extended listing poisoned") = Some(entry);
    }

    fn overlay_entry(&self, file: &ProjectFile) -> Option<Arc<OverlayEntry>> {
        self.project_reads.overlay(
            self.as_project(),
            file,
            || {
                self.overlays
                    .read()
                    .expect("overlay lock poisoned")
                    .get(&file.abs_path())
                    .cloned()
            },
            |entry| entry.blob_id,
        )
    }

    /// Add the buffers among `candidates` that belong in a `language` listing
    /// to `analyzable`.
    ///
    /// The membership rules stay the delegate's: the language is the path's own,
    /// and a `.bifrostignore` match excludes a buffer exactly as it excludes the
    /// file it shadows.
    fn add_analyzable_overlays(
        &self,
        language: Language,
        candidates: impl IntoIterator<Item = ProjectFile>,
        analyzable: &mut BTreeSet<ProjectFile>,
    ) -> io::Result<()> {
        let additions = Self::buffers_missing_from(
            candidates
                .into_iter()
                .filter(|file| file.language() == language),
            analyzable,
        )
        .map(|file| {
            self.delegate
                .is_bifrostignored(file.rel_path())
                .map(|ignored| (!ignored).then_some(file))
        })
        .collect::<Result<Vec<_>, _>>()?;
        analyzable.extend(additions.into_iter().flatten());
        Ok(())
    }

    /// Emit a single stderr line reporting that `abs_path` was rejected, but
    /// only when we haven't logged for the same path within
    /// [`OVERLAY_REJECTION_LOG_THROTTLE`]. The throttle map is bounded by
    /// [`OVERLAY_REJECTION_LOG_MAX_ENTRIES`]; entries past the throttle
    /// window are pruned when it fills.
    ///
    /// The lock on `last_rejection_log` is dropped before `eprintln!` so
    /// stderr I/O (which can block if redirected) doesn't extend the
    /// critical section.
    fn log_rejection(&self, abs_path: &Path, content_len: usize) {
        let now = Instant::now();
        if self.last_rejection_log.should_log(abs_path, now) {
            eprintln!(
                "[bifrost-lsp] dropping overlay for {}: {} bytes exceeds cap of {} bytes",
                abs_path.display(),
                content_len,
                self.max_overlay_bytes,
            );
        }
    }
}

impl Project for OverlayProject {
    fn preflight_ignore_input_timestamps(
        &self,
        changed: &BTreeSet<ProjectFile>,
        directory_scopes: &BTreeSet<ProjectFile>,
    ) -> Result<IgnoreInputPreflight, InputReceiptUnavailable> {
        self.delegate
            .preflight_ignore_input_timestamps(changed, directory_scopes)
    }

    fn retained_ignore_input_paths(&self) -> Vec<PathBuf> {
        self.delegate.retained_ignore_input_paths()
    }

    fn listing_ignore_inputs_verified(&self, listing: &SharedWorkspaceFileListing) -> bool {
        // Ordinary saved buffers share the delegate's listing handles. A new
        // unsaved buffer extends that listing and is conservatively uncertified.
        self.delegate.listing_ignore_inputs_verified(listing)
    }
    fn retained_ignore_observation(&self) -> RetainedIgnoreObservation {
        self.delegate.retained_ignore_observation()
    }

    fn build_authority(&self) -> ProjectBuildAuthority<'_> {
        self.delegate.build_authority()
    }

    fn directory_entries(&self, parent: &Path) -> io::Result<BTreeSet<ProjectFile>> {
        self.delegate.directory_entries(parent)
    }

    fn view_stamp(&self) -> Option<ProjectViewStamp> {
        let _overlays = self.overlays.read().expect("overlay lock poisoned");
        let own = ProjectViewStamp::own(
            self.view_id,
            self.published_generation.load(Ordering::Acquire),
        );
        self.delegate
            .view_stamp()
            .map(|delegate| own.over(delegate))
    }
    fn file_listing_stamp(&self) -> Option<Vec<ProjectViewStamp>> {
        let _overlays = self.overlays.read().expect("overlay lock poisoned");
        let mut stamps = vec![ProjectViewStamp::own(
            self.view_id,
            self.published_generation.load(Ordering::Acquire),
        )];
        stamps.extend(self.delegate.file_listing_stamp()?);
        Some(stamps)
    }
    fn ignore_rules_digest(&self) -> io::Result<[u8; 32]> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.ignore_rules(self.as_project()));
        self.delegate.ignore_rules_digest()
    }
    fn project_read_slot(&self) -> Option<&ProjectReadSlot> {
        Some(&self.project_reads)
    }
    fn install_read_recorder(&self, capability: ReadCapability) -> bool {
        self.delegate.install_read_recorder(capability.clone());
        self.project_reads.install(capability);
        true
    }
    fn adopt_retention_budget(&self, budget: &crate::retention_budget::RetentionBudget) {
        *self
            .retention_budget
            .lock()
            .expect("overlay retention budget poisoned") = Some(budget.clone());
        // A listing remembered before the budget was known is charged now.
        if let Some(entry) = self
            .extended_listing
            .lock()
            .expect("overlay extended listing poisoned")
            .as_mut()
            .filter(|entry| entry.charge.is_none())
        {
            entry.charge_to(budget);
        }
        self.delegate.adopt_retention_budget(budget);
    }
    fn workspace_file_listing_count(&self) -> usize {
        self.delegate.workspace_file_listing_count()
    }

    /// An overlay supplies bytes, not membership: the session still covers
    /// exactly the workspace slice its delegate covers.
    fn coverage(&self) -> ProjectCoverage {
        self.delegate.coverage()
    }

    fn root(&self) -> &Path {
        self.delegate.root()
    }

    fn workspace_root_for_file(&self, file: &ProjectFile) -> PathBuf {
        self.delegate.workspace_root_for_file(file)
    }

    fn analyzer_languages(&self) -> BTreeSet<Language> {
        self.project_reads
            .languages(self.as_project(), || self.delegate.analyzer_languages())
    }

    fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        self.all_files_shared().map(|files| (*files).clone())
    }

    fn authoritative_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
        let mut files = self.delegate.authoritative_files()?;
        files.extend(self.overlay_project_files());
        Ok(files)
    }

    fn all_files_shared(&self) -> io::Result<Arc<BTreeSet<ProjectFile>>> {
        self.all_files_with_omissions().map(|(files, _)| files)
    }

    fn cached_omissions_if_available(&self) -> io::Result<Option<Arc<Vec<WorkspaceFileOmission>>>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        self.delegate.cached_omissions_if_available()
    }
    fn cached_listing_if_available(&self) -> io::Result<Option<SharedWorkspaceFileListing>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        let Some((files, omissions)) = self.delegate.cached_listing_if_available()? else {
            return Ok(None);
        };
        let additions: Vec<ProjectFile> =
            Self::buffers_missing_from(self.overlay_project_files(), &files).collect();
        if additions.is_empty() {
            return Ok(Some((files, omissions)));
        }
        let mut extended = (*files).clone();
        extended.extend(additions);
        Ok(Some((Arc::new(extended), omissions)))
    }
    fn cached_analyzable_files_from(
        &self,
        files: &BTreeSet<ProjectFile>,
        language: Language,
    ) -> io::Result<Option<BTreeSet<ProjectFile>>> {
        let _project_read = listing_read(self);
        self.delegate.cached_analyzable_files_from(files, language)
    }
    fn all_files_with_omissions(&self) -> io::Result<SharedWorkspaceFileListing> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        self.all_files_with_ignore_observation()
            .map(|observed| observed.listing)
    }

    /// Binds the delegate's own listing, wrapped in this project's overlay
    /// selection: the pair this overlay itself produces, whose only additions
    /// to the delegate's walk are open buffers missing from disk. The
    /// delegate binds what is left after removing those additions, and the
    /// selection admits buffers by the same rule as a fresh acquisition, so a
    /// saved source the delegate excludes stays excluded. Any other pair is
    /// foreign and refused.
    fn bind_listing(
        &self,
        listing: &SharedWorkspaceFileListing,
    ) -> io::Result<ObservedWorkspaceFileListing> {
        let overlays: BTreeSet<_> = self.overlay_project_files().into_iter().collect();
        // The listing this overlay produced: bind the delegate pair it was
        // built from, with the buffers its capture admitted, never a fresh
        // disk probe that could disagree with the capture.
        let remembered = self
            .extended_listing
            .lock()
            .expect("overlay extended listing poisoned")
            .as_ref()
            .filter(|held| {
                held.extended
                    .upgrade()
                    .is_some_and(|files| Arc::ptr_eq(&files, &listing.0))
                    && Arc::ptr_eq(&held.delegate_omissions, &listing.1)
            })
            .map(|held| {
                (
                    (
                        held.delegate_files
                            .clone()
                            .unwrap_or_else(|| Arc::clone(&listing.0)),
                        Arc::clone(&held.delegate_omissions),
                    ),
                    held.admitted_buffers.clone(),
                    held.open_buffers.clone(),
                )
            });
        let (delegate_pair, captured_buffers) = match remembered {
            // The buffers open now must be the ones the capture saw: a buffer
            // closed or opened since changes what the listing can supply.
            Some((_, _, open)) if open != overlays => return Err(stale_listing_error()),
            Some((pair, buffers, _)) => (pair, Some(buffers)),
            None => {
                // Not a listing this overlay remembers: its additions are the
                // open buffers missing from disk right now.
                let own_additions: BTreeSet<_> =
                    Self::buffers_missing_on_disk(overlays.iter().cloned())
                        .filter(|file| listing.0.contains(file))
                        .collect();
                let pair = if own_additions.is_empty() {
                    (Arc::clone(&listing.0), Arc::clone(&listing.1))
                } else {
                    (
                        Arc::new(listing.0.difference(&own_additions).cloned().collect()),
                        Arc::clone(&listing.1),
                    )
                };
                (pair, None)
            }
        };
        let bound = self.delegate.bind_listing(&delegate_pair)?;
        // A custom delegate's captured decisions cover only the files it was
        // given. A buffer outside them has no captured decision, and judging it
        // by live rules could select differently than the capture did, so the
        // bind is refused and the caller takes its own acquisition. (A rule
        // matcher decides any file, so its selection always covers the buffers.)
        if matches!(
            &bound.selection,
            CapturedWorkspaceSelection::Observed { files, .. } if !overlays.is_subset(files)
        ) {
            return Err(stale_listing_error());
        }
        let (files, omissions) = bound.listing;
        let missing: BTreeSet<_> = match captured_buffers {
            Some(buffers) => buffers,
            None => Self::buffers_missing_on_disk(overlays.into_iter().filter(|file| {
                !files.contains(file)
                    || (file.language() != Language::None
                        && matches!(
                            bound.selection.selection_hint(file),
                            CapturedSelectionHint::Other
                        ))
            }))
            .collect(),
        };
        let additions: Vec<_> = missing.difference(&files).cloned().collect();
        let files = if additions.is_empty() {
            files
        } else {
            let mut extended = (*files).clone();
            extended.extend(additions);
            Arc::new(extended)
        };
        if *files != *listing.0 {
            return Err(stale_listing_error());
        }
        Ok(ObservedWorkspaceFileListing {
            selection: CapturedWorkspaceSelection::Overlay {
                delegate: Box::new(bound.selection),
                overlays: missing,
            },
            // The supplied pair itself, so it binds again.
            listing: (Arc::clone(&listing.0), omissions),
            ignore_observation: bound.ignore_observation,
        })
    }

    fn all_files_with_ignore_observation_for(
        &self,
        additional_files: &BTreeSet<ProjectFile>,
    ) -> io::Result<ObservedWorkspaceFileListing> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        let overlays: BTreeSet<_> = self.overlay_project_files().into_iter().collect();
        let selection_additions: BTreeSet<_> = overlays.union(additional_files).cloned().collect();
        let observed = self.delegate.all_files_with_ignore_observation()?;
        let observed = if selection_additions.is_subset(&observed.listing.0) {
            // The no-argument owner already certified every requested path.
            observed
        } else {
            // Keep the full request: a second capture can lose a path that was
            // listed in the first, so it must certify that path as well.
            drop(observed);
            self.delegate
                .all_files_with_ignore_observation_for(&selection_additions)?
        };
        let (files, omissions) = observed.listing;
        let ignore_observation = observed.ignore_observation;
        // Probe each buffer once: a save between independent listing and
        // selection probes must not produce a mixed capture. A cached listing
        // may still name a deleted path, so freeze disk absence before taking
        // the inventory difference; selection unions the whole frozen set.
        // An already-listed, selected overlay is in the union regardless of
        // disk state, including explicit Git sources with no worktree file.
        // A rule selecting an unlisted path does not admit it to inventory.
        // Listed non-source buffers cannot affect inventory or source selection.
        let has_buffers = !overlays.is_empty();
        let open_buffers = overlays.clone();
        let missing: BTreeSet<_> =
            Self::buffers_missing_on_disk(overlays.into_iter().filter(|file| {
                !files.contains(file)
                    || (file.language() != Language::None
                        && matches!(
                            observed.selection.selection_hint(file),
                            CapturedSelectionHint::Other
                        ))
            }))
            .collect();
        let additions: Vec<_> = missing.difference(&files).cloned().collect();
        let admitted_buffers = missing.clone();
        let selection = CapturedWorkspaceSelection::Overlay {
            delegate: Box::new(observed.selection),
            overlays: missing,
        };
        // Nothing to add is the ordinary case -- every open buffer has its file
        // on disk -- and the delegate's listing is the one every other reader of
        // this generation shares. Copying it per call to add nothing would make
        // a whole-workspace clone the price of holding a buffer open.
        if !has_buffers {
            // No open buffer: a remembered listing would only pin the old pair.
            *self
                .extended_listing
                .lock()
                .expect("overlay extended listing poisoned") = None;
        }
        if additions.is_empty() {
            super::project_reads::publish_captured_file_set(self, &files, &selection)?;
            if has_buffers {
                self.remember_listing(
                    &files,
                    (Arc::clone(&files), Arc::clone(&omissions)),
                    admitted_buffers,
                    open_buffers,
                );
            }
            return Ok(ObservedWorkspaceFileListing {
                selection,
                listing: (files, omissions),
                ignore_observation,
            });
        }
        let mut extended = (*files).clone();
        extended.extend(additions);
        super::project_reads::publish_captured_file_set(self, &extended, &selection)?;
        let extended = Arc::new(extended);
        self.remember_listing(
            &extended,
            (Arc::clone(&files), Arc::clone(&omissions)),
            admitted_buffers,
            open_buffers,
        );
        Ok(ObservedWorkspaceFileListing {
            selection,
            listing: (extended, omissions),
            ignore_observation,
        })
    }

    fn has_directory(&self, rel_path: &Path) -> bool {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.directory(self.as_project(), rel_path));
        if self.delegate.has_directory(rel_path) {
            publish_directory(true);
            return true;
        }
        // `false` is the authoritative half of this answer -- no workspace file
        // lives beneath `rel_path` -- so a buffer under a directory the
        // delegate no longer has must still make it `true`. `true` needs no
        // existence probe: it only means a listing is worth computing, and that
        // listing applies the membership rule.
        let prefix = self.delegate.root().join(rel_path);
        let exists = self
            .overlays
            .read()
            .expect("overlay lock poisoned")
            .keys()
            .any(|abs_path| {
                abs_path
                    .strip_prefix(&prefix)
                    .is_ok_and(|remainder| remainder.components().next().is_some())
            });
        publish_directory(exists);
        exists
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
        let mut analyzable = self.delegate.analyzable_files_from(files, language)?;
        // A caller-owned listing is filtered, not extended: a buffer belongs in
        // the answer only when the caller's set already names it (which a
        // listing from this project does). The delegate is asked first and the
        // buffers are re-added afterwards because a delegate that does not
        // implement this hook answers from its own disk listing, where a path
        // whose file is gone cannot appear.
        self.add_analyzable_overlays(
            language,
            self.overlay_project_files()
                .into_iter()
                .filter(|file| files.contains(file)),
            &mut analyzable,
        )?;
        publish_file_set(self, files)?;
        Ok(analyzable)
    }

    fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.path(self.as_project(), rel_path));
        if let Some(file) = self.delegate.file_by_rel_path(rel_path) {
            return Some(file);
        }
        let file = ProjectFile::new(self.delegate.root().to_path_buf(), rel_path.to_path_buf());
        super::project_reads::observed_overlay_membership().then_some(file)
    }

    fn file_by_abs_path(&self, abs_path: &Path) -> Option<ProjectFile> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.absolute_path(self.as_project(), abs_path));
        if let Some(file) = self.delegate.file_by_abs_path(abs_path) {
            return Some(file);
        }
        let rel_path = relative_path_under_root(abs_path, self.delegate.root())?;
        self.file_by_rel_path(&rel_path)
    }

    fn file_by_abs_path_allow_missing(&self, abs_path: &Path) -> Option<ProjectFile> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.absolute_path(self.as_project(), abs_path));
        self.delegate.file_by_abs_path_allow_missing(abs_path)
    }

    fn persistence_root(&self) -> Option<&Path> {
        self.delegate.persistence_root()
    }

    fn is_gitignored(&self, rel_path: &Path) -> bool {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.git_ignore(self.as_project(), rel_path));
        self.delegate.is_gitignored(rel_path)
    }

    fn ignore_observation_for_files(
        &self,
        files: &BTreeSet<ProjectFile>,
    ) -> Result<IgnoreObservation, IgnoreObservationError> {
        let mut observation = self.delegate.ignore_observation_for_files(files)?;
        let overlays = self.overlay_project_files();
        let candidates = files
            .iter()
            .zip(&observation.ignored)
            .filter(|(file, ignored)| {
                !**ignored && file.language() != Language::None && overlays.contains(file)
            })
            .map(|(file, _)| file.clone());
        let additions: Vec<_> =
            Self::buffers_missing_from(candidates, &observation.selected).collect();
        observation.selected.extend(additions);
        Ok(observation)
    }

    fn is_bifrostignored(&self, rel_path: &Path) -> Result<bool, IgnoreObservationError> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.ignore_rules(self.as_project()));
        self.delegate.is_bifrostignored(rel_path)
    }

    fn probe_exact_path_absence(&self, rel_path: &Path) -> ProjectPathAbsence {
        let file = ProjectFile::new(self.root().to_path_buf(), rel_path.to_path_buf());
        if self.has_overlay(&file) {
            return ProjectPathAbsence::PresentOrUnproven;
        }
        let target_key = probe_case_fold_key(&rel_path.to_string_lossy().replace('\\', "/"));
        if self.overlay_project_files().iter().any(|overlaid| {
            probe_case_fold_key(&overlaid.rel_path().to_string_lossy().replace('\\', "/"))
                == target_key
        }) {
            return ProjectPathAbsence::PresentOrUnproven;
        }
        self.delegate.probe_exact_path_absence(rel_path)
    }

    fn invalidate_cached_file_listing(&self) {
        self.delegate.invalidate_cached_file_listing();
    }

    fn revalidate_symlink_omissions(&self, changed: &BTreeSet<ProjectFile>) {
        self.delegate.revalidate_symlink_omissions(changed);
    }

    fn has_exact_directory_entry(&self, file: &ProjectFile) -> std::io::Result<bool> {
        self.delegate.has_exact_directory_entry(file)
    }

    fn update_cached_listing_for_resolved_path(&self, file: &ProjectFile) -> bool {
        self.delegate.update_cached_listing_for_resolved_path(file)
    }

    fn update_cached_listing_for_path(&self, rel_path: &Path) -> bool {
        self.delegate.update_cached_listing_for_path(rel_path)
    }

    fn update_cached_listing_for_removed_paths(&self, files: &[ProjectFile]) -> bool {
        self.delegate.update_cached_listing_for_removed_paths(files)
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
        self.project_reads.source(
            self.as_project(),
            file,
            || {
                if let Some(entry) = self.overlay_entry(file) {
                    return Ok(ProjectFileSnapshot {
                        bytes: entry.source.as_bytes().to_vec(),
                        oid: entry.blob_id,
                        origin: ProjectSourceOrigin::Overlay(entry.revision),
                    });
                }
                self.delegate.read_file_snapshot(file)
            },
            |snapshot| Some(snapshot.oid()),
        )
    }

    // Overlay source reads share the entry's source allocation (the atomic
    // overlay reuse contract); only authority keys need the raw-bytes path.
    fn read_source_snapshot(&self, file: &ProjectFile) -> io::Result<ProjectSourceSnapshot> {
        self.project_reads.source(
            self.as_project(),
            file,
            || {
                if let Some(entry) = self.overlay_entry(file) {
                    return Ok(entry.snapshot());
                }
                self.delegate.read_source_snapshot(file)
            },
            |source| Some(source.oid()),
        )
    }

    fn read_source_snapshot_limited(
        &self,
        file: &ProjectFile,
        max_bytes: usize,
    ) -> io::Result<Option<ProjectSourceSnapshot>> {
        self.project_reads.source(
            self.as_project(),
            file,
            || {
                let entry = self.overlay_entry(file);
                if let Some(entry) = entry {
                    return Ok((entry.source.len() <= max_bytes).then(|| entry.snapshot()));
                }
                self.delegate.read_source_snapshot_limited(file, max_bytes)
            },
            |source| source.as_ref().map(ProjectSourceSnapshot::oid),
        )
    }

    fn has_overlay(&self, file: &ProjectFile) -> bool {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.overlay_membership(self.as_project(), file.rel_path()));
        let answer = {
            self.overlays
                .read()
                .expect("overlay lock poisoned")
                .contains_key(&file.abs_path())
        };
        super::project_reads::publish_overlay_membership(answer);
        answer
    }

    fn overlay_content(&self) -> Option<Arc<WorkspaceOverlayContent>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.overlays(self.as_project()));
        let answer = 'answer: {
            let mut memo = self
                .overlay_content
                .lock()
                .expect("overlay content memo poisoned");
            let overlays = self.overlays.read().expect("overlay lock poisoned");
            let revision = self.published_generation.load(Ordering::Acquire);
            if let Some((memoized_revision, content)) = memo.as_ref()
                && *memoized_revision == revision
            {
                break 'answer Some(Arc::clone(content));
            }
            let content = overlay_content_for(self.delegate.root(), &overlays);
            *memo = Some((revision, Arc::clone(&content)));
            Some(content)
        };
        super::project_reads::publish_overlays(&answer);
        answer
    }

    fn capture_source_overlays(&self) -> io::Result<Arc<PinnedSourceOverlayView>> {
        // One instant across the chain. This project's read guard is held while
        // the delegate is captured (lock order outer, then inner; the delegate
        // never calls back into this project), so no edit to this project
        // interleaves with the delegate capture and both pin together. An
        // unsupported delegate fails the capture here rather than yield a view
        // that silently lacks its overlays.
        let overlays = self.overlays.read().expect("overlay lock poisoned");
        let beneath = self.delegate.capture_source_overlays()?;
        // Inherited entries first, then this project's, which win a shared
        // path. Entries are immutable shared allocations: cloning them reads
        // and hashes no source, and nothing is published to the project-read
        // receipt, because a request calls this while it holds its entry map.
        let mut entries = beneath.entries.clone();
        entries.extend(
            overlays
                .iter()
                .map(|(path, entry)| (path.clone(), Arc::clone(entry))),
        );
        drop(overlays);
        let content = overlay_content_for(self.delegate.root(), &entries);
        Ok(PinnedSourceOverlayView::new(Some(content), entries))
    }

    fn analysis_generation(&self) -> u64 {
        self.published_generation.load(Ordering::Acquire)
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

/// Establish old ignore-input timestamps inside an owned temporary parent.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn age_ignore_test_inputs(root: &Path) {
    // Callers own root's temporary parent and every child below it.
    let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
    // Timestamps only need a handle, not write access: on Unix the owner may
    // set them through a read-only handle, and on Windows FILE_WRITE_ATTRIBUTES
    // (with FILE_FLAG_BACKUP_SEMANTICS for directories) suffices. Opening for
    // write would fail on read-only files such as git loose objects (#13358).
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.access_mode(0x100).custom_flags(0x02000000);
    }
    let mut pending = vec![root.parent().unwrap().to_path_buf()];
    while let Some(path) = pending.pop() {
        for entry in std::fs::read_dir(&path).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file() && entry.metadata().unwrap().modified().unwrap() != old {
                options
                    .open(entry.path())
                    .unwrap()
                    .set_modified(old)
                    .unwrap();
            }
        }
        if std::fs::metadata(&path).unwrap().modified().unwrap() != old {
            options.open(path).unwrap().set_modified(old).unwrap();
        }
    }
    // Unix ctime cannot be backdated; establish a quiet capture window.
    std::thread::sleep(std::time::Duration::from_millis(2100));
}

#[cfg(test)]
mod tests {
    use brokk_bifrost_test_macros::hardwon;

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
                let (files, _) = old_project.all_files_with_omissions().unwrap();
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
        let (files, omissions) = project.all_files_with_omissions().unwrap();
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
            let listing = collect_workspace_listing(&root).unwrap();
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
        let listing = collect_workspace_listing(&root).unwrap();
        let inputs = listing.ignore_inputs.as_ref().unwrap();
        assert!(inputs.valid().unwrap());
        assert!(run_git(
            &root,
            &["symbolic-ref", "HEAD", "refs/heads/other"]
        ));
        assert!(!inputs.valid().unwrap(), "a branch switch changes onbranch");
        age_ignore_test_inputs(&root);
        let listing = collect_workspace_listing(&root).unwrap();
        assert!(listing.ignore_inputs.as_ref().unwrap().valid().unwrap());
        // A detached HEAD never matches; it is still a different HEAD.
        assert!(run_git(
            &root,
            &["commit", "-q", "--allow-empty", "-m", "x"]
        ));
        age_ignore_test_inputs(&root);
        let listing = collect_workspace_listing(&root).unwrap();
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
        let listing = collect_workspace_listing(&root).unwrap();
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
                    collect_workspace_listing(&root)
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
            let listing = collect_workspace_listing(&linked).unwrap();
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
            let listing = collect_workspace_listing(&linked).unwrap();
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
        let listing = collect_workspace_listing(&root).unwrap();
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
                let listing = collect_workspace_listing(&root).unwrap();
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
                let refreshed = collect_workspace_listing(&root).unwrap();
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
        collect_workspace_listing(&root).unwrap()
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
        let expected_files = collect_workspace_files_once(&root, None).unwrap().files;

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
        let listing = collect_workspace_listing(&root).unwrap();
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
        let listing = collect_workspace_listing(&root).unwrap();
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
            collect_workspace_listing(&root)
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
        assert!(Arc::ptr_eq(
            &cache.cached.lock().unwrap().as_ref().unwrap().files,
            &listing.0
        ));
        assert_eq!(listing.0.len(), 2002);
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
        assert!(Arc::ptr_eq(
            &cache.cached.lock().unwrap().as_ref().unwrap().files,
            &listing.0
        ));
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
                .candidate_directories(&root, |_| true)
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
                .0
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
        assert!(Arc::ptr_eq(&initial.0, &refreshed.0));
        assert!(Arc::ptr_eq(&initial.1, &refreshed.1));
        assert_eq!(
            cache
                .membership_point_observation(&initial)
                .unwrap()
                .lineage,
            before
        );

        // Missing certification still forces a walk, but a successful equal
        // re-observation refreshes the same listing state and input slot.
        cache.cached.lock().unwrap().as_mut().unwrap().ignore_inputs = Err(
            ignore_inputs::unavailable(&root, "test unavailable observation"),
        );
        assert!(cache.membership_point_observation(&initial).is_none());
        assert!(!cache.receipt_structurally_unknown());
        cache.revalidate_symlink_omissions(&BTreeSet::new());
        cache.listing().unwrap();
        assert_eq!(cache.walk_count(), 3);
        assert_eq!(
            cache
                .membership_point_observation(&initial)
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
        assert!(!changed.0.contains(&ProjectFile::new(&root, "main.rs")));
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
        let (files, omissions) = project.all_files_with_omissions().unwrap();
        assert!(omissions.is_empty(), "{omissions:?}");
        assert!(
            super::super::project_reads::file_set_receipt(&project, &files)
                .unwrap()
                .incomplete
                .is_none()
        );
        std::os::unix::fs::symlink("ignored/missing", root.join("visible-link")).unwrap();
        cache.invalidate();
        let (_, omissions) = project.all_files_with_omissions().unwrap();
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
                .into_observation(&captured.listing.0)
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
    use std::sync::mpsc;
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
        let (_, omissions) = project.all_files_with_omissions().unwrap();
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
        assert_eq!(ignored, vec![true, true, false]);
        assert!(
            selected.contains(&ProjectFile::new(root.clone(), "first/nested/c.cc")),
            "the nested root selects what its parent's rules hide"
        );

        std::fs::remove_file(second.join(BIFROST_IGNORE_FILE_NAME)).ok();
        write_file(&second, BIFROST_IGNORE_FILE_NAME, "b.cc\n");
        project.invalidate_cached_file_listing();
        let (ignored, _, after) = observe(&project);
        assert_eq!(ignored, vec![true, true, true]);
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
        let (_, omissions) = project.all_files_with_omissions().unwrap();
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
        let error = link.read_to_string().unwrap_err();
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
        let project = MultiRootProject {
            project_reads: ProjectReadSlot::default(),
            root: root.clone(),
            roots: children,
            languages: BTreeSet::new(),
            persistence_dir: None,
            listing_parts: Arc::new(Mutex::new(MultiRootListingState::default())),
        };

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
                .1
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
        "#2770: scoped sessions hid that query results covered only a subset of the workspace"
    )]
    #[test]
    fn overlay_project_reports_its_delegate_coverage() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let files = FileSetProject::new(&root, ["a.rs", "b.rs", "nested/c.rs"].map(PathBuf::from));
        let overlay = OverlayProject::new(Arc::new(files));

        assert_eq!(
            ProjectCoverage::Subset(SubsetCoverage { files: 3 }),
            overlay.coverage()
        );

        // A buffer supplies bytes, not membership, so opening one does not
        // change what slice of the workspace the session covers.
        assert!(overlay.set(root.join("a.rs"), "fn a() {}".to_string()));
        assert_eq!(
            ProjectCoverage::Subset(SubsetCoverage { files: 3 }),
            overlay.coverage()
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
            advertised: Mutex<Option<Arc<WorkspaceOverlayContent>>>,
            probe_frames: Mutex<Vec<(bool, bool)>>,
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
            // Advertises what the test sets and records the frame it is probed in.
            fn overlay_content(&self) -> Option<Arc<WorkspaceOverlayContent>> {
                self.probe_frames.lock().unwrap().push((
                    crate::analyzer::project_reads::project_reads_suppressed(),
                    crate::analyzer::project_reads::project_getter_in_progress(),
                ));
                self.advertised.lock().unwrap().clone()
            }
        }

        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let file = write_file(&root, "Custom.java", "class Disk {}");
        let project = CustomSourceProject {
            delegate: TestProject::new(&root, Language::Java),
            reads: AtomicUsize::new(0),
            advertised: Mutex::new(None),
            probe_frames: Mutex::new(Vec::new()),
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

        // Default overlay capture of a custom project. Nothing advertised pins
        // an empty view; an advertised set it cannot pin fails closed. The
        // probe runs in a suppressed, nested read frame, and an outer read's
        // receipt survives it (the sentinel is cached in the receipt, so only a
        // wiped or replaced receipt would recompute it from the now-absent path).
        use crate::analyzer::project_reads::{WorkspacePathKind, observed_path_kind};
        let sentinel = write_file(&root, "sentinel.txt", "present");
        assert_eq!(
            observed_path_kind(sentinel.root(), sentinel.rel_path()),
            WorkspacePathKind::File
        );
        std::fs::remove_file(sentinel.abs_path()).unwrap();
        let empty = project.capture_source_overlays().unwrap();
        assert!(empty.content().is_none() && empty.source_snapshot(&file).is_none());
        *project.advertised.lock().unwrap() = Some(Arc::new(WorkspaceOverlayContent::new([(
            file.clone(),
            [7; 32],
            Oid::hash_object(ObjectType::Blob, b"class Overlay {}").unwrap(),
        )])));
        let error = project.capture_source_overlays().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert_eq!(
            *project.probe_frames.lock().unwrap(),
            [(true, true), (true, true)],
            "each probe is suppressed and nested, so no recorder callback can fire"
        );
        assert!(
            !crate::analyzer::project_reads::project_reads_suppressed()
                && !crate::analyzer::project_reads::project_getter_in_progress(),
            "the caller's read frame is restored"
        );
        assert_eq!(
            observed_path_kind(sentinel.root(), sentinel.rel_path()),
            WorkspacePathKind::File,
            "the outer read's receipt survives the probe"
        );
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
        let owned = AnalyzerOwnedPaths::with_cache_dir(&root, override_dir.clone());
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
        let (files, omissions) = project.all_files_with_omissions().unwrap();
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
        assert!(!listing.0.contains(&replaced));
        assert!(listing.1.iter().any(|omission| {
            omission.path == Path::new("replaced.rs")
                && omission.reason == WorkspaceFileOmissionReason::DanglingSymlink
        }));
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
        assert!(!listing.0.contains(&replaced));
        assert!(
            listing
                .0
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
        assert!(!listing.0.contains(&child));
        assert!(listing.0.contains(&replacement));
        assert!(listing.0.contains(&ProjectFile::new(&root, "kept.rs")));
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
        assert!(!listing.0.contains(&child));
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
                .1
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
                .1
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
                .0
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
        assert!(!listing.0.contains(&last));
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

    fn omissions_by_path(
        omissions: &[WorkspaceFileOmission],
    ) -> Vec<(PathBuf, WorkspaceFileOmissionReason)> {
        let mut omissions: Vec<_> = omissions
            .iter()
            .map(|omission| (omission.path.clone(), omission.reason))
            .collect();
        omissions.sort_by(|left, right| left.0.cmp(&right.0));
        omissions
    }

    fn identity_of(root: &Path) -> crate::gitblob::WorkingTreeIdentity {
        crate::gitblob::working_tree_identity(&git2::Repository::open(root).unwrap()).unwrap()
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11890: a Windows verbatim identity workdir made the identity listing empty"
    )]
    fn identity_listing_matches_the_workspace_listing() {
        // The project root is the plain normalized spelling. The identity is
        // opened through the temporary directory's own spelling, which is a
        // symbolic link on macOS and canonicalizes to a verbatim `\\?\` path
        // on Windows; the two must still describe the same files.
        let temp = TempDir::new().unwrap();
        #[cfg(windows)]
        assert!(
            temp.path()
                .canonicalize()
                .unwrap()
                .to_string_lossy()
                .starts_with(r"\\?\"),
            "Windows canonicalizes to a verbatim path, the spelling this test pins"
        );
        let repo = crate::gitblob::test_repo::init_repo(temp.path());
        write_file(temp.path(), "package.json", "{}\n");
        write_file(temp.path(), "package-lock.json", "{}\n");
        write_file(temp.path(), "deleted.json", "{}\n");
        write_file(temp.path(), ".gitignore", "ignored/\n");
        write_file(temp.path(), "ignored/package.json", "{}\n");
        crate::gitblob::test_repo::commit_all(&repo, "init");
        write_file(temp.path(), "package.json", "{\"changed\":true}\n");
        std::fs::remove_file(temp.path().join("deleted.json")).unwrap();
        write_file(temp.path(), "untracked.json", "{}\n");
        write_file(temp.path(), ".bifrost/cache/package.json", "{}\n");
        #[cfg(unix)]
        {
            std::fs::create_dir_all(temp.path().join("dir")).unwrap();
            std::os::unix::fs::symlink("dir", temp.path().join("dir-link")).unwrap();
            std::os::unix::fs::symlink("package.json", temp.path().join("file-link")).unwrap();
        }
        let project = FilesystemProject::new(temp.path()).unwrap();
        let identity = identity_of(temp.path());

        let assert_agrees = |context: &str| {
            let (files, omissions) = workspace_listing_from_identity(&project, &identity)
                .unwrap()
                .unwrap_or_else(|| panic!("{context}: the identity describes this root"));
            let walked = collect_workspace_files_with_omissions(project.root()).unwrap();
            assert_eq!(*files, walked.files, "{context}");
            assert_eq!(
                omissions_by_path(&omissions),
                omissions_by_path(&walked.omissions),
                "{context}"
            );
        };
        assert_agrees("at the scan");

        // A later explicit invalidation adds membership the scan cannot know
        // about, and a removed invalidated path loses it.
        write_file(temp.path(), "added.json", "{}\n");
        std::fs::remove_file(temp.path().join("untracked.json")).unwrap();
        identity.invalidate_paths(["added.json".to_owned(), "untracked.json".to_owned()]);
        assert_agrees("after invalidation");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11890: the identity listing dropped an unsaved overlay-only package.json"
    )]
    fn identity_listing_keeps_an_overlay_project_s_unsaved_buffers() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        let repo = crate::gitblob::test_repo::init_repo(&root);
        write_file(&root, "src/index.js", "export {};\n");
        write_file(&root, ".gitignore", "ignored/\n");
        write_file(&root, "ignored/package.json", "{}\n");
        crate::gitblob::test_repo::commit_all(&repo, "init");
        let overlay = OverlayProject::new(Arc::new(FilesystemProject::new(&root).unwrap()));
        // A new manifest that exists only in the editor, and a buffer over an
        // ignored file, which a buffer does not bring into the workspace.
        let unsaved = ProjectFile::new(root.clone(), "package.json");
        assert!(overlay.set(unsaved.abs_path(), "{\"name\":\"app\"}\n".to_string()));
        assert!(overlay.set(root.join("ignored/package.json"), "{}\n".to_string()));

        let (files, _) = workspace_listing_from_identity(&overlay, &identity_of(&root))
            .unwrap()
            .expect("the identity describes this root");
        assert!(files.contains(&unsaved));
        assert_eq!(files, overlay.all_files_with_omissions().unwrap().0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11890: the identity listing emptied an ignored root and widened a subset project"
    )]
    fn identity_listing_defers_to_a_project_it_cannot_describe() {
        let temp = TempDir::new().unwrap();
        let ancestor = temp.path().canonicalize().unwrap().normalize();
        let repo = crate::gitblob::test_repo::init_repo(&ancestor);
        write_file(&ancestor, ".gitignore", "workspace/\n");
        write_file(&ancestor, "tracked.rs", "fn tracked() {}\n");
        crate::gitblob::test_repo::commit_all(&repo, "init");
        write_file(&ancestor, "workspace/package.json", "{}\n");
        let identity = identity_of(&ancestor);

        // The ancestor's ignore rules hide the whole selected root, so Git
        // names nothing there; the project's listing walks the root instead.
        let ignored = FilesystemProject::new(ancestor.join("workspace")).unwrap();
        assert!(!ignored.all_files().unwrap().is_empty());
        assert!(
            workspace_listing_from_identity(&ignored, &identity)
                .unwrap()
                .is_none()
        );

        // A subset project lists its explicit files, not the worktree.
        let subset = FileSetProject::new(ancestor.clone(), [PathBuf::from("tracked.rs")]);
        assert!(
            workspace_listing_from_identity(&subset, &identity)
                .unwrap()
                .is_none()
        );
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
    fn a_buffer_outliving_its_file_stays_listed_until_it_is_cleared() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let open = write_file(&root, "src/open.rs", "fn saved() {}\n");
        let other = write_file(&root, "src/other.rs", "fn other() {}\n");
        let delegate: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let overlay = OverlayProject::new(delegate);
        assert!(overlay.set(open.abs_path(), "fn unsaved() {}\n".to_string()));

        // The editor's file is deleted underneath the open buffer.
        std::fs::remove_file(open.abs_path()).unwrap();

        assert_eq!(
            BTreeSet::from([open.clone(), other.clone()]),
            overlay.all_files().unwrap(),
            "a path served from a buffer must be a path the project lists"
        );
        assert_eq!(
            BTreeSet::from([open.clone(), other.clone()]),
            *overlay.all_files_shared().unwrap(),
        );
        assert_eq!(
            BTreeSet::from([open.clone(), other.clone()]),
            overlay.analyzable_files(Language::Rust).unwrap(),
        );
        assert_eq!(
            BTreeSet::from([open.clone()]),
            overlay
                .analyzable_files_from(&BTreeSet::from([open.clone()]), Language::Rust)
                .unwrap(),
        );
        assert_eq!(
            Some(open.clone()),
            overlay.file_by_abs_path(&open.abs_path()),
            "the buffer must stay resolvable, or the editor can neither edit nor close it"
        );
        assert_eq!(
            Some(open.clone()),
            overlay.file_by_rel_path(open.rel_path())
        );
        assert!(overlay.has_directory(Path::new("src")));
        assert_eq!("fn unsaved() {}\n", overlay.read_source(&open).unwrap());

        // `didClose` is the release point: after it nothing serves the path.
        assert!(overlay.clear(&open.abs_path()));
        assert_eq!(
            BTreeSet::from([other.clone()]),
            overlay.all_files().unwrap(),
            "a closed buffer over a deleted file must leave nothing behind"
        );
        assert_eq!(
            BTreeSet::from([other]),
            overlay.analyzable_files(Language::Rust).unwrap(),
        );
        assert_eq!(None, overlay.file_by_abs_path(&open.abs_path()));
        assert!(overlay.read_source(&open).is_err());
    }

    #[test]
    fn a_buffer_does_not_carry_an_ignored_path_into_the_workspace() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        write_file(&root, BIFROST_IGNORE_FILE_NAME, "generated/\n");
        let generated = write_file(&root, "generated/machine.rs", "fn generated() {}\n");
        let handwritten = write_file(&root, "src/handwritten.rs", "fn handwritten() {}\n");
        let delegate: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let overlay = OverlayProject::new(delegate);
        assert!(overlay.set(generated.abs_path(), "fn edited() {}\n".to_string()));

        let analyzable = |overlay: &OverlayProject| {
            overlay
                .analyzable_files(Language::Rust)
                .unwrap()
                .into_iter()
                .collect::<Vec<_>>()
        };
        assert_eq!(
            vec![handwritten.clone()],
            analyzable(&overlay),
            "opening an ignored file must not add it to the analyzed workspace"
        );
        assert_eq!("fn edited() {}\n", overlay.read_source(&generated).unwrap());

        // Still ignored once the file is gone and the buffer is all that is
        // left: what the delegate excludes by rule, a buffer cannot smuggle in.
        std::fs::remove_file(generated.abs_path()).unwrap();
        assert_eq!(vec![handwritten], analyzable(&overlay));
        assert_eq!(
            Some(generated.clone()),
            overlay.file_by_abs_path(&generated.abs_path()),
            "an ignored path still resolves while a buffer serves it, so the editor \
             can close the document"
        );
        assert_eq!("fn edited() {}\n", overlay.read_source(&generated).unwrap());
    }

    #[test]
    fn source_snapshots_are_bounded_and_preserve_overlay_revision_identity() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let disk_source = "fn disk() {}\n";
        let file = write_file(&root, "lib.rs", disk_source);
        let delegate: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let overlay = OverlayProject::new(delegate);

        let disk = overlay.read_source_snapshot(&file).unwrap();
        assert_eq!(disk.oid(), overlay.read_file_snapshot(&file).unwrap().oid());
        assert_eq!(disk.source(), disk_source);
        assert_eq!(disk.origin(), ProjectSourceOrigin::Disk);
        assert_eq!(
            disk.oid(),
            Oid::hash_object(ObjectType::Blob, disk_source.as_bytes()).unwrap()
        );
        assert!(
            overlay
                .read_source_snapshot_limited(&file, disk_source.len() - 1)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            overlay
                .read_source_snapshot_limited(&file, disk_source.len())
                .unwrap()
                .unwrap(),
            disk
        );

        let repeated_source = "fn repeated() {}\n";
        assert!(overlay.set(file.abs_path(), repeated_source.to_owned()));
        let first = overlay.read_source_snapshot(&file).unwrap();
        assert_eq!(
            first.oid(),
            overlay.read_file_snapshot(&file).unwrap().oid()
        );
        let ProjectSourceOrigin::Overlay(first_revision) = first.origin() else {
            panic!("accepted overlay snapshot must carry an overlay revision");
        };

        assert!(overlay.set(file.abs_path(), "fn middle() {}\n".to_owned()));
        let middle = overlay.read_source_snapshot(&file).unwrap();
        let ProjectSourceOrigin::Overlay(middle_revision) = middle.origin() else {
            panic!("replacement overlay snapshot must carry an overlay revision");
        };
        assert!(overlay.set(file.abs_path(), repeated_source.to_owned()));
        let repeated = overlay.read_source_snapshot(&file).unwrap();
        let ProjectSourceOrigin::Overlay(repeated_revision) = repeated.origin() else {
            panic!("repeated overlay snapshot must carry an overlay revision");
        };

        assert_eq!(first.source(), repeated.source());
        assert_eq!(first.oid(), repeated.oid());
        assert_ne!(first.oid(), middle.oid());
        assert_eq!(
            first.oid(),
            Oid::hash_object(ObjectType::Blob, repeated_source.as_bytes()).unwrap()
        );
        assert!(first_revision < middle_revision);
        assert!(middle_revision < repeated_revision);
        assert_ne!(first_revision, repeated_revision);
        assert!(
            overlay
                .read_source_snapshot_limited(&file, repeated_source.len() - 1)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn overlay_project_snapshot_freezes_content_and_analysis_generation() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let file = write_file(&root, "lib.rs", "fn disk() {}\n");
        let delegate: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let overlay = OverlayProject::new(delegate);
        assert!(overlay.set(file.abs_path(), "fn first() {}\n".to_string()));

        let snapshot = overlay.snapshot();
        let frozen_generation = snapshot.analysis_generation();
        assert_eq!(frozen_generation, overlay.analysis_generation());
        {
            let live = overlay.overlays.read().expect("overlay lock poisoned");
            let frozen = snapshot.overlays.read().expect("overlay lock poisoned");
            assert!(Arc::ptr_eq(
                live.get(&file.abs_path()).unwrap(),
                frozen.get(&file.abs_path()).unwrap(),
            ));
        }
        let frozen_revision = match snapshot.read_source_snapshot(&file).unwrap().origin() {
            ProjectSourceOrigin::Overlay(revision) => revision,
            ProjectSourceOrigin::Disk => panic!("snapshot should retain its overlay"),
        };
        let other = write_file(&root, "other.rs", "fn other() {}\n");
        let pinned = (&overlay as &dyn Project)
            .capture_source_overlays()
            .unwrap();
        let again = (&overlay as &dyn Project)
            .capture_source_overlays()
            .unwrap();
        assert_ne!(pinned.identity(), again.identity());
        assert_eq!(
            pinned.content().unwrap().digest(),
            snapshot.overlay_content().unwrap().digest()
        );
        assert!(overlay.set(file.abs_path(), "fn second() {}\n".to_string()));

        assert_eq!(snapshot.read_source(&file).unwrap(), "fn first() {}\n");
        assert_eq!(overlay.read_source(&file).unwrap(), "fn second() {}\n");
        assert_eq!(
            snapshot.analysis_generation(),
            frozen_generation,
            "a later live edit must not invalidate a frozen request view"
        );
        assert!(overlay.analysis_generation() > frozen_generation);
        assert_eq!(
            snapshot.read_source_snapshot(&file).unwrap().origin(),
            ProjectSourceOrigin::Overlay(frozen_revision)
        );

        // The pinned view kept the replaced overlay's text, revision and
        // identity, answers overlays only, and a project with none pins none.
        let captured = pinned.source_snapshot(&file).unwrap();
        assert_eq!(captured.source(), "fn first() {}\n");
        assert_eq!(
            captured.origin(),
            ProjectSourceOrigin::Overlay(frozen_revision)
        );
        assert_eq!(
            captured.oid(),
            Oid::hash_object(ObjectType::Blob, b"fn first() {}\n").unwrap(),
            "the pinned overlay keeps the original blob identity"
        );
        // A capture after the replacement sees the replacement, with its own
        // revision and identity; the earlier view is untouched.
        let fresh = (&overlay as &dyn Project)
            .capture_source_overlays()
            .unwrap();
        assert_ne!(fresh.identity(), pinned.identity());
        let replaced = fresh.source_snapshot(&file).unwrap();
        assert_eq!(replaced.source(), "fn second() {}\n");
        assert_ne!(replaced.origin(), captured.origin());
        assert_ne!(replaced.oid(), captured.oid());
        assert_eq!(pinned.source_snapshot(&file).unwrap(), captured);
        assert!(pinned.source_snapshot(&other).is_none());
        let disk = FilesystemProject::new(&root).unwrap();
        let empty = disk.capture_source_overlays().unwrap();
        assert!(empty.content().is_none());
        assert!(empty.source_snapshot(&file).is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9737: a nested overlay capture pinned the inner and outer overlays from different instants"
    )]
    fn overlay_chain_capture_is_coherent_and_deadlock_free_under_concurrent_edits() {
        const ROUNDS: usize = 300;
        type Views = Vec<Arc<PinnedSourceOverlayView>>;
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let shared = write_file(&root, "shared.rs", "fn disk() {}\n");
        let inner_only = write_file(&root, "inner.rs", "fn disk() {}\n");
        let outer_only = write_file(&root, "outer.rs", "fn disk() {}\n");
        let beyond = TempDir::new().unwrap();
        let outside = ProjectFile::new(beyond.path().canonicalize().unwrap(), "outside.rs");
        let inner = Arc::new(OverlayProject::new(Arc::new(
            FilesystemProject::new(&root).unwrap(),
        )));
        let outer = Arc::new(OverlayProject::new(inner.clone()));
        let text = |owner: &str, version: usize| format!("fn {owner}_{version}() {{}}\n");
        for (project, file, owner) in [
            (&inner, &shared, "inner"),
            (&inner, &inner_only, "inner"),
            (&inner, &outside, "inner"),
            (&outer, &shared, "outer"),
            (&outer, &outer_only, "outer"),
        ] {
            assert!(project.set(file.abs_path(), text(owner, 0)));
        }

        // Lock order. With the delegate's map write-locked, the capture waits
        // on it while holding this project's read guard, so an outer edit
        // queued meanwhile lands after the pinned instant.
        let inner_guard = inner.overlays.write().unwrap();
        let capturing = {
            let outer = Arc::clone(&outer);
            thread::spawn(move || outer.capture_source_overlays())
        };
        let waiting = Instant::now();
        while outer.overlays.try_write().is_ok() {
            assert!(
                !capturing.is_finished(),
                "capture ended while its delegate was locked"
            );
            assert!(
                waiting.elapsed() < Duration::from_secs(10),
                "capture did not acquire the outer map before waiting for its delegate"
            );
            thread::yield_now();
        }
        let late = {
            let outer = Arc::clone(&outer);
            let path = outer_only.abs_path();
            thread::spawn(move || outer.set(path, "fn outer_late() {}\n".to_string()))
        };
        drop(inner_guard);
        let pinned = capturing.join().unwrap().unwrap();
        assert!(late.join().unwrap());
        assert_eq!(
            pinned.source_snapshot(&outer_only).unwrap().source(),
            text("outer", 0),
            "an edit that waited for the capture is not in the view"
        );
        assert_eq!(
            outer.read_source(&outer_only).unwrap(),
            "fn outer_late() {}\n"
        );

        assert!(outer.set(outer_only.abs_path(), text("outer", 0)));

        // Independent writers while captures loop. The sequential writer keeps
        // the inner version one behind or level with the outer one, which a
        // view pinned from two instants breaks.
        let barrier = Arc::new(std::sync::Barrier::new(4));
        let (done_tx, done_rx) = mpsc::channel::<(&'static str, thread::Result<Views>)>();
        let run = |name: &'static str, body: Box<dyn FnOnce() -> Views + Send>| {
            let barrier = Arc::clone(&barrier);
            let done_tx = done_tx.clone();
            thread::spawn(move || {
                barrier.wait();
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(body));
                done_tx.send((name, outcome)).unwrap();
            })
        };
        let sequential = run("sequential writer", {
            let (inner, outer) = (Arc::clone(&inner), Arc::clone(&outer));
            let (inner_only, outer_only) = (inner_only.abs_path(), outer_only.abs_path());
            Box::new(move || {
                for version in 1..=ROUNDS {
                    assert!(outer.set(outer_only.clone(), text("outer", version)));
                    assert!(inner.set(inner_only.clone(), text("inner", version)));
                }
                Vec::new()
            })
        });
        let inner_writer = run("inner writer", {
            let inner = Arc::clone(&inner);
            let (shared, outside) = (shared.abs_path(), outside.abs_path());
            Box::new(move || {
                for version in 1..=ROUNDS {
                    assert!(inner.set(shared.clone(), text("inner", version)));
                    assert!(inner.set(outside.clone(), text("inner", version)));
                }
                Vec::new()
            })
        });
        let outer_writer = run("outer writer", {
            let outer = Arc::clone(&outer);
            let shared = shared.abs_path();
            Box::new(move || {
                for version in 1..=ROUNDS {
                    assert!(outer.set(shared.clone(), text("outer", version)));
                }
                Vec::new()
            })
        });
        let capture_loop = run("capturing", {
            let outer = Arc::clone(&outer);
            Box::new(move || {
                (0..ROUNDS)
                    .map(|_| outer.capture_source_overlays().unwrap())
                    .collect()
            })
        });
        let mut views = Vec::new();
        for _ in 0..4 {
            let (name, outcome) = done_rx
                .recv_timeout(Duration::from_secs(60))
                .expect("a writer or the capturing thread deadlocked");
            match outcome {
                Ok(found) => views.extend(found),
                Err(panic) => {
                    eprintln!("{name} panicked");
                    std::panic::resume_unwind(panic)
                }
            }
        }

        for worker in [sequential, inner_writer, outer_writer, capture_loop] {
            worker.join().unwrap();
        }
        // Fixture identities name each version without interpreting source syntax.
        let versions = (0..=ROUNDS)
            .flat_map(|version| [("inner", version), ("outer", version)])
            .map(|(owner, version)| {
                let source = text(owner, version);
                (
                    Oid::hash_object(ObjectType::Blob, source.as_bytes()).unwrap(),
                    (owner, version),
                )
            })
            .collect::<HashMap<_, _>>();
        let version = |snapshot: ProjectSourceSnapshot, owner: &str| -> usize {
            let (actual_owner, version) = versions
                .get(&snapshot.oid())
                .expect("capture contains one of the fixture's actual input versions");
            assert_eq!(*actual_owner, owner);
            assert_eq!(snapshot.source(), text(owner, *version));
            *version
        };
        assert_eq!(views.len(), ROUNDS);
        assert!(
            views
                .windows(2)
                .all(|pair| pair[0].identity() < pair[1].identity()),
            "view identities are strictly increasing"
        );
        for view in &views {
            // The outer overlay wins the shared path; inherited and
            // outside-root entries are pinned.
            version(view.source_snapshot(&shared).unwrap(), "outer");
            version(view.source_snapshot(&outside).unwrap(), "inner");
            let (outer_version, inner_version) = (
                version(view.source_snapshot(&outer_only).unwrap(), "outer"),
                version(view.source_snapshot(&inner_only).unwrap(), "inner"),
            );
            assert!(
                inner_version == outer_version || inner_version + 1 == outer_version,
                "inner {inner_version} and outer {outer_version} were pinned at different instants"
            );
            // The content metadata is the combined map's, minus what has no
            // workspace path, and each listed blob is its entry's.
            let content = view.content().unwrap();
            let listed = content
                .entries_with_blob_ids()
                .map(|(file, _, blob)| (file.rel_path().to_path_buf(), blob))
                .collect::<Vec<_>>();
            assert_eq!(
                listed
                    .iter()
                    .map(|(path, _)| path.as_path())
                    .collect::<Vec<_>>(),
                [
                    Path::new("inner.rs"),
                    Path::new("outer.rs"),
                    Path::new("shared.rs")
                ]
            );
            for (path, blob) in listed {
                let snapshot = view
                    .source_snapshot(&ProjectFile::new(&root, path))
                    .unwrap();
                assert_eq!(snapshot.oid(), blob);
                assert_eq!(
                    blob,
                    Oid::hash_object(ObjectType::Blob, snapshot.source().as_bytes()).unwrap()
                );
            }
        }
    }

    #[test]
    fn live_and_snapshot_mutations_publish_independent_globally_unique_revisions() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let file = write_file(&root, "lib.rs", "fn disk() {}\n");
        let delegate: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let live = OverlayProject::new(delegate);
        assert!(live.set(file.abs_path(), "fn first() {}\n".to_string()));
        let first_generation = live.analysis_generation();

        let snapshot = live.snapshot();
        assert_eq!(snapshot.analysis_generation(), first_generation);
        assert!(snapshot.set(file.abs_path(), "fn snapshot() {}\n".to_string()));
        let snapshot_generation = snapshot.analysis_generation();
        assert!(snapshot_generation > first_generation);
        assert_eq!(
            live.analysis_generation(),
            first_generation,
            "mutating the snapshot must not invalidate the live view"
        );
        let ProjectSourceOrigin::Overlay(snapshot_revision) =
            snapshot.read_source_snapshot(&file).unwrap().origin()
        else {
            panic!("the snapshot mutation must publish an overlay revision")
        };
        assert_eq!(snapshot_revision.get(), snapshot_generation);

        assert!(live.set(file.abs_path(), "fn live() {}\n".to_string()));
        let live_generation = live.analysis_generation();
        assert!(live_generation > snapshot_generation);
        assert_eq!(
            snapshot.analysis_generation(),
            snapshot_generation,
            "mutating the live view must not invalidate the snapshot"
        );
        let ProjectSourceOrigin::Overlay(live_revision) =
            live.read_source_snapshot(&file).unwrap().origin()
        else {
            panic!("the live mutation must publish an overlay revision")
        };
        assert_eq!(live_revision.get(), live_generation);
        assert_ne!(live_revision, snapshot_revision);
        assert_eq!(snapshot.read_source(&file).unwrap(), "fn snapshot() {}\n");
        assert_eq!(live.read_source(&file).unwrap(), "fn live() {}\n");

        assert!(snapshot.clear(&file.abs_path()));
        let snapshot_clear_generation = snapshot.analysis_generation();
        assert!(snapshot_clear_generation > live_generation);
        assert_eq!(live.analysis_generation(), live_generation);
        assert_eq!(snapshot.read_source(&file).unwrap(), "fn disk() {}\n");
        assert_eq!(live.read_source(&file).unwrap(), "fn live() {}\n");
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
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let file = write_file(&root, "lib.rs", "fn disk() {}\n");
        let disk: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let overlay = OverlayProject::new(Arc::clone(&disk));
        assert!(overlay.set(file.abs_path(), "fn edited() {}\n".to_string()));
        let (disk_before, overlay_before) =
            (disk.analysis_generation(), overlay.analysis_generation());
        let epoch_before = analyzer_input_epoch();

        advance_analyzer_input_epoch();

        assert!(analyzer_input_epoch() > epoch_before);
        assert_eq!(disk.analysis_generation(), disk_before);
        assert_eq!(overlay.analysis_generation(), overlay_before);
    }

    #[test]
    fn overlay_analysis_generation_advances_for_set_clear_and_clear_all() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let file = write_file(&root, "lib.rs", "fn disk() {}\n");
        let delegate: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let overlay = OverlayProject::new(delegate);
        let initial = overlay.analysis_generation();

        assert!(overlay.set(file.abs_path(), "fn first() {}\n".to_string()));
        let after_set = overlay.analysis_generation();
        assert!(after_set > initial);
        assert!(overlay.clear(&file.abs_path()));
        let after_clear = overlay.analysis_generation();
        assert!(after_clear > after_set);
        assert!(overlay.set(file.abs_path(), "fn second() {}\n".to_string()));
        let before_clear_all = overlay.analysis_generation();
        overlay.clear_all();
        assert!(overlay.analysis_generation() > before_clear_all);
    }

    #[test]
    fn overlay_removal_publishes_generation_before_readers_see_the_new_map() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let file = write_file(&root, "app.ts", "class Disk {}\n");
        let delegate: Arc<dyn Project> = Arc::new(TestProject::new(root, Language::TypeScript));
        let overlay = Arc::new(OverlayProject::new(delegate));
        assert!(overlay.set(file.abs_path(), "class Overlay {}\n".to_string()));
        let old_generation = overlay.analysis_generation();

        let (removed_tx, removed_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let clearing = {
            let overlay = Arc::clone(&overlay);
            let path = file.abs_path();
            thread::spawn(move || {
                overlay.remove_overlay_with_revision_hook(&path, || {
                    removed_tx.send(()).expect("signal removal");
                    release_rx.recv().expect("release removal");
                })
            })
        };
        removed_rx.recv().expect("overlay removed under write lock");
        assert_eq!(overlay.analysis_generation(), old_generation);

        let (read_tx, read_rx) = mpsc::channel();
        let reading = {
            let overlay = Arc::clone(&overlay);
            let file = file.clone();
            thread::spawn(move || {
                read_tx
                    .send(overlay.has_overlay(&file))
                    .expect("send observed overlay state");
            })
        };
        assert!(
            matches!(
                read_rx.recv_timeout(Duration::from_millis(50)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ),
            "a reader must remain behind the removal write lock until the generation advances"
        );

        release_tx.send(()).expect("release removal hook");
        assert!(clearing.join().expect("clear thread"));
        assert!(!read_rx.recv().expect("reader result"));
        reading.join().expect("reader thread");
        assert!(overlay.analysis_generation() > old_generation);
    }

    #[test]
    fn overlay_stamp_waits_for_mutation_and_composes_delegate() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let file = write_file(&root, "app.ts", "class Disk {}\n");
        let delegate = Arc::new(FilesystemProject::new(&root).unwrap());
        let overlay = Arc::new(OverlayProject::new(delegate.clone()));
        let before = overlay.view_stamp().unwrap();
        assert!(overlay.set(file.abs_path(), "class Overlay {}\n".to_string()));
        let after_set = overlay.view_stamp().unwrap();
        assert_ne!(before, after_set);

        let (removed_tx, removed_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let clearing = {
            let overlay = Arc::clone(&overlay);
            let path = file.abs_path();
            thread::spawn(move || {
                overlay.remove_overlay_with_revision_hook(&path, || {
                    removed_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                })
            })
        };
        removed_rx.recv().unwrap();
        let (stamp_tx, stamp_rx) = mpsc::channel();
        let reader = {
            let overlay = Arc::clone(&overlay);
            thread::spawn(move || stamp_tx.send(overlay.view_stamp()).unwrap())
        };
        assert!(matches!(
            stamp_rx.recv_timeout(Duration::from_millis(50)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        release_tx.send(()).unwrap();
        assert!(clearing.join().unwrap());
        assert_ne!(stamp_rx.recv().unwrap().unwrap(), after_set);
        reader.join().unwrap();

        let before_delegate = overlay.view_stamp().unwrap();
        delegate.invalidate_cached_file_listing();
        assert_ne!(overlay.view_stamp().unwrap(), before_delegate);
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
    fn overlay_project_oversized_set_clears_prior_overlay() {
        // Sequence: small overlay accepted, then huge overlay rejected. The
        // existing overlay must be cleared so the next read returns disk
        // content (not the now-misleading older buffer).
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let file = write_file(&root, "lib.rs", "fn disk() {}\n");
        let delegate: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let overlay = OverlayProject::with_max_bytes(delegate, 16);

        assert!(overlay.set(file.abs_path(), "fn small() {}\n".to_string()));
        assert!(overlay.has_overlay(&file));
        assert_eq!(overlay.read_source(&file).unwrap(), "fn small() {}\n");

        // Now exceed the cap; the small overlay must be evicted.
        assert!(!overlay.set(file.abs_path(), "x".repeat(64)));
        assert!(
            !overlay.has_overlay(&file),
            "oversized set must evict the prior overlay"
        );
        assert_eq!(
            overlay.read_source(&file).unwrap(),
            "fn disk() {}\n",
            "after rejection, read must fall through to disk"
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13799: multi-root listing currentness omitted independent child cache revisions"
    )]
    fn multi_root_listing_stamp_keeps_every_child_cache_chain() {
        let temp = TempDir::new().unwrap();
        let mut project = MultiRootProject::new(["first", "second"].map(|name| {
            let root = temp.path().join(name);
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

    /// A custom delegate that lists Saved.java but excludes it from analysis
    /// through its selection hook, without marking it ignored.
    struct Selected {
        base: TestProject,
        /// Flips the delegate's rules: Late.java becomes excluded.
        hide_unsaved: Arc<std::sync::atomic::AtomicBool>,
    }
    impl Project for Selected {
        // The fixture retains nothing and opts in explicitly: a supplied
        // listing is selected by its live rules, for these tests only.
        fn bind_listing(
            &self,
            listing: &SharedWorkspaceFileListing,
        ) -> io::Result<ObservedWorkspaceFileListing> {
            // The fixture also decides the open buffer's path, so an overlay's
            // bind finds every open buffer covered.
            let buffers = BTreeSet::from([ProjectFile::new(self.base.root(), "Unsaved.java")]);
            Ok(ObservedWorkspaceFileListing::from_uncertified_listing(
                self.as_project(),
                listing.clone(),
                &buffers,
            ))
        }
        fn root(&self) -> &Path {
            self.base.root()
        }
        fn analyzer_languages(&self) -> BTreeSet<Language> {
            self.base.analyzer_languages()
        }
        fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
            self.base.all_files()
        }
        fn ignore_rules_digest(&self) -> io::Result<[u8; 32]> {
            self.base.ignore_rules_digest()
        }
        fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
            self.analyzable_files_from(&self.all_files()?, language)
        }
        fn analyzable_files_from(
            &self,
            files: &BTreeSet<ProjectFile>,
            language: Language,
        ) -> io::Result<BTreeSet<ProjectFile>> {
            Ok(self
                .base
                .analyzable_files_from(files, language)?
                .into_iter()
                .filter(|file| file.rel_path() != Path::new("Saved.java"))
                .filter(|file| {
                    !(self.hide_unsaved.load(std::sync::atomic::Ordering::SeqCst)
                        && file.rel_path() == Path::new("Late.java"))
                })
                .collect())
        }
        fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
            self.base.file_by_rel_path(path)
        }
        fn read_source(&self, file: &ProjectFile) -> io::Result<String> {
            self.base.read_source(file)
        }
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
            side.0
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
        "#13095: multi-root and overlay analyzable_files paired a private listing with the old retained racy matcher"
    )]
    fn multi_root_and_overlay_analyzable_files_use_their_own_listings_rules_outside_a_request() {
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

        std::fs::write(b.join(".bifrostignore"), "nothing.rs\n").unwrap();
        let delegate = Arc::new(FilesystemProject::new(&b).unwrap());
        delegate.all_files_with_omissions().unwrap();
        let overlay = OverlayProject::new(delegate);
        assert!(overlay.set(b.join("gone.rs"), "fn g() {}\n".to_owned()));
        std::fs::write(b.join(".bifrostignore"), "gone.rs\n").unwrap();
        let selected = overlay.analyzable_files(Language::Rust).unwrap();
        assert!(
            !selected.contains(&ProjectFile::new(&b, "gone.rs")),
            "{selected:?}"
        );
        assert!(selected.contains(&ProjectFile::new(&b, "kept.rs")));
    }

    #[test]
    #[hardwon(
        "#13095: multi-root and overlay projects bound a stale or foreign listing through a fresh walk and a value comparison"
    )]
    fn multi_root_and_overlay_bind_only_a_listing_they_produced() {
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

        let delegate = Arc::new(FilesystemProject::new(&b).unwrap());
        let overlay = OverlayProject::new(delegate);
        let seed = overlay.all_files_with_omissions().unwrap();
        assert!(overlay.bind_listing(&seed).is_ok());
        let reader = overlay.all_files_with_omissions().unwrap();
        assert_eq!(
            refused(overlay.bind_listing(&reader)),
            io::ErrorKind::Interrupted
        );
    }

    #[test]
    #[hardwon(
        "#13095: the uncached binder checked only the files Arc, so another acquisition's omissions rode on the owner's rules"
    )]
    fn a_listing_with_another_acquisitions_omissions_is_refused() {
        let (_t, _e, root) = fixture();
        let project = FilesystemProject::new(&root).unwrap();
        let seed = project.all_files_with_omissions().unwrap();
        let forged = (Arc::clone(&seed.0), Arc::new(Vec::new()));
        assert_eq!(
            project.bind_listing(&forged).err().expect("refused").kind(),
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
        "#14310: binding an overlay's own listing re-admitted a saved buffer its delegate's selection hook excludes"
    )]
    fn an_overlay_binds_its_own_listing_and_keeps_the_delegates_exclusions() {
        let (_t, _e, root) = fixture();
        std::fs::write(root.join("Saved.java"), "class Saved {}\n").unwrap();
        let saved = ProjectFile::new(&root, "Saved.java");
        let unsaved = ProjectFile::new(&root, "Unsaved.java");
        let overlay = OverlayProject::new(Arc::new(Selected {
            base: TestProject::new(&root, Language::Java),
            hide_unsaved: Default::default(),
        }));
        assert!(overlay.set(
            saved.abs_path(),
            "class Saved { void edited() {} }\n".into()
        ));
        assert!(overlay.set(unsaved.abs_path(), "class Unsaved {}\n".into()));

        let own = overlay.all_files_with_ignore_observation().unwrap();
        assert!(own.listing.0.contains(&unsaved));
        let bound = overlay.bind_listing(&own.listing).unwrap();
        let selected = analyzable_files_of(&overlay, &bound, Language::Java).unwrap();
        assert_eq!(selected, overlay.analyzable_files(Language::Java).unwrap());
        assert!(
            selected.contains(&unsaved) && !selected.contains(&saved),
            "{selected:?}"
        );
    }

    #[test]
    #[hardwon(
        "#13095: an overlay could not bind its own listing over an identity-binding delegate once an unsaved buffer extended it"
    )]
    fn an_overlay_over_a_filesystem_delegate_binds_its_own_extended_listing() {
        let (_t, _e, root) = fixture();
        let unsaved = ProjectFile::new(&root, "Unsaved.rs");
        let overlay = OverlayProject::new(Arc::new(FilesystemProject::new(&root).unwrap()));
        assert!(overlay.set(unsaved.abs_path(), "fn unsaved() {}\n".into()));
        let owned = publishing_workspace_listing(|| overlay.all_files_with_omissions()).unwrap();
        assert!(owned.0.contains(&unsaved));
        let bound = overlay.bind_listing(&owned).unwrap();
        assert_eq!(*bound.listing.0, *owned.0);
        // The returned pair is the supplied one, so it binds again.
        assert!(overlay.bind_listing(&bound.listing).is_ok());
        // The files half alone is not the owner's pair.
        let other_omissions = (Arc::clone(&owned.0), Arc::new(Vec::new()));
        assert_eq!(
            overlay
                .bind_listing(&other_omissions)
                .err()
                .expect("refused")
                .kind(),
            io::ErrorKind::Interrupted
        );
        // A pair the overlay never produced is still foreign.
        let mut foreign = (*owned.0).clone();
        foreign.insert(ProjectFile::new(&root, "Foreign.rs"));
        let foreign = (Arc::new(foreign), Arc::clone(&owned.1));
        assert_eq!(
            overlay
                .bind_listing(&foreign)
                .err()
                .expect("refused")
                .kind(),
            io::ErrorKind::Interrupted
        );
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
        let copy = (Arc::new((*own.0).clone()), Arc::new((*own.1).clone()));
        assert!(project.bind_listing(&copy).is_ok());
        let mut foreign = (*own.0).clone();
        foreign.insert(ProjectFile::new(&root, "b.rs"));
        assert_eq!(
            project
                .bind_listing(&(Arc::new(foreign), Arc::clone(&own.1)))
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
        "#13095: binding an overlay's listing re-probed the disk and admitted a buffer its capture had excluded"
    )]
    fn an_overlay_binds_to_its_capture_not_to_the_live_disk() {
        let (_t, _e, root) = fixture();
        std::fs::write(root.join("Saved.java"), "class Saved {}\n").unwrap();
        let saved = ProjectFile::new(&root, "Saved.java");
        let overlay = OverlayProject::new(Arc::new(Selected {
            base: TestProject::new(&root, Language::Java),
            hide_unsaved: Default::default(),
        }));
        assert!(overlay.set(
            saved.abs_path(),
            "class Saved { void edited() {} }\n".into()
        ));
        let own = overlay.all_files_with_ignore_observation().unwrap();
        // The file disappears after capture; the delegate still lists it.
        std::fs::remove_file(saved.abs_path()).unwrap();
        let bound = overlay.bind_listing(&own.listing).unwrap();
        let selected = analyzable_files_of(&overlay, &bound, Language::Java).unwrap();
        assert!(!selected.contains(&saved), "{selected:?}");
    }

    #[test]
    #[hardwon(
        "#13095: an overlay retained delegate listings without charging them to the retention budget"
    )]
    fn an_overlay_charges_its_retained_listing_and_releases_it_on_replacement() {
        let (_t, _e, root) = fixture();
        let budget = crate::retention_budget::RetentionBudget::for_test_capacity(1 << 20);
        let overlay = OverlayProject::new(Arc::new(FilesystemProject::new(&root).unwrap()));
        overlay.adopt_retention_budget(&budget);
        assert!(overlay.set(
            ProjectFile::new(&root, "Unsaved.rs").abs_path(),
            "fn unsaved() {}\n".into()
        ));
        let _first = overlay.all_files_with_omissions().unwrap();
        let one = budget.accounted_bytes();
        assert!(one > 0);
        let _second = overlay.all_files_with_omissions().unwrap();
        assert_eq!(budget.accounted_bytes(), one, "replaced, not accumulated");
        drop(overlay);
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    #[hardwon(
        "#13095: an overlay bound a remembered listing after the unsaved buffer it admitted had been closed"
    )]
    fn an_overlay_refuses_its_listing_once_an_admitted_buffer_closes() {
        let (_t, _e, root) = fixture();
        let unsaved = ProjectFile::new(&root, "Unsaved.rs");
        let overlay = OverlayProject::new(Arc::new(FilesystemProject::new(&root).unwrap()));
        assert!(overlay.set(unsaved.abs_path(), "fn unsaved() {}\n".into()));
        let owned = publishing_workspace_listing(|| overlay.all_files_with_omissions()).unwrap();
        assert!(overlay.bind_listing(&owned).is_ok());
        assert!(overlay.clear(&unsaved.abs_path()));
        assert_eq!(
            overlay.bind_listing(&owned).err().expect("refused").kind(),
            io::ErrorKind::Interrupted
        );
    }

    #[test]
    #[hardwon(
        "#13095: a listing remembered before the analyzer's budget was adopted stayed uncharged"
    )]
    fn a_listing_remembered_before_the_budget_is_charged_when_it_arrives() {
        let (_t, _e, root) = fixture();
        let budget = crate::retention_budget::RetentionBudget::for_test_capacity(1 << 20);
        let overlay = OverlayProject::new(Arc::new(FilesystemProject::new(&root).unwrap()));
        assert!(overlay.set(
            ProjectFile::new(&root, "Unsaved.rs").abs_path(),
            "fn unsaved() {}\n".into()
        ));
        let _first = overlay.all_files_with_omissions().unwrap();
        assert_eq!(budget.accounted_bytes(), 0);
        overlay.adopt_retention_budget(&budget);
        assert!(budget.accounted_bytes() > 0);
        drop(overlay);
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    #[hardwon(
        "#13095: a remembered overlay listing outlived its last buffer, rejecting the fresh pair and keeping the delegate listing charged"
    )]
    fn closing_the_last_buffer_replaces_the_remembered_listing() {
        let (_t, _e, root) = fixture();
        let budget = crate::retention_budget::RetentionBudget::for_test_capacity(1 << 20);
        let overlay = OverlayProject::new(Arc::new(FilesystemProject::new(&root).unwrap()));
        overlay.adopt_retention_budget(&budget);
        let unsaved = ProjectFile::new(&root, "Unsaved.rs");
        assert!(overlay.set(unsaved.abs_path(), "fn unsaved() {}\n".into()));
        let _extended = overlay.all_files_with_omissions().unwrap();
        assert!(budget.accounted_bytes() > 0);
        assert!(overlay.clear(&unsaved.abs_path()));
        let fresh = publishing_workspace_listing(|| overlay.all_files_with_omissions()).unwrap();
        assert_eq!(budget.accounted_bytes(), 0);
        assert!(overlay.bind_listing(&fresh).is_ok());
    }

    #[test]
    #[hardwon(
        "#13095: a saved buffer made the overlay charge the whole listing the membership already charges"
    )]
    fn a_saved_buffer_charges_only_what_the_overlay_adds() {
        let (_t, _e, root) = fixture();
        let budget = crate::retention_budget::RetentionBudget::for_test_capacity(1 << 20);
        let overlay = OverlayProject::new(Arc::new(FilesystemProject::new(&root).unwrap()));
        overlay.adopt_retention_budget(&budget);
        let saved = ProjectFile::new(&root, "a.rs");
        assert!(overlay.set(saved.abs_path(), "fn a() { }\n".into()));
        let listing = overlay.all_files_with_omissions().unwrap();
        assert!(listing.0.contains(&saved));
        let buffer = std::mem::size_of::<ProjectFile>()
            + saved.root().as_os_str().len()
            + saved.rel_path().as_os_str().len();
        assert_eq!(budget.accounted_bytes(), buffer as u64);
        // The overlay pins nothing extra: the private listing dies with its holder.
        let weak = Arc::downgrade(&listing.0);
        drop(listing);
        assert!(
            weak.upgrade().is_none(),
            "the overlay pinned the delegate listing"
        );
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
        let foreign = (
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
        assert!(listing.0.contains(&ProjectFile::new(&root, "sub/b.rs")));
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
        "#13095: an overlay rebind judged a buffer its delegate never decided by live rules, selecting differently than its capture"
    )]
    fn an_overlay_refuses_a_bind_its_delegates_decisions_do_not_cover() {
        let (_t, _e, root) = fixture();
        // Late.java is outside the fixture's own decisions for open buffers.
        let unsaved = ProjectFile::new(&root, "Late.java");
        let hide = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let overlay = OverlayProject::new(Arc::new(Selected {
            base: TestProject::new(&root, Language::Java),
            hide_unsaved: Arc::clone(&hide),
        }));
        assert!(overlay.set(unsaved.abs_path(), "class Unsaved {}\n".into()));
        // Captured while the delegate selects the buffer.
        let own = overlay.all_files_with_ignore_observation().unwrap();
        let captured = analyzable_files_of(&overlay, &own, Language::Java).unwrap();
        assert!(captured.contains(&unsaved));
        // The delegate's rules change between acquisition and bind.
        hide.store(true, std::sync::atomic::Ordering::SeqCst);
        let refused = overlay.bind_listing(&own.listing).err().expect("refused");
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
        assert_eq!(*second.0, *first.0);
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
}
