//! Resolving caller-supplied path literals against a workspace listing.
//!
//! The pure normalization half lives in
//! [`brokk_bifrost_core::path_utils`]; only the resolver, which reads a
//! workspace listing off an [`IAnalyzer`], stays here.

pub use brokk_bifrost_core::path_utils::contains_glob_syntax;
pub use brokk_bifrost_core::path_utils::selector_has_glob_syntax;
pub(crate) use brokk_bifrost_core::path_utils::workspace_rel_path;
pub use brokk_bifrost_core::path_utils::{
    compare_rel_path_strings, is_windows_absolute_path, is_windows_alternate_data_stream_path,
    normalize_pattern, percent_decode, rel_path_string, workspace_relative_slash_path,
};

use crate::analyzer::read_ledger::{FactSubject, WorkspaceFactFamily};
use crate::analyzer::workspace_authority::{
    AuthorityInputs, WorkspaceAuthorityMemo, memo_attribution,
};
use crate::analyzer::{
    IAnalyzer, Language, Project, ProjectFile, WorkspaceFileIndex, WorkspaceFileIndexCell,
};
use brokk_bifrost_core::analyzer::project::SourcePathRefusal;
use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
pub use brokk_bifrost_core::analyzer_owned_paths::AnalyzerOwnedPathClass;
use brokk_bifrost_store_api::error::StoreError;
use glob::{MatchOptions, Pattern};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

/// How every path selector in this workspace matches: `*` and `?` stop at a
/// directory boundary, so `src/*.rs` never reaches into `src/a/b.rs`, and the
/// comparison is case sensitive.
pub(crate) const STRICT_SEPARATOR: MatchOptions = MatchOptions {
    case_sensitive: true,
    require_literal_separator: true,
    require_literal_leading_dot: false,
};

/// The workspace-relative directory `target` names, if any: the empty path for
/// the workspace root, `None` for spellings that cannot name a workspace
/// directory at all (absolute, root-anchored, or `..`-escaping).
///
/// A trailing separator is optional: `src` and `src/` name the same directory.
#[doc(hidden)]
pub fn workspace_directory_path(target: &str) -> Option<PathBuf> {
    let normalized = normalize_pattern(target.trim());
    let normalized = normalized.trim_end_matches('/');
    if normalized.is_empty() || normalized == "." {
        Some(PathBuf::new())
    } else {
        workspace_rel_path(normalized)
    }
}

/// Whether `project`'s view holds an entry at `rel_path`, as
/// `ProjectFile::exists` answers for a live checkout: a file, a directory or
/// another entry counts, and so does a link the project refuses to follow;
/// an absent path or an indeterminate observation does not. The answer comes
/// from the project's own view, so a tree-backed project answers from its
/// tree and never touches the ambient disk. No read dependency is recorded.
pub fn project_path_present(project: &dyn Project, rel_path: &Path) -> bool {
    !matches!(
        project.observe_rel_path(rel_path).kind,
        WorkspacePathKind::Absent | WorkspacePathKind::Indeterminate
    )
}

/// Normalize a relative path while refusing components that can escape or
/// change its root.
#[doc(hidden)]
pub fn normalize_relative_components(path: &Path) -> Option<PathBuf> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(part) => normalized.push(part),
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => return None,
        }
    }
    Some(normalized)
}

/// The prefix every workspace-relative path under `directory` starts with,
/// spelled with `/` like [`rel_path_string`].
///
/// The workspace root contributes no components, so its prefix is empty and
/// selects every file without needing a case of its own.
fn directory_prefix(directory: &Path) -> String {
    directory
        .components()
        .map(|component| format!("{}/", component.as_os_str().to_string_lossy()))
        .collect()
}

/// One caller-supplied path selector, interpreted against a workspace.
///
/// Every tool that narrows its work with a `paths`-style selector asks the same
/// question -- glob, file, or directory? -- and, when the answer is none of
/// those, has to say so rather than silently searching an empty file set
/// (#3092).
#[derive(Debug, Clone)]
pub enum WorkspacePathSelector {
    /// A glob, matched against workspace-relative paths with
    /// [`STRICT_SEPARATOR`].
    Glob(Pattern),
    /// The workspace files the selector names exactly. A bare basename that
    /// could mean several files names every file it could mean.
    Files(Vec<String>),
    /// Every file under a workspace directory, named by the workspace-relative
    /// prefix those files share. The workspace root's prefix is empty.
    Directory(String),
    /// Not a usable selector: blank, or a glob the pattern compiler rejected.
    Invalid,
    /// A well-formed selector that names no workspace file and no workspace
    /// directory. It selects nothing, so a caller that draws a conclusion from
    /// what it scanned must report it.
    Unmatched,
    /// A selector naming a path that resolves outside the workspace. It
    /// selects nothing, and a caller reports the refusal.
    Refused,
    /// A selector naming a path in the analyzer-owned namespace (git
    /// metadata, generated state, store files). It selects nothing, and a
    /// caller reports the class instead of an absent or escaping path.
    AnalyzerOwned(AnalyzerOwnedPathClass),
    /// A selector whose path the workspace could not classify. It selects
    /// nothing, and a caller reports the request as incomplete rather than as
    /// an unmatched or missing path.
    Indeterminate,
}

impl WorkspacePathSelector {
    /// Whether this selector selects `rel`, a workspace-relative path spelled
    /// with `/` as [`rel_path_string`] produces it.
    pub fn matches(&self, rel: &str) -> bool {
        match self {
            Self::Glob(glob) => glob.matches_with(rel, STRICT_SEPARATOR),
            Self::Files(paths) => paths.iter().any(|path| path == rel),
            Self::Directory(prefix) => rel.starts_with(prefix.as_str()),
            Self::Invalid
            | Self::Unmatched
            | Self::Refused
            | Self::AnalyzerOwned(_)
            | Self::Indeterminate => false,
        }
    }

    /// The workspace paths this selector stands for in a reported scope: the
    /// glob or directory as written, or each file it resolved to.
    pub fn scope_paths(&self) -> Vec<&str> {
        match self {
            Self::Glob(glob) => vec![glob.as_str()],
            Self::Files(paths) => paths.iter().map(String::as_str).collect(),
            Self::Directory(prefix) => vec![prefix.as_str()],
            Self::Invalid
            | Self::Unmatched
            | Self::Refused
            | Self::AnalyzerOwned(_)
            | Self::Indeterminate => Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct AmbiguousPathInput {
    pub input: String,
    pub matches: Vec<String>,
}

/// A literal workspace-relative spelling in the analyzer-owned namespace.
/// Ownership is a property of the namespace, never of existence: the path is
/// refused whether or not the analyzer has created it yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct AnalyzerOwnedPathInput {
    pub input: String,
    pub class: AnalyzerOwnedPathClass,
}

pub enum ResolvedFileInput {
    File(ProjectFile),
    Ambiguous(AmbiguousPathInput),
    AnalyzerOwned(AnalyzerOwnedPathInput),
    /// The literal names a path the workspace refused, could not classify, or
    /// holds as something other than a regular file. It is terminal: neither a
    /// basename nor a revision spelling may stand in for it, and a caller must
    /// not report it as an ordinary missing file.
    Blocked {
        input: String,
        kind: WorkspacePathKind,
    },
    NotFound(String),
}

pub struct WorkspaceFileResolver<'a> {
    /// The analyzer this resolver answers for. Held, rather than only its
    /// project, because a failed workspace listing has to reach that analyzer's
    /// active request boundary: a resolver built from a bare `Project` would
    /// have nowhere to report the failure and would silently answer "no such
    /// file" instead (#2325).
    analyzer: &'a dyn IAnalyzer,
    project: &'a dyn Project,
    /// The active request's shared listing cell, when a query scope was open.
    /// Resolvers are built per call site and per symbol, so without this each
    /// one paid its own whole-workspace walk (#1334).
    shared_index: Option<WorkspaceAuthorityMemo<WorkspaceFileIndexCell>>,
    /// This resolver's own listing: used when no request scope is available,
    /// and as the fallback if the shared cell turns out to describe a different
    /// workspace than this resolver's project.
    private_index: WorkspaceAuthorityMemo<OnceLock<Arc<WorkspaceFileIndex>>>,
}

impl<'a> WorkspaceFileResolver<'a> {
    /// A resolver that shares the active request's workspace listing, so one
    /// request walks the tree at most once however many resolvers it builds.
    /// With no query scope open it walks the tree once for itself.
    pub fn for_analyzer(analyzer: &'a dyn IAnalyzer) -> Self {
        Self {
            analyzer,
            project: analyzer.project(),
            shared_index: analyzer.workspace_file_index_cell().map(|cell| {
                WorkspaceAuthorityMemo::new(WorkspaceFactFamily::WorkspaceFileInventory, cell)
            }),
            private_index: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::WorkspaceFileInventory,
                OnceLock::new(),
            ),
        }
    }

    pub fn resolve_literal(&self, input: &str) -> ResolvedFileInput {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return ResolvedFileInput::NotFound(trimmed.to_string());
        }

        // An absolute spelling of an owned path is refused with its class;
        // `workspace_rel_path` would read it as a root-anchored relative path.
        if let Some(class) = self.classify_absolute_owned_input(trimmed) {
            return ResolvedFileInput::AnalyzerOwned(AnalyzerOwnedPathInput {
                input: trimmed.to_string(),
                class,
            });
        }

        let Some(rel) = workspace_rel_path(trimmed) else {
            return ResolvedFileInput::NotFound(trimmed.to_string());
        };

        // Win32 cannot represent a colon inside a file name; the spelling names
        // an NTFS alternate data stream. Such a literal can never name source,
        // and a `::`-qualified symbol spelling must still reach symbol
        // resolution, so report it absent and never refuse it as a path.
        if is_windows_alternate_data_stream_path(&rel) {
            return ResolvedFileInput::NotFound(trimmed.to_string());
        }

        // An analyzer-owned coordinate is not source, so it never resolves to a
        // file. Report its lexical class before any listing or kind dispatch;
        // the check does no I/O, so a path that does not exist yet is refused
        // exactly like one that does.
        if let Some(class) = self
            .project
            .analyzer_owned_paths()
            .classify(&self.project.root().join(&rel))
        {
            return ResolvedFileInput::AnalyzerOwned(AnalyzerOwnedPathInput {
                input: trimmed.to_string(),
                class,
            });
        }
        // One recorded lookup answers both admission and kind, so a refusal is
        // never probed a second time and never vetoed or admitted by a listing.
        let (file, kind) = self.project.lookup_literal(&rel);
        if let Some(file) = file {
            return ResolvedFileInput::File(file);
        }
        // A refusal at the literal path takes precedence over other files
        // with the same basename. The owning checkout's own admission answers
        // an owned refusal once; nothing re-probes the listing or the live
        // disk for it.
        match kind {
            WorkspacePathKind::Refused => {
                if let Some(SourcePathRefusal::Owned(class)) =
                    self.project.source_path_refusal(&rel)
                {
                    return ResolvedFileInput::AnalyzerOwned(AnalyzerOwnedPathInput {
                        input: trimmed.to_string(),
                        class,
                    });
                }
                return ResolvedFileInput::Blocked {
                    input: trimmed.to_string(),
                    kind,
                };
            }
            WorkspacePathKind::Indeterminate | WorkspacePathKind::Other => {
                return ResolvedFileInput::Blocked {
                    input: trimmed.to_string(),
                    kind,
                };
            }
            // A directory literal stays eligible for the typed directory
            // selector and never substitutes a file with the same basename.
            WorkspacePathKind::Directory | WorkspacePathKind::File => {
                return ResolvedFileInput::NotFound(trimmed.to_string());
            }
            // Only a proven absent literal authorizes basename substitution.
            WorkspacePathKind::Absent => {}
        }

        if !is_bare_literal_candidate(trimmed, &rel) {
            return ResolvedFileInput::NotFound(trimmed.to_string());
        }

        let basename = rel
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(trimmed)
            .to_string();
        let Some(matches) = self.basename_matches(&basename) else {
            return ResolvedFileInput::NotFound(trimmed.to_string());
        };

        match matches.as_slice() {
            [] => ResolvedFileInput::NotFound(trimmed.to_string()),
            [file] => ResolvedFileInput::File(file.clone()),
            _ => ResolvedFileInput::Ambiguous(AmbiguousPathInput {
                input: trimmed.to_string(),
                matches: matches.iter().map(rel_path_string).collect(),
            }),
        }
    }

    /// The ownership class of a native absolute path, never opening it. A path
    /// under the workspace root (by either spelling of the root) is judged by
    /// the project's own admission, which also follows live links; any other
    /// absolute path (a configured catalog or store outside the root) is judged
    /// by the namespace. Root-anchored spellings such as `/Shared.java` that
    /// are neither under the root nor owned answer `None` and keep their
    /// relative-path meaning.
    fn classify_absolute_owned_input(&self, trimmed: &str) -> Option<AnalyzerOwnedPathClass> {
        use brokk_bifrost_core::path_normalization::NormalizePath;

        let path = Path::new(trimmed);
        if !path.is_absolute() {
            return None;
        }
        let normalized = path.to_path_buf().normalize();
        let root = self.project.root();
        let roots = [
            Some(root.to_path_buf().normalize()),
            root.canonicalize().ok().map(NormalizePath::normalize),
        ];
        for base in roots.into_iter().flatten() {
            if let Ok(relative) = normalized.strip_prefix(&base) {
                if relative.as_os_str().is_empty() {
                    return None;
                }
                return match self.project.source_path_refusal(relative) {
                    Some(SourcePathRefusal::Owned(class)) => Some(class),
                    _ => None,
                };
            }
        }
        self.project.analyzer_owned_paths().classify(&normalized)
    }

    /// Interpret one caller-supplied path selector against this workspace.
    ///
    /// A selector names a glob, one or more workspace files, or a workspace
    /// directory whose files it selects -- with or without a trailing
    /// separator. A selector that names none of those answers
    /// [`WorkspacePathSelector::Unmatched`], so a caller never reads a scan of
    /// zero files as a confident answer about the workspace (#3092).
    pub fn classify_selector(&self, raw: &str) -> WorkspacePathSelector {
        let trimmed = raw.trim();
        let normalized = normalize_pattern(trimmed);
        if normalized.is_empty() {
            return WorkspacePathSelector::Invalid;
        }
        if selector_has_glob_syntax(trimmed) {
            return match Pattern::new(&normalized) {
                Ok(glob) => WorkspacePathSelector::Glob(glob),
                Err(_) => WorkspacePathSelector::Invalid,
            };
        }
        // The literal keeps its native spelling: a verbatim root
        // (`\\?\C:\`) written with `/` is no longer that root on Windows.
        match self.resolve_literal(trimmed) {
            ResolvedFileInput::File(file) => {
                return WorkspacePathSelector::Files(vec![rel_path_string(&file)]);
            }
            ResolvedFileInput::Ambiguous(item) => {
                return WorkspacePathSelector::Files(item.matches);
            }
            ResolvedFileInput::AnalyzerOwned(item) => {
                return WorkspacePathSelector::AnalyzerOwned(item.class);
            }
            ResolvedFileInput::Blocked { kind, .. } => {
                return match kind {
                    WorkspacePathKind::Refused => WorkspacePathSelector::Refused,
                    WorkspacePathKind::Indeterminate => WorkspacePathSelector::Indeterminate,
                    _ => WorkspacePathSelector::Unmatched,
                };
            }
            ResolvedFileInput::NotFound(_) => {}
        }
        // One typed observation classifies the directory, so a refusal or an
        // unclassifiable path is never reported as an unmatched selector.
        match workspace_directory_path(&normalized) {
            Some(directory) => match self.project.observe_directory(&directory) {
                WorkspacePathKind::Directory => {
                    WorkspacePathSelector::Directory(directory_prefix(&directory))
                }
                WorkspacePathKind::Refused => WorkspacePathSelector::Refused,
                WorkspacePathKind::Indeterminate => WorkspacePathSelector::Indeterminate,
                _ => WorkspacePathSelector::Unmatched,
            },
            None => WorkspacePathSelector::Unmatched,
        }
    }

    fn basename_matches(&self, basename: &str) -> Option<Vec<ProjectFile>> {
        match self.index().matches(basename) {
            Ok(matches) => matches.map(<[_]>::to_vec),
            // A workspace whose listing failed cannot say whether it holds a
            // file with this basename, and `None` here becomes `NotFound` --
            // the assertion that it definitely does not (#2325). Record the
            // failure on the request boundary that inspects it before
            // presenting a successful response, so the call reports the listing
            // failure instead of an invented absence.
            Err(error) => {
                self.analyzer
                    .record_query_failure(StoreError::new(error.to_string()));
                None
            }
        }
    }

    fn index(&self) -> Arc<WorkspaceFileIndex> {
        let attribution = memo_attribution(self.analyzer);
        let shared = self.shared_index.as_ref().map(|shared_index| {
            shared_index.read(
                &attribution,
                |cell| {
                    Arc::clone(cell.get_or_init(|| {
                        Arc::new(WorkspaceFileIndex::build(self.project, Some(cell.as_ref())))
                    }))
                },
                |index| {
                    index
                        .inventory_answer()
                        .map_or(AuthorityInputs::Unnamed, |answer| AuthorityInputs::Fact {
                            language: Language::None,
                            subject: FactSubject::Whole,
                            answer,
                        })
                },
            )
        });
        if let Some(index) = shared.filter(|index| index.covers(self.project.root())) {
            return index;
        }
        // A basename can be introduced by a previously unobserved non-source
        // file, so the complete workspace inventory certifies this index.
        self.private_index.read(
            &attribution,
            |cell| {
                Arc::clone(
                    cell.get_or_init(|| Arc::new(WorkspaceFileIndex::build(self.project, None))),
                )
            },
            |index| {
                index
                    .inventory_answer()
                    .map_or(AuthorityInputs::Unnamed, |answer| AuthorityInputs::Fact {
                        language: Language::None,
                        subject: FactSubject::Whole,
                        answer,
                    })
            },
        )
    }
}

fn is_bare_literal_candidate(input: &str, rel: &Path) -> bool {
    if input.contains('/') || input.contains('\\') || input.contains('*') || input.contains('?') {
        return false;
    }
    rel.components().count() == 1
}

#[cfg(test)]
mod capture_tests {
    use super::*;
    use crate::analyzer::workspace_authority::workspace_fact_key;
    use crate::analyzer::{Language, MultiAnalyzer, TestProject, capture_query_reads};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2445: basename buckets and their certificate came from separate listings"
    )]
    fn non_source_basename_hits_record_the_workspace_inventory_certificate() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("config.json"), "{}").unwrap();
        let project = TestProject::new(directory.path(), Language::Python);
        let analyzer = MultiAnalyzer::default();
        let resolver = WorkspaceFileResolver {
            analyzer: &analyzer,
            project: &project,
            shared_index: None,
            private_index: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::WorkspaceFileInventory,
                OnceLock::new(),
            ),
        };
        let before = project.workspace_file_listing_count();
        let first = resolver.basename_matches("config.json");
        assert_eq!(
            project.workspace_file_listing_count() - before,
            1,
            "the buckets and inventory must describe one listing"
        );
        assert_eq!(first.as_deref().map(<[_]>::len), Some(1));
        let (_, reads) = capture_query_reads(&analyzer, || {
            assert_eq!(
                resolver
                    .basename_matches("config.json")
                    .as_deref()
                    .map(<[_]>::len),
                Some(1)
            );
        });
        let expected = workspace_fact_key(
            WorkspaceFactFamily::WorkspaceFileInventory,
            FactSubject::Whole,
            crate::analyzer::workspace_authority::workspace_file_inventory_answer(&project)
                .unwrap(),
        );
        assert_eq!(reads.keys(), &[expected]);
        assert_eq!(reads.unattributed_reads(), 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::{EmptyAnalyzer, FilesystemProject};
    use std::sync::Arc;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14410: an absolute spelling of an analyzer-owned path was read as a root-anchored relative path and reported missing"
    )]
    fn absolute_spellings_of_owned_paths_are_typed_refusals() {
        use crate::analyzer::Project;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("catalog")).unwrap();
        std::fs::write(root.join("src/Shared.java"), "class Shared {}").unwrap();
        std::fs::write(root.join("catalog/model.rs"), "").unwrap();
        let project = Arc::new(FilesystemProject::new(&root).unwrap());
        project.configure_generated_directories(&[root.join("catalog")]);
        let analyzer = EmptyAnalyzer::new(project);
        let resolver = WorkspaceFileResolver::for_analyzer(&analyzer);
        for (relative, class) in [
            (
                ".bifrost/cache/x.db",
                AnalyzerOwnedPathClass::GeneratedState,
            ),
            ("catalog/model.rs", AnalyzerOwnedPathClass::GeneratedState),
            (".git/config", AnalyzerOwnedPathClass::GitMetadata),
            ("src/../.git/config", AnalyzerOwnedPathClass::GitMetadata),
        ] {
            let absolute = root.join(relative).to_string_lossy().into_owned();
            assert!(
                matches!(
                    resolver.resolve_literal(&absolute),
                    ResolvedFileInput::AnalyzerOwned(AnalyzerOwnedPathInput { class: found, .. })
                        if found == class
                ),
                "{absolute}"
            );
            assert!(
                matches!(
                    resolver.classify_selector(&absolute),
                    WorkspacePathSelector::AnalyzerOwned(found) if found == class
                ),
                "{absolute}"
            );
        }
        // A root-anchored spelling that is neither under the root nor owned
        // keeps its existing answer.
        for outside in ["/Shared.java", "/elsewhere/none.rs"] {
            assert!(
                matches!(
                    resolver.resolve_literal(outside),
                    ResolvedFileInput::NotFound(_)
                ),
                "{outside}"
            );
        }
    }

    // Windows rejects `*` in a name with ERROR_INVALID_NAME; no entry can
    // exist under such a name, so it is absent, never a containment refusal.
    #[cfg(windows)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18158: on Windows a glob tried as a literal (`wide/*`) or a path-like symbol with `*` was refused as resolving outside the workspace"
    )]
    fn names_windows_cannot_represent_are_absent_not_refused() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("wide")).unwrap();
        std::fs::write(root.join("wide/a.rs"), "").unwrap();
        let project = Arc::new(FilesystemProject::new(&root).unwrap());
        let analyzer = EmptyAnalyzer::new(project);
        let resolver = WorkspaceFileResolver::for_analyzer(&analyzer);
        for name in ["wide/*", "(*Store).Get"] {
            assert!(
                matches!(
                    resolver.resolve_literal(name),
                    ResolvedFileInput::NotFound(_)
                ),
                "{name}"
            );
        }
    }

    #[test]
    fn relative_path_normalization_removes_rendered_current_directory() {
        let normalized = normalize_relative_components(Path::new("./src/main.rs")).unwrap();
        assert_eq!(workspace_relative_slash_path(&normalized), "src/main.rs");
    }

    #[test]
    fn file_selector_scope_reports_resolved_exact_and_ambiguous_paths() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temp.path().join("src")).unwrap();
        std::fs::create_dir_all(temp.path().join("tests")).unwrap();
        std::fs::write(temp.path().join("src/Shared.java"), "class Shared {}").unwrap();
        std::fs::write(temp.path().join("tests/Shared.java"), "class Shared {}").unwrap();
        let project = Arc::new(FilesystemProject::new(temp.path()).unwrap());
        let analyzer = EmptyAnalyzer::new(project);
        let resolver = WorkspaceFileResolver::for_analyzer(&analyzer);

        let exact = resolver.classify_selector("src/Shared.java");
        if !matches!(exact, WorkspacePathSelector::Files(_)) {
            panic!("exact workspace file did not resolve");
        }
        assert_eq!(exact.scope_paths(), ["src/Shared.java"]);

        let ambiguous = resolver.classify_selector("Shared.java");
        if !matches!(ambiguous, WorkspacePathSelector::Files(_)) {
            panic!("ambiguous basename did not resolve to its workspace files");
        }
        assert_eq!(
            ambiguous.scope_paths(),
            ["src/Shared.java", "tests/Shared.java"]
        );
    }

    #[test]
    fn filesystem_selectors_resolve_paths_and_report_their_scope() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temp.path().join("src/deep")).unwrap();
        std::fs::create_dir_all(temp.path().join("tests")).unwrap();
        std::fs::write(temp.path().join("src/Shared.java"), "class Shared {}").unwrap();
        std::fs::write(temp.path().join("src/deep/B.java"), "class B {}").unwrap();
        std::fs::write(temp.path().join("tests/C.java"), "class C {}").unwrap();
        std::fs::write(temp.path().join("name with space.java"), "class Spaced {}").unwrap();
        let project = Arc::new(FilesystemProject::new(temp.path()).unwrap());
        let analyzer = EmptyAnalyzer::new(project);
        let resolver = WorkspaceFileResolver::for_analyzer(&analyzer);

        for root_spelling in [".", "./", r".\"] {
            let root = resolver.classify_selector(root_spelling);
            assert_eq!(root.scope_paths(), [""]);
            assert!(root.matches("src/Shared.java"));
            assert!(root.matches("tests/C.java"));
        }

        let immediate = resolver.classify_selector("src/*.java");
        let backslash_glob = resolver.classify_selector(r"src\*.java");
        let recursive = resolver.classify_selector("src/**/*.java");
        for selector in [&immediate, &backslash_glob] {
            assert!(selector.matches("src/Shared.java"));
            assert!(!selector.matches("src/deep/B.java"));
            assert!(!selector.matches("tests/C.java"));
        }
        assert_eq!(immediate.scope_paths(), backslash_glob.scope_paths());
        assert!(recursive.matches("src/Shared.java"));
        assert!(recursive.matches("src/deep/B.java"));

        let directory = resolver.classify_selector("src");
        assert_eq!(directory.scope_paths(), ["src/"]);
        assert!(directory.matches("src/deep/B.java"));
        let exact = resolver.classify_selector("src/Shared.java");
        assert_eq!(exact.scope_paths(), ["src/Shared.java"]);
        assert!(
            !resolver
                .classify_selector("missing.java")
                .matches("src/Shared.java")
        );

        assert!(matches!(
            resolver.resolve_literal("  src/Shared.java  "),
            ResolvedFileInput::File(_)
        ));
        assert!(matches!(
            resolver.resolve_literal("  Shared.java  "),
            ResolvedFileInput::File(_)
        ));
        assert!(matches!(
            resolver.resolve_literal("name with space.java"),
            ResolvedFileInput::File(_)
        ));

        let root_shared = resolver.resolve_literal(r"\Shared.java");
        assert!(matches!(root_shared, ResolvedFileInput::NotFound(_)));
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14723: a bare FIFO selected a different file with the same basename"
    )]
    fn literal_fifo_stops_basename_fallback() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/notes.txt"), "notes").unwrap();
        crate::test_support::create_fifo(&root.join("notes.txt"));

        let project = Arc::new(FilesystemProject::new(root).unwrap());
        let analyzer = EmptyAnalyzer::new(project);
        let resolver = WorkspaceFileResolver::for_analyzer(&analyzer);
        assert!(matches!(
            resolver.resolve_literal("notes.txt"),
            ResolvedFileInput::Blocked {
                kind: WorkspacePathKind::Other,
                ..
            }
        ));

        assert!(matches!(
            resolver.classify_selector("notes.txt"),
            WorkspacePathSelector::Unmatched
        ));

        // A project's own listing can describe a different view from the
        // checkout containing the FIFO. Only a recorded omission refuses it.
        use crate::analyzer::FileSetProject;
        let project = Arc::new(FileSetProject::from_listing(
            root,
            [PathBuf::from("sub/notes.txt")],
            Vec::new(),
        ));
        let analyzer = EmptyAnalyzer::new(project);
        let resolver = WorkspaceFileResolver::for_analyzer(&analyzer);
        assert!(matches!(
            resolver.resolve_literal("notes.txt"),
            ResolvedFileInput::File(file) if file.rel_path() == Path::new("sub/notes.txt")
        ));
    }

    #[test]
    fn relative_path_normalization_rejects_parent_escape() {
        assert!(normalize_relative_components(Path::new("./src")).is_some());
        assert!(normalize_relative_components(Path::new("src/../../outside")).is_none());
        assert!(normalize_relative_components(Path::new("../outside")).is_none());
    }
}
