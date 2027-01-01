use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_core::analyzer::project::{PartialWorkspaceListing, Project};

use brokk_bifrost_core::git_file::parse_rev_path;

use brokk_bifrost_core::git_file::{PinnedRevisionTree, RevisionPathDecision};

use brokk_bifrost_core::git_file::resolve_git_file_path;

use brokk_bifrost_core::analyzer_owned_paths::AnalyzerOwnedPathClass;

use crate::model_context;

use brokk_bifrost_analysis::path_utils::AmbiguousPathInput;

use brokk_bifrost_analysis::path_utils::AnalyzerOwnedPathInput;

use brokk_bifrost_core::analyzer::project::SourcePathRefusal;

use brokk_bifrost_core::analyzer_owned_paths::analyzer_owned_refusal;

use brokk_bifrost_analysis::path_utils::ResolvedFileInput;

use brokk_bifrost_analysis::path_utils::WorkspaceFileResolver;

use brokk_bifrost_analysis::path_utils::WorkspacePathSelector;

use brokk_bifrost_core::path_utils::has_drive_letter_prefix;

use brokk_bifrost_core::path_utils::normalize_pattern;

use brokk_bifrost_core::path_utils::rel_path_string;

use brokk_bifrost_core::analyzer::project_reads::{WorkspacePathKind, pinned_bytes_unavailable};
use brokk_bifrost_core::contained_read;
use rayon::prelude::*;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

const DEFAULT_FIND_FILES_CONTAINING_LIMIT: usize = 50;
const DEFAULT_SEARCH_FILE_CONTENTS_CONTEXT: usize = 2;
const MAX_PER_FILE_SEARCH_MATCHES: usize = 50;
const MAX_FILE_BYTES_FOR_CONTENT_SEARCH: u64 = 5 * 1024 * 1024;
const MAX_CONTEXT_LINES: usize = 20;
const MAX_TOTAL_SEARCH_MATCHES: usize = 500;
const MAX_LINES_PER_FILE_SCAN: usize = 200_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetFileContentsParams {
    pub file_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindFilesContainingParams {
    pub patterns: Vec<String>,
    #[serde(default = "default_find_files_containing_limit")]
    pub limit: usize,
    #[serde(default)]
    pub case_insensitive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchFileContentsParams {
    pub patterns: Vec<String>,
    #[serde(default)]
    pub file_path: Option<String>,
    #[serde(default = "default_search_file_contents_context")]
    pub context_lines: usize,
    #[serde(default)]
    pub case_insensitive: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct GetFileContentsResult {
    pub files: Vec<FileContent>,
    pub not_found: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub ambiguous_paths: Vec<AmbiguousPathInput>,
    /// Always serialized. `false` when a read behind the answer failed or was
    /// refused; `incomplete_reasons` says why (#15918).
    pub complete: bool,
    #[serde(default)]
    pub incomplete_reasons: Vec<String>,
    /// Inputs in the analyzer-owned namespace (git metadata, generated state,
    /// store files). They are refused whether or not they exist, and appear
    /// here only, never in `not_found`.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub analyzer_owned_paths: Vec<AnalyzerOwnedPathInput>,
}

impl crate::searchtools::summaries::ReadCompleted for GetFileContentsResult {
    fn reports_complete(&self) -> bool {
        self.complete && self.incomplete_reasons.is_empty()
    }

    fn mark_read_incomplete(
        &mut self,
        reason: crate::searchtools::summaries::SummaryIncompleteReason,
    ) {
        self.complete = false;
        self.incomplete_reasons
            .push(crate::searchtools::summaries::read_incomplete_notice(Some(
                reason,
            )));
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FileContent {
    pub path: String,
    pub content: String,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_lines: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_lines: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tail_lines: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FindFilesContainingResult {
    pub files: Vec<String>,
    pub truncated: bool,
    pub invalid_patterns: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub incomplete_reasons: Vec<String>,
}

impl crate::searchtools::summaries::ReadCompleted for FindFilesContainingResult {
    fn reports_complete(&self) -> bool {
        self.incomplete_reasons.is_empty()
    }

    fn mark_read_incomplete(
        &mut self,
        reason: crate::searchtools::summaries::SummaryIncompleteReason,
    ) {
        self.incomplete_reasons
            .push(crate::searchtools::summaries::read_incomplete_notice(Some(
                reason,
            )));
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchFileContentsResult {
    pub matches: Vec<FileMatchGroup>,
    pub truncated: bool,
    pub invalid_patterns: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub incomplete_reasons: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub ambiguous_paths: Vec<AmbiguousPathInput>,
    /// `file_path` as the caller wrote it, when it names no workspace file and
    /// no workspace directory. Without it an empty result reads as "this
    /// pattern is nowhere in those files" rather than "those files do not
    /// exist" (#3092).
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub unmatched_paths: Vec<String>,
    /// `file_path` as the caller wrote it, when it names a path in the
    /// analyzer-owned namespace. It is refused whether or not it exists and
    /// appears here only, never in `unmatched_paths`.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub analyzer_owned_paths: Vec<AnalyzerOwnedPathInput>,
}

impl crate::searchtools::summaries::ReadCompleted for SearchFileContentsResult {
    fn reports_complete(&self) -> bool {
        self.incomplete_reasons.is_empty()
    }

    fn mark_read_incomplete(
        &mut self,
        reason: crate::searchtools::summaries::SummaryIncompleteReason,
    ) {
        self.incomplete_reasons
            .push(crate::searchtools::summaries::read_incomplete_notice(Some(
                reason,
            )));
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FileMatchGroup {
    pub path: String,
    pub matches: Vec<LineMatch>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct LineMatch {
    pub line: usize,
    pub text: String,
    pub before: Vec<String>,
    pub after: Vec<String>,
}

pub fn get_file_contents(
    analyzer: &dyn IAnalyzer,
    params: GetFileContentsParams,
) -> GetFileContentsResult {
    let project = analyzer.project();
    let resolver = WorkspaceFileResolver::for_analyzer(analyzer);
    let mut files = Vec::new();
    let mut not_found = Vec::new();
    let mut ambiguous_paths = Vec::new();
    let mut analyzer_owned_paths = Vec::new();
    let mut incomplete_reasons = Vec::new();

    for input in params.file_paths {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Windows filenames cannot contain `:`, so a non-drive `rev:path`
        // selector cannot name a live workspace file on Windows. Its literal
        // is judged by the analyzer-owned namespace alone, before live path
        // validation rejects the colon; the revision branch below then applies
        // the same ownership refusals as on every other host.
        let resolved = match windows_only_rev_path(trimmed, cfg!(windows)) {
            Some(_) => lexically_owned_literal(project, trimmed),
            None => resolver.resolve_literal(trimmed),
        };
        // A refusal at the literal path, kept when the spelling could also be
        // `rev:path` so a Git ref that shares a generated directory prefix
        // (`catalog/topic:src/ok.rs`) still reads history.
        let mut owned_literal = None;
        match &resolved {
            ResolvedFileInput::File(file) => {
                match project.read_source(file) {
                    Ok(content) => files.push(file_content(rel_path_string(file), &content)),
                    Err(error) => {
                        incomplete_reasons
                            .push(format!("read_source {}: {error}", rel_path_string(file)));
                        record_read_failure(
                            trimmed,
                            &error,
                            &mut not_found,
                            &mut analyzer_owned_paths,
                        );
                    }
                }
                continue;
            }
            ResolvedFileInput::AnalyzerOwned(item) => {
                if parse_rev_path(trimmed).is_none() {
                    analyzer_owned_paths.push(item.clone());
                    continue;
                }
                owned_literal = Some(item.clone());
            }
            ResolvedFileInput::Blocked { .. }
            | ResolvedFileInput::Ambiguous(_)
            | ResolvedFileInput::NotFound(_) => {}
        }

        // A blocked literal claims the input before the colon, drive or
        // revision branches can reinterpret it.
        if let ResolvedFileInput::Blocked { input, kind } = &resolved {
            let entry = blocked_input(input, *kind);
            if blocked_read_is_incomplete(*kind) {
                incomplete_reasons.push(format!("read_source {entry}"));
            }
            not_found.push(entry);
            continue;
        }

        // Ownership is already decided for a refused literal, so it is never
        // probed as a colon-named file; a rev-shaped owned literal still
        // reaches the revision branch below.
        if owned_literal.is_none() {
            match literal_workspace_file_with_colon(project, trimmed) {
                Some(ColonLiteral::File(literal_file)) => {
                    match project.read_source(&literal_file) {
                        Ok(content) => {
                            let sampled = model_context::sample(&content);
                            files.push(FileContent {
                                path: rel_path_string(&literal_file),
                                content: sampled.text,
                                truncated: sampled.truncated,
                                total_lines: Some(sampled.total_lines),
                                head_lines: sampled.truncated.then_some(sampled.head_shown),
                                tail_lines: sampled.truncated.then_some(sampled.tail_shown),
                            })
                        }
                        Err(error) => {
                            incomplete_reasons.push(format!(
                                "read_source {}: {error}",
                                rel_path_string(&literal_file)
                            ));
                            not_found.push(unreadable_input(trimmed, &error));
                        }
                    }
                    continue;
                }
                Some(ColonLiteral::Owned(item)) => {
                    analyzer_owned_paths.push(item);
                    continue;
                }
                Some(ColonLiteral::Refused { diagnostic, kind }) => {
                    if blocked_read_is_incomplete(kind) {
                        incomplete_reasons.push(format!("read_source {diagnostic}"));
                    }
                    not_found.push(diagnostic);
                    continue;
                }
                None => {}
            }
        }

        if has_drive_letter_prefix(&normalize_pattern(trimmed)) {
            match owned_literal {
                Some(item) => analyzer_owned_paths.push(item),
                None => not_found.push(trimmed.to_string()),
            }
            continue;
        }

        if let Some((rev, path)) = parse_rev_path(trimmed) {
            let abs_path = resolve_git_file_path(path, project.root());
            let refused = |class| AnalyzerOwnedPathInput {
                input: trimmed.to_string(),
                class,
            };
            // A revision spelling of an analyzer-owned path is refused like
            // the live one, even outside any repository. The lexical check
            // runs before the pinned tree opens, so a revision selector never
            // reads a blob the live spelling would refuse.
            if let Some(class) = classify_rev_target(project, &abs_path) {
                analyzer_owned_paths.push(refused(class));
                continue;
            }
            match read_pinned_revision_file(project.root(), rev, path) {
                Ok(content) => files.push(file_content(trimmed.to_string(), &content)),
                Err(err) => match owned_literal {
                    Some(item) => analyzer_owned_paths.push(item),
                    None => {
                        if err.is_incomplete() {
                            incomplete_reasons.push(format!("read_source {trimmed}: {err}"));
                        }
                        not_found.push(err.to_string());
                    }
                },
            }
            continue;
        }

        match resolved {
            ResolvedFileInput::File(_)
            | ResolvedFileInput::AnalyzerOwned(_)
            | ResolvedFileInput::Blocked { .. } => {
                unreachable!("file, owned and blocked cases handled above")
            }
            ResolvedFileInput::Ambiguous(item) => ambiguous_paths.push(item),
            ResolvedFileInput::NotFound(item) => not_found.push(item),
        }
    }

    GetFileContentsResult {
        files,
        not_found,
        ambiguous_paths,
        analyzer_owned_paths,
        complete: incomplete_reasons.is_empty(),
        incomplete_reasons,
    }
}

fn file_content(path: String, content: &str) -> FileContent {
    let sampled = model_context::sample(content);
    FileContent {
        path,
        content: sampled.text,
        truncated: sampled.truncated,
        total_lines: Some(sampled.total_lines),
        head_lines: sampled.truncated.then_some(sampled.head_shown),
        tail_lines: sampled.truncated.then_some(sampled.tail_shown),
    }
}

/// A read that failed after resolution. An analyzer-owned refusal (a raced
/// path) lands in its own bucket; any other failure is `not_found`.
fn record_read_failure(
    input: &str,
    error: &std::io::Error,
    not_found: &mut Vec<String>,
    analyzer_owned_paths: &mut Vec<AnalyzerOwnedPathInput>,
) {
    match analyzer_owned_refusal(error) {
        Some(refusal) => analyzer_owned_paths.push(AnalyzerOwnedPathInput {
            input: input.to_string(),
            class: refusal.class,
        }),
        None => not_found.push(unreadable_input(input, error)),
    }
}

/// The ownership class of an absolute `rev:path` target, by workspace
/// admission when it lies under the root and by the namespace otherwise.
fn classify_rev_target(
    project: &dyn Project,
    candidate: &std::path::Path,
) -> Option<AnalyzerOwnedPathClass> {
    if let Ok(relative) = candidate.strip_prefix(project.root())
        && let Some(SourcePathRefusal::Owned(class)) = project.source_path_refusal(relative)
    {
        return Some(class);
    }
    project.analyzer_owned_paths().classify(candidate)
}

/// A `rev:path` literal that cannot name a live file, judged by the
/// analyzer-owned namespace without any probe of disk: owned when its
/// workspace-relative spelling lies in that namespace, otherwise not found.
fn lexically_owned_literal(project: &dyn Project, input: &str) -> ResolvedFileInput {
    let class = brokk_bifrost_core::analyzer_owned_paths::normalize_relative(Path::new(
        &normalize_pattern(input),
    ))
    .and_then(|relative| {
        project
            .analyzer_owned_paths()
            .classify(&project.root().join(relative))
    });
    match class {
        Some(class) => ResolvedFileInput::AnalyzerOwned(AnalyzerOwnedPathInput {
            input: input.to_string(),
            class,
        }),
        None => ResolvedFileInput::NotFound(input.to_string()),
    }
}

/// On Windows, a colon cannot appear in any workspace-relative filename
/// component, so a non-drive `rev:path` selector can never be a live file and
/// must bypass live literal path validation.
fn windows_only_rev_path(trimmed: &str, windows: bool) -> Option<(&str, &str)> {
    if !windows || has_drive_letter_prefix(&normalize_pattern(trimmed)) {
        return None;
    }
    parse_rev_path(trimmed)
}

/// Resolve a colon-bearing literal through the project's own path decision.
/// `Some(Ok(file))` claims the input as an admitted workspace file,
/// `Some(Err(diagnostic))` claims it as blocked, and `None` lets the caller
/// try the `rev:path` grammar: only a view-confirmed nonliteral may fall
/// through. No file is minted for an unadmitted revision entry.
/// A colon-bearing literal the view claims outright. An analyzer-owned
/// spelling keeps its typed class so callers report it as a refusal, never as
/// an ordinary missing file.
enum ColonLiteral {
    File(ProjectFile),
    Owned(AnalyzerOwnedPathInput),
    Refused {
        diagnostic: String,
        kind: WorkspacePathKind,
    },
}

fn literal_workspace_file_with_colon(project: &dyn Project, input: &str) -> Option<ColonLiteral> {
    if cfg!(windows) {
        return None;
    }
    parse_rev_path(input)?;
    let normalized = normalize_pattern(input);
    let path = std::path::Path::new(&normalized);
    if path.is_absolute() || path.has_root() {
        return None;
    }

    let mut rel = std::path::PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(part) => rel.push(part),
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => return None,
        }
    }
    if rel.as_os_str().is_empty() {
        return None;
    }

    // Ownership is a namespace property, decided before any probe of disk:
    // a colon-named literal in the analyzer-owned namespace is refused, never
    // read, even when the view would otherwise admit the spelling.
    if let Some(SourcePathRefusal::Owned(class)) = project.source_path_refusal(&rel) {
        return Some(ColonLiteral::Owned(AnalyzerOwnedPathInput {
            input: input.to_string(),
            class,
        }));
    }
    // The view claims a legitimate literal outright: an admitted file, or any
    // blocked outcome. Only a view-confirmed nonliteral or proven absence may
    // try `parse_rev_path`.
    match project.lookup_literal(&rel) {
        (Some(file), _) => Some(ColonLiteral::File(file)),
        (None, WorkspacePathKind::Absent | WorkspacePathKind::Directory) => None,
        (None, kind) => Some(ColonLiteral::Refused {
            diagnostic: blocked_input(&normalized, kind),
            kind,
        }),
    }
}

/// Whether a refused literal left the answer missing: the workspace refused the
/// path or could not certify it, or the view saw a file it will not admit. A
/// non-regular file is a definitive answer, not a missing read.
fn blocked_read_is_incomplete(kind: WorkspacePathKind) -> bool {
    matches!(
        kind,
        WorkspacePathKind::File | WorkspacePathKind::Refused | WorkspacePathKind::Indeterminate
    )
}

fn blocked_input(input: &str, kind: WorkspacePathKind) -> String {
    match kind {
        WorkspacePathKind::Refused => {
            format!("{input}: the path resolves outside the workspace; the read was refused")
        }
        WorkspacePathKind::Indeterminate => {
            format!("{input}: the workspace cannot certify this path; the read is unavailable")
        }
        WorkspacePathKind::Other => format!("{input}: not a regular file"),
        _ => input.to_string(),
    }
}

/// Read an explicit `rev:path` through a pinned revision tree: lexical
/// admission with pinned modes, then a pinned blob read. Symlink, gitlink,
/// nonregular and outside-scope coordinates are refused without live
/// canonicalization.
#[derive(Debug)]
enum PinnedRevisionReadError {
    /// The input definitively names no file; the answer is complete.
    Absent(String),
    /// The read failed or was refused; the answer is incomplete.
    Incomplete(String),
}

impl PinnedRevisionReadError {
    fn is_incomplete(&self) -> bool {
        matches!(self, Self::Incomplete(_))
    }
}

impl std::fmt::Display for PinnedRevisionReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent(message) | Self::Incomplete(message) => f.write_str(message),
        }
    }
}

fn read_pinned_revision_file(
    root: &Path,
    rev: &str,
    path: &str,
) -> Result<String, PinnedRevisionReadError> {
    let rel = historical_coordinate(path, root).map_err(PinnedRevisionReadError::Incomplete)?;
    let pinned = PinnedRevisionTree::open(root, rev).map_err(|err| {
        PinnedRevisionReadError::Incomplete(format!("bad git revision `{rev}`: {err}"))
    })?;
    let display = rel.to_string_lossy().replace('\\', "/");
    let oid = match pinned.lookup(&rel) {
        Ok(RevisionPathDecision::File { oid, .. }) => oid,
        Ok(RevisionPathDecision::Absent) => {
            return Err(PinnedRevisionReadError::Absent(format!(
                "path `{display}` is absent at git revision `{rev}`"
            )));
        }
        Ok(RevisionPathDecision::Refused) => {
            return Err(PinnedRevisionReadError::Incomplete(format!(
                "`{rev}:{display}` is a symbolic link; the read was refused"
            )));
        }
        Ok(RevisionPathDecision::Other) => {
            return Err(PinnedRevisionReadError::Absent(format!(
                "`{rev}:{display}` is not a regular file"
            )));
        }
        Ok(RevisionPathDecision::Directory) => {
            return Err(PinnedRevisionReadError::Absent(format!(
                "`{rev}:{display}` is a directory"
            )));
        }
        Ok(RevisionPathDecision::Indeterminate) => {
            return Err(PinnedRevisionReadError::Absent(format!(
                "`{rev}:{display}` is unavailable (a gitlink or opaque entry)"
            )));
        }
        Err(error) => {
            return Err(PinnedRevisionReadError::Incomplete(format!(
                "unable to inspect `{rev}:{display}`: {error}"
            )));
        }
    };
    let bytes = pinned.read_blob(&rel, oid).map_err(|err| {
        PinnedRevisionReadError::Incomplete(format!("failed to read `{rev}:{display}`: {err}"))
    })?;
    if looks_binary(&bytes) {
        return Err(PinnedRevisionReadError::Absent(format!(
            "path `{display}` at git revision `{rev}` is binary and cannot be returned as text"
        )));
    }
    // Non-UTF8 text (legacy encodings like Windows-1252/GBK) passes the
    // binary check above; convert lossily so pinned-revision reads tolerate
    // the same files a live session does.
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The lexical workspace-relative coordinate of a historical path, without
/// touching the live filesystem. Preserves native filename components (such as
/// a literal backslash in a Unix Git entry name).
fn historical_coordinate(path: &str, root: &Path) -> Result<std::path::PathBuf, String> {
    let trimmed = path.trim();
    let absolute = resolve_git_file_path(trimmed, root);
    let rel = absolute.strip_prefix(root).map_err(|_| {
        format!(
            "path is outside the workspace: {} (workspace: {})",
            absolute.display(),
            root.display()
        )
    })?;
    let mut normalized = std::path::PathBuf::new();
    for component in rel.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(name) => {
                brokk_bifrost_core::path_normalization::push_literal_component(
                    &mut normalized,
                    name,
                );
            }
            _ => return Err(format!("invalid workspace path: {trimmed}")),
        }
    }
    if normalized.as_os_str().is_empty() {
        return Err(format!("invalid workspace path: {trimmed}"));
    }
    Ok(normalized)
}

/// The same classification libgit2's `git_blob_is_binary` applies: a NUL byte
/// in the first 8000 bytes.
fn looks_binary(bytes: &[u8]) -> bool {
    const BINARY_SNIFF_BYTES: usize = 8000;
    bytes.iter().take(BINARY_SNIFF_BYTES).any(|byte| *byte == 0)
}

/// A `not_found` entry for an input whose read failed. A read the workspace
/// refused (a path resolving outside it, or a FIFO or device where a file was
/// expected) says so, rather than reading as an absent file.
fn unreadable_input(input: &str, error: &std::io::Error) -> String {
    if contained_read::refusal(error).is_some() || contained_read::NonRegularFile::is(error) {
        format!("{input}: {error}")
    } else {
        input.to_string()
    }
}

pub fn find_files_containing(
    analyzer: &dyn IAnalyzer,
    params: FindFilesContainingParams,
) -> FindFilesContainingResult {
    let project = analyzer.project();
    let limit = params.limit.max(1);

    let (regexes, invalid_patterns) = compile_regexes(&params.patterns, params.case_insensitive);
    if regexes.is_empty() {
        return FindFilesContainingResult {
            files: Vec::new(),
            truncated: false,
            invalid_patterns,
            incomplete_reasons: Vec::new(),
        };
    }

    let (all_files, mut incomplete_reasons) = listed_files(project);
    let files: Vec<ProjectFile> = all_files.into_iter().collect();
    let attribution = brokk_bifrost_analysis::analyzer::CarriedContext::current();
    let results: Vec<(Option<String>, Option<String>)> = files
        .into_par_iter()
        .map(|file| {
            attribution.run(|| {
                let contents = match read_searchable(project, &file) {
                    SearchRead::Text(contents) => contents,
                    SearchRead::Skip => return (None, None),
                    // A refused read or unavailable pinned bytes leave the
                    // answer incomplete (#22432).
                    SearchRead::Unreadable(error)
                        if contained_read::refusal(&error).is_some()
                            || pinned_bytes_unavailable(&error) =>
                    {
                        return (
                            None,
                            Some(format!("read_source {}: {error}", rel_path_string(&file))),
                        );
                    }
                    SearchRead::Unreadable(_) => return (None, None),
                };
                if regexes.iter().any(|regex| regex.is_match(&contents)) {
                    (Some(rel_path_string(&file)), None)
                } else {
                    (None, None)
                }
            })
        })
        .collect();
    let mut matched = Vec::new();
    for (file, reason) in results {
        matched.extend(file);
        incomplete_reasons.extend(reason);
    }

    matched.sort();
    matched.dedup();
    let truncated = matched.len() > limit;
    matched.truncate(limit);
    FindFilesContainingResult {
        files: matched,
        truncated,
        invalid_patterns,
        incomplete_reasons,
    }
}

/// The workspace files to search and the reasons the listing is incomplete.
/// A walk that failed under part of the tree still searches the files it did
/// enumerate, so one unreadable directory does not erase the whole answer.
fn listed_files(project: &dyn Project) -> (BTreeSet<ProjectFile>, Vec<String>) {
    match project.all_files_with_omissions() {
        Ok(listing) => {
            let reasons = listing.omissions().iter().filter(|row|
                row.reason == brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason::WalkError
            ).map(|row| format!("workspace listing incomplete at {}", row.path.display())).collect();
            (listing.files().as_ref().clone(), reasons)
        }
        Err(err) => (
            PartialWorkspaceListing::files_of(&err)
                .cloned()
                .unwrap_or_default(),
            vec![format!("all_files: {err}")],
        ),
    }
}

pub fn search_file_contents(
    analyzer: &dyn IAnalyzer,
    params: SearchFileContentsParams,
) -> SearchFileContentsResult {
    let project = analyzer.project();
    let resolver = WorkspaceFileResolver::for_analyzer(analyzer);

    let (regexes, invalid_patterns) = compile_regexes(&params.patterns, params.case_insensitive);
    if regexes.is_empty() {
        return SearchFileContentsResult {
            matches: Vec::new(),
            truncated: false,
            invalid_patterns,
            ambiguous_paths: Vec::new(),
            unmatched_paths: Vec::new(),
            analyzer_owned_paths: Vec::new(),
            incomplete_reasons: Vec::new(),
        };
    }

    let mut ambiguous_paths = Vec::new();
    let mut unmatched_paths = Vec::new();
    let mut analyzer_owned_paths = Vec::new();
    let mut selector_reasons = Vec::new();
    let filter_requested = params
        .file_path
        .as_deref()
        .is_some_and(|raw| !raw.trim().is_empty());
    // The same selector reading every path-scoped tool uses: a directory names
    // the files under it, and a selector that names nothing is reported rather
    // than silently searching an empty file set (#3092).
    let path_filter = params.file_path.as_deref().and_then(|raw| {
        match resolver.classify_selector(raw) {
            // Only a blank selector means no restriction. A malformed glob
            // must select no files and remain visible to the caller.
            WorkspacePathSelector::Invalid if !filter_requested => None,
            WorkspacePathSelector::Invalid | WorkspacePathSelector::Unmatched => {
                unmatched_paths.push(raw.trim().to_string());
                Some(WorkspacePathSelector::Unmatched)
            }
            WorkspacePathSelector::Refused => {
                unmatched_paths.push(format!(
                    "{}: the path resolves outside the workspace; the read was refused",
                    raw.trim()
                ));
                Some(WorkspacePathSelector::Refused)
            }
            WorkspacePathSelector::AnalyzerOwned(class) => {
                analyzer_owned_paths.push(AnalyzerOwnedPathInput {
                    input: raw.trim().to_string(),
                    class,
                });
                Some(WorkspacePathSelector::AnalyzerOwned(class))
            }
            WorkspacePathSelector::Indeterminate => {
                // The view cannot certify the selector's path: the scan is
                // incomplete, never a confident zero-match answer.
                selector_reasons.push(format!(
                    "path_selector {}: the workspace cannot certify this path",
                    raw.trim()
                ));
                Some(WorkspacePathSelector::Indeterminate)
            }
            matcher => {
                // An ambiguous basename is reported as such rather than
                // searched: which file the caller meant decides the answer.
                if let WorkspacePathSelector::Files(paths) = &matcher
                    && paths.len() > 1
                {
                    ambiguous_paths.push(AmbiguousPathInput {
                        input: raw.trim().to_string(),
                        matches: paths.clone(),
                    });
                    return None;
                }
                Some(matcher)
            }
        }
    });

    let (all_files, listing_reasons) = listed_files(project);

    let context = params.context_lines.min(MAX_CONTEXT_LINES);
    let candidates: Vec<ProjectFile> = if filter_requested && !ambiguous_paths.is_empty() {
        Vec::new()
    } else {
        all_files
            .into_iter()
            .filter(|file| {
                path_filter
                    .as_ref()
                    .is_none_or(|filter| filter.matches(&rel_path_string(file)))
            })
            .collect()
    };

    let attribution = brokk_bifrost_analysis::analyzer::CarriedContext::current();
    let results: Vec<(Option<FileMatchGroup>, Option<String>)> = candidates
        .into_par_iter()
        .map(|file| {
            attribution.run(|| {
                let contents = match read_searchable(project, &file) {
                    SearchRead::Text(contents) => contents,
                    SearchRead::Skip => return (None, None),
                    SearchRead::Unreadable(err) => {
                        return (
                            None,
                            Some(format!("read_source {}: {err}", rel_path_string(&file))),
                        );
                    }
                };
                // Bound the per-file line count before allocating `Vec<&str>`.
                // A 5 MB single-byte-line file would otherwise produce ~5M slices
                // (≈120 MB of Vec headers) across rayon workers — a memory-pressure
                // amplifier despite the byte cap.
                let line_count = contents.bytes().filter(|&b| b == b'\n').count()
                    + usize::from(!contents.ends_with('\n'));
                if line_count > MAX_LINES_PER_FILE_SCAN {
                    return (
                        None,
                        Some(format!("line_limit: {}", rel_path_string(&file))),
                    );
                }
                let lines: Vec<&str> = contents.split('\n').collect();
                let mut hits = Vec::new();
                let mut file_truncated = false;
                for (idx, line) in lines.iter().enumerate() {
                    if regexes.iter().any(|regex| regex.is_match(line)) {
                        if hits.len() >= MAX_PER_FILE_SEARCH_MATCHES {
                            file_truncated = true;
                            break;
                        }
                        let before_start = idx.saturating_sub(context);
                        let before = lines[before_start..idx]
                            .iter()
                            .map(|l| model_context::truncate_line(l))
                            .collect();
                        let after_end = (idx + 1 + context).min(lines.len());
                        let after = lines[idx + 1..after_end]
                            .iter()
                            .map(|l| model_context::truncate_line(l))
                            .collect();
                        hits.push(LineMatch {
                            line: idx + 1,
                            text: model_context::truncate_line(line),
                            before,
                            after,
                        });
                    }
                }
                if hits.is_empty() {
                    (None, None)
                } else {
                    (
                        Some(FileMatchGroup {
                            path: rel_path_string(&file),
                            matches: hits,
                            truncated: file_truncated,
                        }),
                        None,
                    )
                }
            })
        })
        .collect();

    let mut groups = Vec::new();
    let mut incomplete_reasons = listing_reasons;
    incomplete_reasons.append(&mut selector_reasons);
    for (group, reason) in results {
        if let Some(group) = group {
            groups.push(group);
        }
        if let Some(reason) = reason {
            incomplete_reasons.push(reason);
        }
    }
    incomplete_reasons.sort();
    groups.sort_by(|left, right| left.path.cmp(&right.path));

    let mut truncated =
        !incomplete_reasons.is_empty() || groups.iter().any(|group| group.truncated);
    let mut total: usize = 0;
    let mut keep = groups.len();
    for (idx, group) in groups.iter().enumerate() {
        total = total.saturating_add(group.matches.len());
        if total > MAX_TOTAL_SEARCH_MATCHES {
            keep = idx;
            truncated = true;
            break;
        }
    }
    groups.truncate(keep);

    SearchFileContentsResult {
        matches: groups,
        truncated,
        invalid_patterns,
        ambiguous_paths,
        unmatched_paths,
        analyzer_owned_paths,
        incomplete_reasons,
    }
}

fn compile_regexes(patterns: &[String], case_insensitive: bool) -> (Vec<Regex>, Vec<String>) {
    let mut invalid_patterns = Vec::new();
    let regexes: Vec<Regex> = patterns
        .iter()
        .filter_map(|raw| {
            let pattern = raw.trim();
            if pattern.is_empty() {
                return None;
            }
            match RegexBuilder::new(pattern)
                .case_insensitive(case_insensitive)
                .build()
            {
                Ok(regex) => Some(regex),
                Err(_) => {
                    invalid_patterns.push(raw.clone());
                    None
                }
            }
        })
        .collect();
    (regexes, invalid_patterns)
}

/// What a content search reads from one listed file.
enum SearchRead {
    Text(String),
    /// Binary, over the size cap, or gone since it was listed.
    Skip,
    Unreadable(std::io::Error),
}

/// Read `file` for a content search through the project, which resolves it
/// beneath the checkout that owns it and bounds the read, so containment is
/// decided by the open that returns the bytes. Files large enough to risk
/// memory are skipped unread; a NUL byte in the first 8 KB, or bytes the
/// source decoder rejects as binary, mark a binary file.
fn read_searchable(project: &dyn Project, file: &ProjectFile) -> SearchRead {
    const SNIFF_BYTES: usize = 8192;
    let limit = usize::try_from(MAX_FILE_BYTES_FOR_CONTENT_SEARCH).expect("cap fits usize");
    match project.read_source_limited(file, limit) {
        Ok(Some(text)) => {
            let sniff = &text.as_bytes()[..text.len().min(SNIFF_BYTES)];
            if sniff.contains(&0) {
                SearchRead::Skip
            } else {
                SearchRead::Text(text)
            }
        }
        Ok(None) => SearchRead::Skip,
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound
                || error.get_ref().is_some_and(|cause| {
                    cause.is::<brokk_bifrost_core::analyzer::project::BinarySourceRejection>()
                }) =>
        {
            SearchRead::Skip
        }
        Err(error) => SearchRead::Unreadable(error),
    }
}

fn default_find_files_containing_limit() -> usize {
    DEFAULT_FIND_FILES_CONTAINING_LIMIT
}

fn default_search_file_contents_context() -> usize {
    DEFAULT_SEARCH_FILE_CONTENTS_CONTEXT
}

#[cfg(test)]
mod tests {

    use crate::file_tools::*;

    use brokk_bifrost_analysis::test_support::AnalyzerFixture as Fixture;

    #[test]
    fn pinned_bytes_unavailable_makes_content_search_incomplete() {
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_core::analyzer::project::TestProject;
        use brokk_bifrost_core::analyzer::project_reads::PinnedBytesUnavailable;
        use brokk_bifrost_rust_analysis::RustAnalyzer;
        use std::collections::BTreeSet;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct UnavailableProject(TestProject, Arc<AtomicUsize>);
        impl Project for UnavailableProject {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn analyzable_files(
                &self,
                _language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.all_files()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                Ok(BTreeSet::from([ProjectFile::new(self.root(), "a.rs")]))
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                (path == Path::new("a.rs")).then(|| ProjectFile::new(self.root(), path))
            }
            fn read_source_limited(
                &self,
                _file: &ProjectFile,
                _max: usize,
            ) -> std::io::Result<Option<String>> {
                self.1.fetch_add(1, Ordering::SeqCst);
                Err(std::io::Error::other(PinnedBytesUnavailable::new(
                    "pinned source unavailable".into(),
                    WorkspacePathKind::File,
                )))
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let reads = Arc::new(AtomicUsize::new(0));
        let analyzer = RustAnalyzer::from_project(UnavailableProject(
            TestProject::new(dir.path().to_path_buf(), Language::Rust),
            Arc::clone(&reads),
        ));
        let result = find_files_containing(
            &analyzer,
            FindFilesContainingParams {
                patterns: vec!["needle".into()],
                limit: 50,
                case_insensitive: false,
            },
        );
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        assert!(result.files.is_empty());
        assert!(
            result
                .incomplete_reasons
                .iter()
                .any(|reason| reason.contains("a.rs")
                    && reason.contains("pinned source unavailable")),
            "{result:?}"
        );
    }

    // A colon-named workspace file (`rev:a.rs`) exists only on Unix; on
    // Windows that spelling is always a revision selector.
    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15918: selected file disappearance was reported as a complete not-found answer"
    )]
    fn selected_files_disappearing_at_read_are_incomplete() {
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_core::analyzer::project::TestProject;
        use brokk_bifrost_rust_analysis::RustAnalyzer;
        use std::collections::BTreeSet;
        use std::path::Path;
        struct DisappearingProject(TestProject);
        impl Project for DisappearingProject {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn analyzable_files(
                &self,
                _language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.all_files()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                Ok(BTreeSet::from([ProjectFile::new(
                    self.root().to_path_buf(),
                    "a.rs",
                )]))
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                (path == Path::new("a.rs"))
                    .then(|| ProjectFile::new(self.root().to_path_buf(), path))
            }
            fn read_source(&self, _file: &ProjectFile) -> std::io::Result<String> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "file removed after selection",
                ))
            }
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("rev:a.rs"), "fn a() {}").unwrap();
        let analyzer = RustAnalyzer::from_project(DisappearingProject(TestProject::new(
            dir.path().to_path_buf(),
            Language::Rust,
        )));
        let result = get_file_contents(
            &analyzer,
            GetFileContentsParams {
                file_paths: vec!["a.rs".into(), "rev:a.rs".into()],
            },
        );
        assert!(!result.complete);
        assert!(result.files.is_empty());
        assert_eq!(result.not_found, ["a.rs", "rev:a.rs"]);
        assert_eq!(
            result.incomplete_reasons,
            [
                "read_source a.rs: file removed after selection",
                "read_source rev:a.rs",
            ]
        );
    }

    #[test]
    #[cfg(unix)]
    #[brokk_bifrost_test_macros::hardwon(
        "#15918: refused (including plain escaping paths) and unreadable file contents were reported complete"
    )]
    fn file_contents_read_failures_are_incomplete() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let fix = Fixture::new(&[("a.rs", "fn a() {}")]);
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.rs"), "secret").unwrap();
        symlink(
            outside.path().join("secret.rs"),
            fix.project_root().join("rev:secret.rs"),
        )
        .unwrap();
        let refused = get_file_contents(
            fix.analyzer.analyzer(),
            GetFileContentsParams {
                file_paths: vec!["rev:secret.rs".into()],
            },
        );
        assert!(!refused.complete);
        assert_eq!(refused.not_found.len(), 1);
        assert!(refused.incomplete_reasons[0].starts_with("read_source rev:secret.rs: "));

        // A plain path through the same escaping symlink names no workspace
        // file; its refusal leaves the answer incomplete too.
        symlink(
            outside.path().join("secret.rs"),
            fix.project_root().join("plain.rs"),
        )
        .unwrap();
        let refused = get_file_contents(
            fix.analyzer.analyzer(),
            GetFileContentsParams {
                file_paths: vec!["plain.rs".into()],
            },
        );
        assert!(!refused.complete, "{refused:?}");
        assert_eq!(
            refused.not_found,
            ["plain.rs: the path resolves outside the workspace; the read was refused"]
        );
        assert_eq!(
            refused.incomplete_reasons,
            ["read_source plain.rs: the path resolves outside the workspace; the read was refused"]
        );

        let path = fix.project_root().join("a.rs");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let readable = std::fs::read_to_string(&path).is_ok();
        let result = get_file_contents(
            fix.analyzer.analyzer(),
            GetFileContentsParams {
                file_paths: vec!["a.rs".into()],
            },
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        if readable {
            eprintln!("permission-denied check skipped: host can read mode 000 (root)");
            return;
        }
        assert!(!result.complete);
        assert_eq!(result.not_found, ["a.rs"]);
        assert!(result.incomplete_reasons[0].starts_with("read_source a.rs: "));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#60: absolute filesystem inputs must remain outside workspace file access while a valid relative path still works"
    )]
    fn get_file_contents_rejects_absolute_paths_without_panic() {
        let fix = Fixture::new(&[("src/a.rs", "x")]);
        let result = get_file_contents(
            fix.analyzer.analyzer(),
            GetFileContentsParams {
                file_paths: vec![
                    "/etc/passwd".to_string(),
                    "/".to_string(),
                    "src/a.rs".to_string(),
                ],
            },
        );
        assert_eq!(result.files.len(), 1);
        assert_eq!(result.files[0].path, "src/a.rs");
        assert_eq!(
            result.not_found,
            vec!["/etc/passwd".to_string(), "/".to_string()]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#60: Pins rejection of drive-relative forms such as C:foo and C: so they cannot be interpreted as workspace or host paths"
    )]
    fn get_file_contents_rejects_windows_drive_relative_paths() {
        let fix = Fixture::new(&[("src/a.rs", "x")]);
        let result = get_file_contents(
            fix.analyzer.analyzer(),
            GetFileContentsParams {
                file_paths: vec![
                    "C:foo".to_string(),
                    "C:".to_string(),
                    "d:secrets".to_string(),
                ],
            },
        );
        assert!(result.files.is_empty());
        assert_eq!(
            result.not_found,
            vec![
                "C:foo".to_string(),
                "C:".to_string(),
                "d:secrets".to_string()
            ]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#60: Exercises the 200,000-line scan bound and verifies oversized files are skipped before building an unbounded line index"
    )]
    fn search_file_contents_skips_files_with_too_many_lines() {
        // 200_001 newlines exceeds MAX_LINES_PER_FILE_SCAN; the file must be
        // skipped rather than allocating a `Vec<&str>` for every line.
        let body = "x\n".repeat(MAX_LINES_PER_FILE_SCAN + 1);
        let fix = Fixture::new(&[("src/big.txt", body.as_str())]);
        let result = search_file_contents(
            fix.analyzer.analyzer(),
            SearchFileContentsParams {
                patterns: vec!["x".to_string()],
                file_path: None,
                context_lines: 0,
                case_insensitive: false,
            },
        );
        assert!(
            result.matches.is_empty(),
            "expected no matches, got {result:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#60: Checks per-file match capping and the aggregate truncated status when one file has more than 50 hits"
    )]
    fn search_file_contents_marks_per_file_truncation() {
        let mut body = String::new();
        for _ in 0..(MAX_PER_FILE_SEARCH_MATCHES + 5) {
            body.push_str("NEEDLE\n");
        }
        let fix = Fixture::new(&[("src/a.rs", body.as_str())]);
        let result = search_file_contents(
            fix.analyzer.analyzer(),
            SearchFileContentsParams {
                patterns: vec!["NEEDLE".to_string()],
                file_path: None,
                context_lines: 0,
                case_insensitive: false,
            },
        );
        assert_eq!(result.matches.len(), 1);
        assert!(result.matches[0].truncated);
        assert_eq!(result.matches[0].matches.len(), MAX_PER_FILE_SEARCH_MATCHES);
        assert!(result.truncated);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#60: Exercises usize::MAX context input on a one-line fixture to ensure the public search path remains bounded and does not panic"
    )]
    fn search_file_contents_clamps_context_lines() {
        let fix = Fixture::new(&[("src/a.rs", "NEEDLE\n")]);
        let result = search_file_contents(
            fix.analyzer.analyzer(),
            SearchFileContentsParams {
                patterns: vec!["NEEDLE".to_string()],
                file_path: None,
                context_lines: usize::MAX,
                case_insensitive: false,
            },
        );
        assert_eq!(result.matches.len(), 1);
        // No panic from oversized context_lines, and only a single line in
        // the file means before/after stay empty regardless of the cap.
        assert!(result.matches[0].matches[0].before.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn historical_coordinate_preserves_unix_backslash_filename() {
        let root = Path::new("/tmp/workspace");
        let coord = historical_coordinate(r"dir/a\b.txt", root).unwrap();
        let parts: Vec<&str> = coord
            .components()
            .map(|c| c.as_os_str().to_str().unwrap())
            .collect();
        assert_eq!(parts, vec!["dir", r"a\b.txt"]);
    }

    #[test]
    fn windows_only_rev_path_routes_revision_selectors_without_stealing_drive_paths() {
        assert_eq!(
            windows_only_rev_path("HEAD:src/lib.rs", true),
            Some(("HEAD", "src/lib.rs"))
        );
        assert_eq!(
            windows_only_rev_path("origin/main:dir/a.rs", true),
            Some(("origin/main", "dir/a.rs"))
        );
        // Drive-absolute and drive-relative Windows paths stay on the literal/drive path.
        assert_eq!(
            windows_only_rev_path(r"C:\workspace\src\lib.rs", true),
            None
        );
        assert_eq!(windows_only_rev_path("C:/workspace/src/lib.rs", true), None);
        assert_eq!(windows_only_rev_path("C:lib.rs", true), None);
        // Unix keeps live colon-bearing filenames checked first.
        assert_eq!(windows_only_rev_path("HEAD:src/lib.rs", false), None);
    }
}

#[cfg(test)]
#[path = "file_tools_regressions.rs"]
mod regressions;
