//! Scoped MCP sessions: a service over an explicitly named subset of a
//! workspace's files, optionally read at a git revision.
//!
//! Scoped services reuse the root's persistent blob facts through an isolated
//! session projection. Their partial file sets never reconcile under the live
//! workspace's identity. The last analyzer context drops the session's path
//! rows while keeping the content-addressed facts for later consumers.
//!
//! Callers see the partial view for what it is because the `FileSetProject`
//! every branch below builds answers `Project::coverage()` with its own file
//! count. Each cross-file tool answer publishes that count as an optional
//! `session_subset` field (`scope.session_subset` on `scan_usages`, top level
//! on `usage_graph`, `most_relevant_files`, `search_symbols`, `query_code`, and
//! `get_active_workspace`), so "nothing found" from one of these sessions reads
//! as "nothing in these N files" rather than "nothing in the workspace". A
//! whole-workspace session omits the field entirely.

use crate::analyzer::{
    AnalyzerConfig, FileSetProject, FilesystemProject, IAnalyzer, Language, OverlayProject,
    Project, ProjectFile, SourceIngestionKind, ingest_source_bytes,
    semantic::WorkspaceRelativePath,
};
use crate::git_file::{list_git_files_at_revision, read_git_file_bytes};
use crate::mcp_common::contains_glob_syntax;
use crate::tool_arguments::GitHistoryOverlay;
use crate::{SearchToolsService, collect_workspace_files};
use brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext;
use brokk_bifrost_analysis::analyzer::source_admission::MAX_SOURCE_BYTES;
use brokk_bifrost_analysis::path_utils::is_windows_absolute_path;
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::cancellation::optional_is_cancelled;
use brokk_bifrost_core::gitblob::hash_blob_reader;
use brokk_bifrost_core::host_input::open_regular_file_beneath;
use glob::Pattern;
use std::collections::BTreeSet;
use std::io::{Read, Seek};
use std::ops::Bound::{Included, Unbounded};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

/// Options for a source-scoped session. Historical scopes remain incomplete
/// until a full revision build authority exists (#12427).
///
/// `host_activation` is the host's approval authority, handed in by the entry
/// point. It is deliberately not part of `AnalyzerConfig`, and `Default` is the
/// explicit library-none context for embedders that have no host inventory.
#[derive(Clone, Debug)]
pub struct ScopedProjectOptions {
    pub without_project_build: bool,
    pub host_activation: Arc<HostActivationContext>,
}

impl Default for ScopedProjectOptions {
    fn default() -> Self {
        Self {
            without_project_build: false,
            host_activation: HostActivationContext::library_none(),
        }
    }
}

impl ScopedProjectOptions {
    #[must_use]
    pub fn with_host_activation_context(mut self, host: Arc<HostActivationContext>) -> Self {
        self.host_activation = host;
        self
    }

    fn analyzer_config(&self) -> AnalyzerConfig {
        let mut config = AnalyzerConfig::default();
        config.jvm.without_project_build = self.without_project_build;
        config
    }
}

/// Prepare the source selection and inline directives for both policy entry points.
/// Source selection has the CLI's file, directory and glob semantics, with no
/// item-count limit (the stdio transport also has no finite request-size limit).
pub fn prepare_policy_source_request(
    root: &Path,
    sources: &[String],
    inline_prefix: Option<&str>,
    options: crate::policy::PolicyEvaluationOptions,
) -> Result<(Vec<String>, crate::policy::PolicyEvaluationOptions), String> {
    let prefix = inline_prefix
        .map(crate::policy::InlineSuppressionPrefix::new)
        .transpose()
        .map_err(|error| format!("invalid inline_suppression_prefix: {error}"))?
        .unwrap_or_default();
    let sources = sources
        .iter()
        .map(|source| {
            let source = source.trim();
            if source.is_empty() {
                return Ok(String::new());
            }
            if contains_glob_syntax(source) {
                normalize_source_pattern(source, root)
            } else {
                normalize_literal_source_path(source, root).map(|path| path_to_source_string(&path))
            }
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok((
        sources,
        options
            .with_inline_suppressions(crate::policy::PolicyInlineSuppressionOptions::new(prefix)),
    ))
}

#[cfg(test)]
thread_local! {
    pub(crate) static SESSION_LOCK_BLOCKED_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    pub(crate) static CONSTRUCTION_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

pub fn create_scoped_service(
    root: PathBuf,
    sources: &[String],
    revision: Option<&str>,
) -> Result<SearchToolsService, String> {
    create_scoped_service_with_options(root, sources, revision, ScopedProjectOptions::default())
}

pub fn create_scoped_service_with_options(
    root: PathBuf,
    sources: &[String],
    revision: Option<&str>,
    options: ScopedProjectOptions,
) -> Result<SearchToolsService, String> {
    let root = root
        .canonicalize()
        .map_err(|err| format!("Failed to resolve project root {}: {err}", root.display()))?;
    let Some(revision) = revision.map(str::trim).filter(|rev| !rev.is_empty()) else {
        let project = live_subset(&root, sources)?;
        // Isolate the partial file set while sharing persistent blob facts.
        return SearchToolsService::new_manual_scoped_persisted_for_project_with_host_activation_context(
            project,
            options.analyzer_config(),
            options.host_activation,
        );
    };
    let rel_paths = resolve_sources_at_revision(&root, sources, revision)?;
    let mut admitted = Vec::with_capacity(rel_paths.len());
    for rel_path in rel_paths {
        let abs_path = root.join(&rel_path);
        let blob = read_git_file_bytes(revision, &abs_path).map_err(|err| {
            format!(
                "failed to read scoped source `{}` at git revision `{revision}`: {err}",
                rel_path.to_string_lossy().replace('\\', "/")
            )
        })?;
        match ingest_source_bytes(&rel_path, blob.as_bytes()) {
            Ok(source) => {
                if source.kind() == SourceIngestionKind::Projected {
                    eprintln!(
                        "[bifrost] using an offset-preserving source projection for `{}` at `{revision}`",
                        rel_path.to_string_lossy().replace('\\', "/")
                    );
                }
                admitted.push((rel_path, source.into_string()));
            }
            Err(error) if blob.is_binary() => {
                eprintln!(
                    "[bifrost] skipping binary-bearing scoped source `{}` at `{revision}`: {error}",
                    rel_path.to_string_lossy().replace('\\', "/")
                );
            }
            Err(error) => {
                return Err(format!(
                    "failed to ingest scoped source `{}` at git revision `{revision}`: {error}",
                    rel_path.to_string_lossy().replace('\\', "/")
                ));
            }
        }
    }
    // Construct the file set only after admission. If a rejected path remained
    // in the delegate, OverlayProject would fall through to the live checkout.
    let project = Arc::new(
        FileSetProject::new(root.clone(), admitted.iter().map(|(path, _)| path.clone()))
            .with_missing_revision_build_authority(),
    );
    let overlay_project = Arc::new(OverlayProject::new(project));
    for (rel_path, content) in admitted {
        let abs_path = root.join(&rel_path);
        if !overlay_project.set(abs_path.clone(), content) {
            return Err(format!(
                "git history path `{}` is too large for the analyzer overlay",
                abs_path.display()
            ));
        }
    }
    let project: Arc<dyn Project> = overlay_project;
    // Isolate the partial file set while sharing persistent blob facts.
    SearchToolsService::new_manual_scoped_persisted_for_project_with_host_activation_context(
        project,
        options.analyzer_config(),
        options.host_activation,
    )
}

pub fn create_cli_tool_service(
    root: PathBuf,
    tool_name: &str,
    arguments: &serde_json::Value,
    sources: &[String],
    overlays: Vec<GitHistoryOverlay>,
) -> Result<SearchToolsService, String> {
    create_cli_tool_service_with_options(
        root,
        tool_name,
        arguments,
        sources,
        overlays,
        ScopedProjectOptions::default(),
    )
}

pub fn create_cli_tool_service_with_options(
    root: PathBuf,
    tool_name: &str,
    arguments: &serde_json::Value,
    sources: &[String],
    overlays: Vec<GitHistoryOverlay>,
    options: ScopedProjectOptions,
) -> Result<SearchToolsService, String> {
    let root = root
        .canonicalize()
        .map_err(|err| format!("Failed to resolve project root {}: {err}", root.display()))?;
    // A workspace-independent tool never reads the live workspace or semantic
    // index. Git-only reports read the root; diff tools build their own
    // per-endpoint analyzers over revision images. Serve it from a lazy service
    // so the one-shot CLI does not boot a whole-repo analyzer it will never touch,
    // which otherwise dwarfs the analysis itself on a large repo. An immutable
    // endpoint's own build does share the repository's content-addressed cache,
    // so what this avoids is the whole-repo parse, not every write. `--sources`
    // and git-history overlays do not apply to such tools, so they are
    // irrelevant here.
    if SearchToolsService::tool_is_workspace_independent(tool_name, arguments) {
        return SearchToolsService::new_one_shot_workspace_independent_with_host_activation_context(
            root,
            options.host_activation,
        );
    }
    if overlays.is_empty() && sources.is_empty() {
        // A one-shot `--tool` call over the whole root. Every other branch here
        // already builds a manual, watcher-free service; this one used to
        // install a whole-tree watcher the process exits without ever polling.
        if options.without_project_build {
            let project = live_filesystem(&root)?;
            return SearchToolsService::new_manual_persisted_for_project_with_host_activation_context(
                project,
                options.analyzer_config(),
                options.host_activation,
            );
        }
        return SearchToolsService::new_one_shot_with_host_activation_context(
            root,
            options.host_activation,
        );
    }
    if overlays.is_empty() {
        let project = live_subset(&root, sources)?;
        // Isolate the partial file set while sharing persistent blob facts.
        return SearchToolsService::new_manual_scoped_persisted_for_project_with_host_activation_context(
            project,
            options.analyzer_config(),
            options.host_activation,
        );
    }

    let mut rel_paths: BTreeSet<PathBuf> = if sources.is_empty() {
        collect_workspace_files(&root)
            .map_err(|err| {
                format!(
                    "Failed to enumerate workspace files under {}: {err}",
                    root.display()
                )
            })?
            .into_iter()
            .map(|file| file.rel_path().to_path_buf())
            .collect()
    } else {
        resolve_sources(&root, sources)?.into_iter().collect()
    };
    for overlay in &overlays {
        rel_paths.insert(overlay.rel_path.clone());
    }
    let project = Arc::new(
        FileSetProject::new(root.clone(), rel_paths).with_missing_revision_build_authority(),
    );
    let overlay_project = Arc::new(OverlayProject::new(project));
    install_git_history_overlays(&root, &overlay_project, overlays)?;
    let project: Arc<dyn Project> = overlay_project;
    // Isolate the partial file set while sharing persistent blob facts.
    SearchToolsService::new_manual_scoped_persisted_for_project_with_host_activation_context(
        project,
        options.analyzer_config(),
        options.host_activation,
    )
}

fn live_filesystem(root: &Path) -> Result<Arc<FilesystemProject>, String> {
    FilesystemProject::new(root)
        .map(Arc::new)
        .map_err(|error| error.to_string())
}

fn live_subset(root: &Path, sources: &[String]) -> Result<Arc<FileSetProject>, String> {
    // Source resolution already pays for the root inventory. Reuse that
    // authority for build discovery without retaining a frozen root inventory
    // in the source subset.
    let delegate = live_filesystem(root)?;
    let inventory = delegate
        .all_files_shared()
        .map_err(|error| error.to_string())?;
    let selected = resolve_sources_in_files(root, sources, &inventory)?;
    #[cfg(test)]
    CONSTRUCTION_HOOK.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
    Ok(Arc::new(
        FileSetProject::new(root, selected).with_project_build(delegate),
    ))
}

pub fn resolve_sources(root: &Path, inputs: &[String]) -> Result<Vec<PathBuf>, String> {
    let workspace_files = collect_workspace_files(root).map_err(|err| {
        format!(
            "Failed to enumerate workspace files under {}: {err}",
            root.display()
        )
    })?;
    resolve_sources_in_files(root, inputs, &workspace_files)
}

fn resolve_sources_in_files(
    root: &Path,
    inputs: &[String],
    workspace_files: &BTreeSet<ProjectFile>,
) -> Result<Vec<PathBuf>, String> {
    let workspace_rel_paths: Vec<PathBuf> = workspace_files
        .iter()
        .map(|file| file.rel_path().to_path_buf())
        .collect();

    let mut selected = BTreeSet::new();
    for input in inputs {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            continue;
        }

        let rel = normalize_literal_source_path(trimmed, root)?;
        let kind = brokk_bifrost_core::analyzer::project_reads::workspace_path_kind(root, &rel);
        if kind == brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::File {
            selected.insert(rel);
            continue;
        }
        if kind == brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::Directory {
            let mut matched_any = false;
            for workspace_rel in &workspace_rel_paths {
                if workspace_rel.starts_with(&rel) {
                    matched_any = true;
                    selected.insert(workspace_rel.clone());
                }
            }
            if !matched_any {
                return Err(format!(
                    "source directory `{trimmed}` contains no analyzer-visible files"
                ));
            }
            continue;
        }
        if kind == brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::Refused {
            return Err(format!(
                "source path resolves outside the workspace; it was refused: {trimmed}"
            ));
        }

        if contains_glob_syntax(trimmed) {
            let pattern = normalize_source_pattern(trimmed, root)?;
            let glob = Pattern::new(&pattern)
                .map_err(|err| format!("Invalid source glob `{trimmed}`: {err}"))?;
            let mut matched_any = false;
            for workspace_rel in &workspace_rel_paths {
                if glob.matches(&path_to_source_string(workspace_rel)) {
                    matched_any = true;
                    selected.insert(workspace_rel.clone());
                }
            }
            if !matched_any {
                return Err(format!("source glob `{trimmed}` matched no files"));
            }
            continue;
        }

        return Err(format!("source path does not exist: {trimmed}"));
    }

    if selected.is_empty() {
        return Err(
            "sources resolved to an empty workspace (no non-empty source paths were provided)"
                .to_string(),
        );
    }
    for path in &selected {
        normalize_literal_source_path(&path.to_string_lossy(), root)?;
    }
    Ok(selected.into_iter().collect())
}

/// Expand a selection over an immutable resident file set, without disk metadata.
pub(crate) fn resident_source_members(
    root: &Path,
    input: &str,
    paths: &[PathBuf],
) -> Result<BTreeSet<PathBuf>, String> {
    let input = input.trim();
    if input.is_empty() {
        return Ok(BTreeSet::new());
    }
    let rel = normalize_literal_source_path(input, root)?;
    if paths.contains(&rel) {
        return Ok(BTreeSet::from([rel]));
    }
    let directory: BTreeSet<_> = paths
        .iter()
        .filter(|path| rel.as_os_str().is_empty() || path.starts_with(&rel))
        .cloned()
        .collect();
    if !directory.is_empty() {
        return Ok(directory);
    }
    if contains_glob_syntax(input) {
        let pattern = normalize_source_pattern(input, root)?;
        let glob = Pattern::new(&pattern).map_err(|error| error.to_string())?;
        return Ok(paths
            .iter()
            .filter(|path| glob.matches(&path_to_source_string(path)))
            .cloned()
            .collect());
    }
    Ok(BTreeSet::new())
}

/// Errors returned while validating or resolving resident `selected_roots`
/// against a generation's [`GenerationWorkspaceMembership`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ResidentSelectedRootResolutionError {
    InvalidParams(String),
    StaleGeneration(String),
    Cancelled,
}

/// Validate and normalize one `run_policy.selected_roots` path at the request
/// boundary into a portable workspace-relative path. Rejects empty strings,
/// absolute paths, `..` traversals, NUL bytes, Unix backslashes, and overly
/// long paths.
pub(crate) fn normalize_resident_selected_root_syntax(
    raw: &str,
) -> Result<WorkspaceRelativePath, String> {
    if raw.len() > crate::mcp_extended::MAX_RUN_POLICY_PATH_BYTES {
        return Err(format!(
            "run_policy selected_roots entry exceeds {} bytes",
            crate::mcp_extended::MAX_RUN_POLICY_PATH_BYTES
        ));
    }
    if raw.is_empty() || raw.trim().is_empty() {
        return Err("run_policy selected_roots entry must not be empty".to_owned());
    }
    if raw.contains('\0') {
        return Err(format!(
            "invalid run_policy selected_roots path `{raw}`: path contains a NUL byte"
        ));
    }
    #[cfg(unix)]
    if raw.contains('\\') {
        return Err(format!(
            "invalid run_policy selected_roots path `{raw}`: use '/' as the path separator"
        ));
    }
    if raw.ends_with('/') || raw.ends_with('\\') {
        return Err(format!(
            "invalid run_policy selected_roots path `{raw}`: path must name a file, not a directory"
        ));
    }
    if looks_like_absolute_path(raw) {
        return Err(format!(
            "invalid run_policy selected_roots path `{raw}`: path must be workspace-relative"
        ));
    }
    let rel = normalize_relative_path(raw)
        .map_err(|error| format!("invalid run_policy selected_roots path `{raw}`: {error}"))?;
    WorkspaceRelativePath::try_from_path(&rel)
        .map_err(|error| format!("invalid run_policy selected_roots path `{raw}`: {error}"))
}

/// Validate normalized `selected_roots` against the workspace root on disk:
/// reject symlinks (escaping or intra-workspace), case-mismatched paths, and
/// directory paths.
pub(crate) fn validate_resident_selected_roots_on_disk(
    root: &Path,
    roots: &[WorkspaceRelativePath],
) -> Result<(), String> {
    if roots.is_empty() {
        return Ok(());
    }
    let canonical_root = root
        .canonicalize()
        .map_err(|error| format!("failed to resolve project root {}: {error}", root.display()))?;
    for rel in roots {
        let abs = root.join(rel.as_path());
        if let Ok(meta) = abs.symlink_metadata() {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "run_policy selected_roots entry `{}` must be a regular workspace file, not a symlink",
                    rel.as_str()
                ));
            }
            let canonical = abs.canonicalize().map_err(|error| {
                format!(
                    "failed to resolve selected_roots path `{}`: {error}",
                    rel.as_str()
                )
            })?;
            let canonical_rel = canonical.strip_prefix(&canonical_root).map_err(|_| {
                crate::mcp_common::absolute_path_outside_workspace_error(rel.as_str(), root)
            })?;
            if canonical.is_dir() {
                return Err(format!(
                    "run_policy selected_roots entry `{}` is a directory, not a file",
                    rel.as_str()
                ));
            }
            if canonical_rel != rel.as_path() {
                return Err(format!(
                    "run_policy selected_roots entry `{}` must be a canonical regular workspace file, not a symlinked or case-mismatched path",
                    rel.as_str()
                ));
            }
        }
    }
    Ok(())
}

/// Narrow analyzer surface needed to verify `selected_roots` against one
/// resident generation snapshot (kept private to allow direct unit testing of
/// missing-OID fail-closed behavior).
trait ResidentSelectedRootAnalyzer {
    fn generation_membership(
        &self,
    ) -> &Arc<brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership>;
    fn owns_source_file(&self, file: &ProjectFile) -> bool;
    fn indexed_blob_oid(&self, file: &ProjectFile) -> Option<git2::Oid>;
}

impl ResidentSelectedRootAnalyzer for &dyn IAnalyzer {
    fn generation_membership(
        &self,
    ) -> &Arc<brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership>
    {
        IAnalyzer::generation_membership(*self)
    }

    fn owns_source_file(&self, file: &ProjectFile) -> bool {
        (*self).owns_source_file(file)
    }

    fn indexed_blob_oid(&self, file: &ProjectFile) -> Option<git2::Oid> {
        (*self).indexed_blob_oid(file)
    }
}

/// Verify validated `selected_roots` against the resident analyzer snapshot's
/// `GenerationWorkspaceMembership` and (when `check_live_disk` is true) live
/// on-disk file existence and OIDs under the publication lock.
///
/// Known stable source-admission refusals remain in the generation's listing
/// and are admitted as accounted membership here rather than triggering a
/// global refusal; downstream policy evaluation reports typed incompleteness
/// when a policy inspects a refused selected root.
pub(crate) fn verify_resident_selected_roots_against_generation(
    root: &Path,
    analyzer: &dyn IAnalyzer,
    selected_roots: &[WorkspaceRelativePath],
    check_live_disk: bool,
    cancellation: Option<&CancellationToken>,
) -> Result<(), ResidentSelectedRootResolutionError> {
    verify_resident_selected_roots_with_analyzer(
        root,
        &analyzer,
        selected_roots,
        check_live_disk,
        cancellation,
    )
}

fn verify_resident_selected_roots_with_analyzer(
    root: &Path,
    analyzer: &dyn ResidentSelectedRootAnalyzer,
    selected_roots: &[WorkspaceRelativePath],
    check_live_disk: bool,
    cancellation: Option<&CancellationToken>,
) -> Result<(), ResidentSelectedRootResolutionError> {
    let membership = analyzer.generation_membership();
    let (listing_files, listing_omissions) = membership.listing().map_err(|_| {
        ResidentSelectedRootResolutionError::StaleGeneration(
            "resident workspace listing is unavailable; update_paths and retry".to_owned(),
        )
    })?;
    if selected_roots.is_empty() {
        return Ok(());
    }
    let mut live_listing_cache: Option<
        std::io::Result<brokk_bifrost_core::analyzer::project::WorkspaceFileListing>,
    > = None;
    let mut canonical_root_cache: Option<std::io::Result<PathBuf>> = None;
    for rel in selected_roots {
        if optional_is_cancelled(cancellation) {
            return Err(ResidentSelectedRootResolutionError::Cancelled);
        }
        let rel_str = rel.as_str();
        let file = ProjectFile::new(root, rel.as_path());
        let abs = file.abs_path();
        // ProjectFile orders and compares native path components. Avoid turning
        // a literal Unix backslash in a listed filename into a separator.
        let listed = listing_files.range((Included(&file), Unbounded)).next();
        if listed == Some(&file) {
            // The captured selection classifies registered source extensions.
            // Extensionless sources adopted by a language still use its OID.
            if file.language() != Language::None {
                match membership.contains_selected_source(&file) {
                    Some(true) => {}
                    Some(false) => {
                        return Err(ResidentSelectedRootResolutionError::InvalidParams(format!(
                            "run_policy selected_roots entry `{rel_str}` is ignored or excluded from workspace membership"
                        )));
                    }
                    None => {
                        return Err(ResidentSelectedRootResolutionError::StaleGeneration(
                            format!(
                                "selected root `{rel_str}` could not be verified against the resident selection; update_paths and retry"
                            ),
                        ));
                    }
                }
            }
            if check_live_disk {
                #[cfg(not(unix))]
                if !abs.symlink_metadata().is_ok_and(|meta| meta.is_file()) {
                    return Err(ResidentSelectedRootResolutionError::StaleGeneration(
                        format!(
                            "selected root `{rel_str}` is no longer a regular file on disk; update_paths and retry"
                        ),
                    ));
                }
                #[cfg(all(test, unix))]
                host_activation_tests::BEFORE_SELECTED_ROOT_READ.with(|hook| {
                    if let Some(hook) = hook.take() {
                        hook();
                    }
                });
                if !analyzer.owns_source_file(&file) {
                    // No blob identity to verify: a metadata check suffices, so an
                    // unreadable non-source file does not refuse the request.
                    if !abs.symlink_metadata().is_ok_and(|meta| meta.is_file()) {
                        return Err(ResidentSelectedRootResolutionError::StaleGeneration(
                            format!(
                                "selected root `{rel_str}` is no longer a regular file on disk; update_paths and retry"
                            ),
                        ));
                    }
                } else {
                    let mut opened =
                        open_regular_file_beneath(root, rel.as_path()).map_err(|_| {
                            ResidentSelectedRootResolutionError::StaleGeneration(format!(
                                "selected root `{rel_str}` could not be opened as a regular workspace file; update_paths and retry"
                            ))
                        })?;
                    let Some(expected_oid) = analyzer.indexed_blob_oid(&file) else {
                        return Err(ResidentSelectedRootResolutionError::StaleGeneration(
                            format!(
                                "selected root `{rel_str}` has no indexed blob identity in the resident snapshot; update_paths and retry"
                            ),
                        ));
                    };
                    let read_error = |_| {
                        if optional_is_cancelled(cancellation) {
                            ResidentSelectedRootResolutionError::Cancelled
                        } else {
                            ResidentSelectedRootResolutionError::StaleGeneration(format!(
                                "selected root `{rel_str}` could not be read from disk; update_paths and retry"
                            ))
                        }
                    };
                    let len = opened.metadata().map_err(read_error)?.len();
                    let raw_oid =
                        hash_blob_reader(&mut opened, len, cancellation).map_err(read_error)?;
                    let matches = raw_oid == expected_oid
                        || (len <= MAX_SOURCE_BYTES as u64 && {
                            // A small legacy-encoded file may have an indexed text
                            // identity. Read from the same handle, limiting the
                            // read in case the file grew after the initial stat.
                            opened.rewind().map_err(read_error)?;
                            let mut bytes = Vec::with_capacity(len as usize + 1);
                            (&mut opened)
                                .take(len + 1)
                                .read_to_end(&mut bytes)
                                .map_err(read_error)?;
                            if optional_is_cancelled(cancellation) {
                                return Err(ResidentSelectedRootResolutionError::Cancelled);
                            }
                            // Compare to the frozen OID directly. The analyzer's
                            // source lookup can reopen the path and read it unbounded.
                            bytes.len() as u64 == len
                                && ingest_source_bytes(rel.as_path(), &bytes).ok().and_then(
                                    |source| {
                                        git2::Oid::hash_object(
                                            git2::ObjectType::Blob,
                                            source.as_str().as_bytes(),
                                        )
                                        .ok()
                                    },
                                ) == Some(expected_oid)
                        });
                    if optional_is_cancelled(cancellation) {
                        return Err(ResidentSelectedRootResolutionError::Cancelled);
                    }
                    if !matches {
                        return Err(ResidentSelectedRootResolutionError::StaleGeneration(
                            format!(
                                "selected root `{rel_str}` differs from resident snapshot; update_paths and retry"
                            ),
                        ));
                    }
                }
            }
        } else if listed.is_some_and(|candidate| {
            candidate.root() == file.root() && candidate.rel_path().starts_with(rel.as_path())
        }) {
            return Err(ResidentSelectedRootResolutionError::InvalidParams(format!(
                "run_policy selected_roots entry `{rel_str}` is a directory, not a file"
            )));
        } else if check_live_disk && let Ok(meta) = abs.symlink_metadata() {
            if meta.is_dir() {
                return Err(ResidentSelectedRootResolutionError::InvalidParams(format!(
                    "run_policy selected_roots entry `{rel_str}` is a directory, not a file"
                )));
            }
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(ResidentSelectedRootResolutionError::InvalidParams(format!(
                    "run_policy selected_roots entry `{rel_str}` must be a regular workspace file, not a symlink"
                )));
            }
            let canonical_root = canonical_root_cache
                .get_or_insert_with(|| root.canonicalize())
                .as_ref()
                .map_err(|error| {
                    ResidentSelectedRootResolutionError::InvalidParams(format!(
                        "failed to resolve project root {}: {error}",
                        root.display()
                    ))
                })?;
            let canonical = abs.canonicalize().map_err(|error| {
                ResidentSelectedRootResolutionError::InvalidParams(format!(
                    "failed to resolve selected_roots path `{rel_str}`: {error}"
                ))
            })?;
            let canonical_rel = canonical.strip_prefix(canonical_root).map_err(|_| {
                ResidentSelectedRootResolutionError::InvalidParams(
                    crate::mcp_common::absolute_path_outside_workspace_error(rel_str, root),
                )
            })?;
            if canonical_rel != rel.as_path() {
                return Err(ResidentSelectedRootResolutionError::InvalidParams(format!(
                    "run_policy selected_roots entry `{rel_str}` must be a canonical regular workspace file, not a symlinked or case-mismatched path"
                )));
            }
            if !listing_omissions.is_empty() {
                return Err(ResidentSelectedRootResolutionError::StaleGeneration(
                    format!(
                        "selected root `{rel_str}` is missing from an incomplete resident listing; update_paths and retry"
                    ),
                ));
            }
            let live_listing = live_listing_cache.get_or_insert_with(|| {
                brokk_bifrost_core::analyzer::project::collect_workspace_files_with_omissions(root)
            });
            match live_listing {
                Ok(live_listing) => {
                    if live_listing.files.contains(&file) || !live_listing.omissions.is_empty() {
                        return Err(ResidentSelectedRootResolutionError::StaleGeneration(
                            format!(
                                "selected root `{rel_str}` is not in the resident snapshot; update_paths and retry"
                            ),
                        ));
                    }
                    return Err(ResidentSelectedRootResolutionError::InvalidParams(format!(
                        "run_policy selected_roots entry `{rel_str}` is ignored or excluded from workspace membership"
                    )));
                }
                Err(_) => {
                    return Err(ResidentSelectedRootResolutionError::StaleGeneration(
                        format!(
                            "selected root `{rel_str}` could not be verified against the live workspace listing; update_paths and retry"
                        ),
                    ));
                }
            }
        } else if !listing_omissions.is_empty() {
            return Err(ResidentSelectedRootResolutionError::StaleGeneration(
                format!(
                    "selected root `{rel_str}` is missing from an incomplete resident listing; update_paths and retry"
                ),
            ));
        } else {
            return Err(ResidentSelectedRootResolutionError::InvalidParams(format!(
                "run_policy selected_roots entry `{rel_str}` does not exist in the resident workspace generation"
            )));
        }
    }
    Ok(())
}

fn resolve_sources_at_revision(
    root: &Path,
    inputs: &[String],
    revision: &str,
) -> Result<Vec<PathBuf>, String> {
    let revision_rel_paths: Vec<String> = list_git_files_at_revision(root, revision)?
        .into_iter()
        .map(|rel| rel.to_string_lossy().replace('\\', "/"))
        .collect();

    resolve_sources_from_rel_paths(root, inputs, revision, &revision_rel_paths)
}

fn resolve_sources_from_rel_paths(
    root: &Path,
    inputs: &[String],
    revision: &str,
    workspace_rel_paths: &[String],
) -> Result<Vec<PathBuf>, String> {
    let workspace_rel_set: BTreeSet<&str> =
        workspace_rel_paths.iter().map(String::as_str).collect();
    let mut selected = BTreeSet::new();
    for input in inputs {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            continue;
        }

        let rel = normalize_literal_source_path(trimmed, root)?;
        let rel_string = rel.to_string_lossy().replace('\\', "/");
        if workspace_rel_set.contains(rel_string.as_str()) {
            selected.insert(rel);
            continue;
        }

        let prefix_slash = format!("{rel_string}/");
        let mut matched_any = false;
        for workspace_rel in workspace_rel_paths {
            if workspace_rel.starts_with(&prefix_slash) {
                matched_any = true;
                selected.insert(PathBuf::from(workspace_rel));
            }
        }
        if matched_any {
            continue;
        }

        if contains_glob_syntax(trimmed) {
            let pattern = normalize_source_pattern(trimmed, root)?;
            let glob = Pattern::new(&pattern)
                .map_err(|err| format!("Invalid source glob `{trimmed}`: {err}"))?;
            let mut matched_any = false;
            for rel in workspace_rel_paths {
                if glob.matches(rel) {
                    matched_any = true;
                    selected.insert(PathBuf::from(rel));
                }
            }
            if !matched_any {
                return Err(format!(
                    "source glob `{trimmed}` matched no files at git revision `{revision}`"
                ));
            }
            continue;
        }

        let working_tree_note = if root.join(&rel).is_file() {
            " (path exists in the working tree but not at this revision)"
        } else {
            ""
        };
        return Err(format!(
            "source path does not exist at git revision `{revision}`: {trimmed}{working_tree_note}"
        ));
    }

    if selected.is_empty() {
        return Err(
            "sources resolved to an empty workspace (no non-empty source paths were provided)"
                .to_string(),
        );
    }
    Ok(selected.into_iter().collect())
}

fn install_git_history_overlays(
    root: &Path,
    project: &OverlayProject,
    overlays: Vec<GitHistoryOverlay>,
) -> Result<(), String> {
    for overlay in overlays {
        let abs_path = root.join(&overlay.rel_path);
        if !project.set(abs_path.clone(), overlay.content) {
            return Err(format!(
                "git history path `{}` is too large for the analyzer overlay",
                abs_path.display()
            ));
        }
    }
    Ok(())
}

fn normalize_source_pattern(raw: &str, root: &Path) -> Result<String, String> {
    if looks_like_absolute_path(raw) {
        normalize_relative_path(&normalize_absolute_source_string(raw, root)?)
            .map(|path| path_to_source_string(&path))
    } else {
        normalize_relative_path(raw).map(|path| path_to_source_string(&path))
    }
}

fn normalize_literal_source_path(raw: &str, root: &Path) -> Result<PathBuf, String> {
    if looks_like_absolute_path(raw) {
        let abs = Path::new(raw);
        let canonical_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
        if abs.exists() {
            let normalized_abs = abs
                .canonicalize()
                .map_err(|err| format!("Failed to resolve source path {}: {err}", abs.display()))?;
            let rel = normalized_abs
                .strip_prefix(&canonical_root)
                .map_err(|_| crate::mcp_common::absolute_path_outside_workspace_error(raw, root))?;
            return normalize_relative_path(&rel.to_string_lossy());
        }
        return normalize_relative_path(&normalize_absolute_source_string(raw, root)?);
    }

    let rel = normalize_relative_path(raw)?;
    let absolute = root.join(&rel);
    if absolute.exists() {
        let canonical = absolute.canonicalize().map_err(|error| {
            format!(
                "Failed to resolve source path {}: {error}",
                absolute.display()
            )
        })?;
        let canonical_root = root.canonicalize().map_err(|error| error.to_string())?;
        canonical
            .strip_prefix(&canonical_root)
            .map_err(|_| crate::mcp_common::absolute_path_outside_workspace_error(raw, root))?;
    }
    Ok(rel)
}

fn normalize_absolute_source_string(raw: &str, root: &Path) -> Result<String, String> {
    if let Some(relative) = crate::mcp_common::canonical_relative_glob(raw, root) {
        return relative;
    }
    let raw_norm = raw.replace('\\', "/");
    let root_norm = root.display().to_string().replace('\\', "/");
    crate::mcp_common::strip_workspace_root(&raw_norm, &root_norm)
        .map(str::to_string)
        .ok_or_else(|| crate::mcp_common::absolute_path_outside_workspace_error(raw, root))
}

fn path_to_source_string(path: &Path) -> String {
    if cfg!(windows) {
        path.to_string_lossy().replace('\\', "/")
    } else {
        path.to_string_lossy().into_owned()
    }
}

fn normalize_relative_path(raw: &str) -> Result<PathBuf, String> {
    let normalized = if cfg!(windows) {
        std::borrow::Cow::Owned(raw.replace('\\', "/"))
    } else {
        std::borrow::Cow::Borrowed(raw)
    };
    let mut rel = PathBuf::new();
    for component in Path::new(normalized.as_ref()).components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => rel.push(part),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("path escapes active workspace: {raw}"));
            }
        }
    }
    if rel.as_os_str().is_empty() {
        return Err(format!("path is empty: {raw}"));
    }
    Ok(rel)
}

fn looks_like_absolute_path(raw: &str) -> bool {
    Path::new(raw).is_absolute() || is_windows_absolute_path(raw)
}

#[cfg(test)]
mod host_activation_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[cfg(unix)]
    thread_local! {
        pub(super) static BEFORE_SELECTED_ROOT_READ: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
    }

    fn host_of(service: &SearchToolsService) -> Arc<HostActivationContext> {
        service
            .analyzer_snapshot()
            .unwrap()
            .analyzer()
            .host_activation_context()
            .expect("scoped analyzers are bound before activation")
    }

    thread_local! {
        static LARGEST_SELECTED_ROOT_ALLOCATION: std::cell::Cell<Option<usize>> =
            const { std::cell::Cell::new(None) };
    }

    struct SelectedRootTestAllocator;

    #[global_allocator]
    static TEST_ALLOCATOR: SelectedRootTestAllocator = SelectedRootTestAllocator;

    impl SelectedRootTestAllocator {
        fn record(size: usize) {
            LARGEST_SELECTED_ROOT_ALLOCATION.with(|largest| {
                if let Some(previous) = largest.get() {
                    largest.set(Some(previous.max(size)));
                }
            });
        }
    }

    unsafe impl std::alloc::GlobalAlloc for SelectedRootTestAllocator {
        unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
            Self::record(layout.size());
            // SAFETY: forward the allocator's layout unchanged to System.
            unsafe { std::alloc::System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
            // SAFETY: all allocations and their layouts come from System.
            unsafe { std::alloc::System.dealloc(ptr, layout) }
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: std::alloc::Layout, size: usize) -> *mut u8 {
            Self::record(size);
            // SAFETY: forward the original System allocation and requested size.
            unsafe { std::alloc::System.realloc(ptr, layout, size) }
        }
    }

    #[test]
    fn scoped_and_cli_services_keep_the_options_host() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("A.java"), "class A {}\n").unwrap();
        let host = HostActivationContext::library_none();
        let options =
            ScopedProjectOptions::default().with_host_activation_context(Arc::clone(&host));

        let scoped = create_scoped_service_with_options(
            root.clone(),
            &["A.java".to_string()],
            None,
            options.clone(),
        )
        .unwrap();
        assert!(Arc::ptr_eq(scoped.host_activation_context(), &host));
        assert!(Arc::ptr_eq(&host_of(&scoped), &host));

        let whole = create_cli_tool_service_with_options(
            root.clone(),
            "get_active_workspace",
            &serde_json::json!({}),
            &[],
            Vec::new(),
            options.clone(),
        )
        .unwrap();
        assert!(Arc::ptr_eq(whole.host_activation_context(), &host));
        assert!(Arc::ptr_eq(&host_of(&whole), &host));

        let jvm = ScopedProjectOptions {
            without_project_build: true,
            ..options.clone()
        };
        let no_build = create_cli_tool_service_with_options(
            root.clone(),
            "get_active_workspace",
            &serde_json::json!({}),
            &[],
            Vec::new(),
            jvm,
        )
        .unwrap();
        assert!(Arc::ptr_eq(&host_of(&no_build), &host));

        let independent = create_cli_tool_service_with_options(
            root,
            "analyze_diff",
            &serde_json::json!({}),
            &[],
            Vec::new(),
            options,
        )
        .unwrap();
        assert!(Arc::ptr_eq(independent.host_activation_context(), &host));
    }

    #[test]
    fn resident_selected_root_syntax_normalizes_and_rejects_invalid_paths() {
        assert_eq!(
            normalize_resident_selected_root_syntax("./src/pricing.rs")
                .unwrap()
                .as_str(),
            "src/pricing.rs"
        );
        #[cfg(windows)]
        assert_eq!(
            normalize_resident_selected_root_syntax("src\\taxes.rs")
                .unwrap()
                .as_str(),
            "src/taxes.rs"
        );
        for bad in [
            "",
            "   ",
            ".",
            "../escape.rs",
            "/abs/path.rs",
            "C:\\abs.rs",
            "a\0b.rs",
            "src/pricing.rs/",
            "src\\pricing.rs\\",
        ] {
            assert!(
                normalize_resident_selected_root_syntax(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("a9735139813e: a literal Unix backslash in a filename aliased a selected path")]
    fn resident_selected_roots_fence_distinguishes_native_path_components() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join(r"src\check.py"), "x = 1\n").unwrap();
        let service = SearchToolsService::new_manual_ephemeral(root.clone()).unwrap();
        let snapshot = service.analyzer_snapshot().unwrap();
        let selected = [normalize_resident_selected_root_syntax("src/check.py").unwrap()];

        assert!(normalize_resident_selected_root_syntax(r"src\check.py").is_err());
        assert!(matches!(
            verify_resident_selected_roots_against_generation(
                &root,
                snapshot.analyzer(),
                &selected,
                true,
                None,
            ),
            Err(ResidentSelectedRootResolutionError::InvalidParams(_))
        ));

        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::write(root.join("src/check.py"), "x = 2\n").unwrap();
        assert!(matches!(
            verify_resident_selected_roots_against_generation(
                &root, snapshot.analyzer(), &selected, true,
                None,
            ),
            Err(ResidentSelectedRootResolutionError::StaleGeneration(message))
                if message.contains("not in the resident snapshot")
        ));
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "d3d43d18c8ed: unreadable unowned selected files should be verified by metadata only"
    )]
    fn resident_selected_roots_accepts_unreadable_unowned_file() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        // Root can still read mode-000 files, so this regression is meaningful
        // only for an unprivileged test process.
        unsafe extern "C" {
            fn geteuid() -> u32;
        }
        if unsafe { geteuid() } == 0 {
            return;
        }
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let readme = root.join("README.md");
        std::fs::write(&readme, "private\n").unwrap();
        std::fs::set_permissions(&readme, std::fs::Permissions::from_mode(0o000)).unwrap();
        std::fs::write(root.join("check.py"), "x = 1\n").unwrap();
        let service = SearchToolsService::new_manual_ephemeral(root.clone()).unwrap();
        let snapshot = service.analyzer_snapshot().unwrap();
        let selected = [
            WorkspaceRelativePath::new("README.md").unwrap(),
            WorkspaceRelativePath::new("check.py").unwrap(),
        ];

        verify_resident_selected_roots_against_generation(
            &root,
            snapshot.analyzer(),
            &selected,
            true,
            None,
        )
        .unwrap();
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "a9735139813e: a FIFO installed after the regular-file check blocked the selected-root fence"
    )]
    fn resident_selected_roots_fence_rejects_fifo_swapped_in_before_open() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let path = root.join("check.py");
        std::fs::write(&path, "x = 1\n").unwrap();
        let service = SearchToolsService::new_manual_ephemeral(root.clone()).unwrap();
        let selected = [WorkspaceRelativePath::new("check.py").unwrap()];
        let fifo = root.join("replacement");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );

        // Keep a writer open so the test can release a regressed blocking read
        // by dropping it before joining the worker.
        let writer = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&fifo)
            .unwrap();
        let (swapped, wait_for_swap) = std::sync::mpsc::channel();
        let (sender, receiver) = std::sync::mpsc::channel();
        let request = std::thread::spawn(move || {
            BEFORE_SELECTED_ROOT_READ.set(Some(Box::new(move || {
                std::fs::rename(fifo, path).unwrap();
                swapped.send(()).unwrap();
            })));
            let snapshot = service.analyzer_snapshot().unwrap();
            let result = verify_resident_selected_roots_against_generation(
                &root,
                snapshot.analyzer(),
                &selected,
                true,
                None,
            );
            assert!(BEFORE_SELECTED_ROOT_READ.take().is_none());
            sender.send(result).unwrap();
        });
        wait_for_swap.recv().unwrap();
        let result = receiver.recv_timeout(std::time::Duration::from_secs(10));
        // Remove the FIFO before dropping its writer so a delayed open also
        // cannot block once the timeout has fired.
        if result.is_err() {
            std::fs::remove_file(temp.path().join("check.py")).unwrap();
        }
        drop(writer);
        request.join().unwrap();
        assert!(matches!(
            result.expect("selected-root fence blocked on a replacement FIFO"),
            Err(ResidentSelectedRootResolutionError::StaleGeneration(_))
        ));
    }

    #[test]
    #[hardwon(
        "35827bfdb8d1: freshness verifier read a whole grown selected source under the publication lock"
    )]
    fn resident_selected_roots_rejects_grown_blob_without_whole_file_allocation() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let rel = WorkspaceRelativePath::new("check.py").unwrap();
        let path = root.join(rel.as_path());
        let source = b"x = 1\n";
        std::fs::write(&path, source).unwrap();
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source).unwrap();
        let service = SearchToolsService::new_manual_ephemeral(root.clone()).unwrap();
        let snapshot = service.analyzer_snapshot().unwrap();
        let analyzer = snapshot.analyzer();
        let file = ProjectFile::new(&root, rel.as_path());
        assert!(analyzer.owns_source_file(&file));
        assert_eq!(analyzer.indexed_blob_oid(&file), Some(oid));
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(32 * 1024 * 1024)
            .unwrap();

        LARGEST_SELECTED_ROOT_ALLOCATION.set(Some(0));
        let result =
            verify_resident_selected_roots_against_generation(&root, analyzer, &[rel], true, None);
        let largest = LARGEST_SELECTED_ROOT_ALLOCATION.take().unwrap();
        assert!(matches!(
            result,
            Err(ResidentSelectedRootResolutionError::StaleGeneration(message))
                if message.contains("differs from resident snapshot")
        ));
        assert!(
            largest <= 1024 * 1024,
            "freshness check allocated {largest} bytes"
        );
    }

    #[test]
    #[hardwon("0c633dbfa1cd: projected NUL-bearing source text lost the indexed raw blob identity")]
    fn resident_selected_roots_fence_accepts_unchanged_nul_in_string() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let rel = WorkspaceRelativePath::new("payload.php").unwrap();
        let bytes = b"<?php $payload = 'a\0b';\n";
        std::fs::write(root.join(rel.as_path()), bytes).unwrap();
        let service = SearchToolsService::new_manual_ephemeral(root.clone()).unwrap();
        let snapshot = service.analyzer_snapshot().unwrap();
        let analyzer = snapshot.analyzer();
        let file = ProjectFile::new(&root, rel.as_path());
        let projected = ingest_source_bytes(rel.as_path(), bytes).unwrap();
        assert_eq!(projected.kind(), SourceIngestionKind::Projected);
        assert!(analyzer.owns_source_file(&file));
        assert_eq!(
            analyzer.indexed_blob_oid(&file),
            Some(git2::Oid::hash_object(git2::ObjectType::Blob, bytes).unwrap())
        );
        assert!(!analyzer.indexed_source_matches(&file, projected.as_str()));
        verify_resident_selected_roots_against_generation(&root, analyzer, &[rel], true, None)
            .unwrap();
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("0c633dbfa1cd: a leaf symlink installed after validation could pass the blob check")]
    fn resident_selected_roots_fence_rejects_leaf_symlink_swapped_in_before_open() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let rel = WorkspaceRelativePath::new("check.py").unwrap();
        let path = root.join(rel.as_path());
        std::fs::write(&path, "x = 1\n").unwrap();
        let service = SearchToolsService::new_manual_ephemeral(root.clone()).unwrap();
        let snapshot = service.analyzer_snapshot().unwrap();
        let selected = [rel];
        validate_resident_selected_roots_on_disk(&root, &selected).unwrap();
        let replacement = root.join("original");
        BEFORE_SELECTED_ROOT_READ.set(Some(Box::new(move || {
            std::fs::rename(&path, &replacement).unwrap();
            std::os::unix::fs::symlink(replacement, path).unwrap();
        })));
        let result = verify_resident_selected_roots_against_generation(
            &root,
            snapshot.analyzer(),
            &selected,
            true,
            None,
        );
        assert!(BEFORE_SELECTED_ROOT_READ.take().is_none());
        assert!(matches!(
            result,
            Err(ResidentSelectedRootResolutionError::StaleGeneration(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "0c633dbfa1cd: replacing a selected file's parent with a symlink passed the blob check"
    )]
    fn resident_selected_roots_fence_rejects_parent_directory_symlink() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let dir = root.join("src");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("check.py"), "x = 1\n").unwrap();
        let service = SearchToolsService::new_manual_ephemeral(root.clone()).unwrap();
        let snapshot = service.analyzer_snapshot().unwrap();
        let selected = [WorkspaceRelativePath::new("src/check.py").unwrap()];
        validate_resident_selected_roots_on_disk(&root, &selected).unwrap();
        let replacement = root.join("original");
        std::fs::rename(&dir, &replacement).unwrap();
        std::os::unix::fs::symlink(replacement, dir).unwrap();
        assert!(matches!(
            verify_resident_selected_roots_against_generation(
                &root,
                snapshot.analyzer(),
                &selected,
                true,
                None,
            ),
            Err(ResidentSelectedRootResolutionError::StaleGeneration(_))
        ));
    }

    #[test]
    #[hardwon(
        "a9735139813e: a source excluded by .bifrostignore returned stale generation forever"
    )]
    fn resident_selected_roots_fence_uses_the_generations_bifrostignore_selection() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let ignore = root.join(".bifrostignore");
        std::fs::write(&ignore, "ignored.py\n").unwrap();
        std::fs::write(root.join("ignored.py"), "x = 1\n").unwrap();
        std::fs::write(root.join("kept.py"), "x = 2\n").unwrap();
        let service = SearchToolsService::new_manual_ephemeral(root.clone()).unwrap();
        let snapshot = service.analyzer_snapshot().unwrap();
        let analyzer = snapshot.analyzer();
        let selected = [WorkspaceRelativePath::new("ignored.py").unwrap()];
        let file = ProjectFile::new(&root, selected[0].as_path());
        assert!(
            analyzer
                .generation_membership()
                .listing()
                .unwrap()
                .0
                .contains(&file)
        );
        assert!(analyzer.owns_source_file(&file));
        assert_eq!(analyzer.indexed_blob_oid(&file), None);

        // An edit outside this generation cannot change its exclusion decision.
        std::fs::write(ignore, "").unwrap();
        analyzer.project().invalidate_cached_file_listing();
        assert!(
            !analyzer
                .project()
                .is_bifrostignored(file.rel_path())
                .unwrap()
        );
        assert!(matches!(
            verify_resident_selected_roots_against_generation(
                &root, analyzer, &selected, true, None
            ),
            Err(ResidentSelectedRootResolutionError::InvalidParams(_))
        ));
    }

    #[test]
    fn resident_selected_roots_fence_fails_closed_when_owned_file_has_no_indexed_oid() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        struct MissingOidAnalyzer<'a> {
            inner: &'a dyn IAnalyzer,
        }
        impl ResidentSelectedRootAnalyzer for MissingOidAnalyzer<'_> {
            fn generation_membership(
                &self,
            ) -> &Arc<
                brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership,
            >{
                self.inner.generation_membership()
            }
            fn owns_source_file(&self, _file: &ProjectFile) -> bool {
                true
            }
            fn indexed_blob_oid(&self, _file: &ProjectFile) -> Option<git2::Oid> {
                None
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/A.java"), "class A {}\n").unwrap();
        let service = SearchToolsService::new_manual_ephemeral(root.clone()).unwrap();
        let snapshot = service.analyzer_snapshot().unwrap();
        let stub = MissingOidAnalyzer {
            inner: snapshot.analyzer(),
        };
        let a_rel = WorkspaceRelativePath::new("src/A.java").unwrap();
        assert!(matches!(
            verify_resident_selected_roots_with_analyzer(
                &root,
                &stub,
                std::slice::from_ref(&a_rel),
                true,
                None,
            ),
            Err(ResidentSelectedRootResolutionError::StaleGeneration(_))
        ));
    }

    #[test]
    fn resident_selected_roots_fence_rejects_ignored_and_symlink_while_new_file_is_stale() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        git2::Repository::init(&root).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("target")).unwrap();
        std::fs::write(root.join(".gitignore"), "ignored.java\ntarget/\n").unwrap();
        std::fs::write(root.join("src/A.java"), "class A {}\n").unwrap();
        std::fs::write(root.join("ignored.java"), "class Ignored {}\n").unwrap();
        std::fs::write(root.join("target/Out.java"), "class Out {}\n").unwrap();

        let service = SearchToolsService::new_manual_ephemeral(root.clone()).unwrap();
        let snapshot = service.analyzer_snapshot().unwrap();

        // Ignored files and .git/ entries are permanently excluded -> InvalidParams (not StaleGeneration).
        for excluded in ["ignored.java", "target/Out.java", ".git/HEAD"] {
            let rel = WorkspaceRelativePath::new(excluded).unwrap();
            let err = verify_resident_selected_roots_against_generation(
                &root,
                snapshot.analyzer(),
                std::slice::from_ref(&rel),
                true,
                None,
            )
            .unwrap_err();
            assert!(
                matches!(err, ResidentSelectedRootResolutionError::InvalidParams(_)),
                "expected InvalidParams for excluded path `{excluded}`, got {err:?}"
            );
        }

        // Intra-workspace symlink -> InvalidParams in both on-disk and generation checks.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("src/A.java"), root.join("link.java")).unwrap();
            let link_rel = WorkspaceRelativePath::new("link.java").unwrap();
            assert!(
                validate_resident_selected_roots_on_disk(&root, std::slice::from_ref(&link_rel))
                    .is_err()
            );
            let err = verify_resident_selected_roots_against_generation(
                &root,
                snapshot.analyzer(),
                std::slice::from_ref(&link_rel),
                true,
                None,
            )
            .unwrap_err();
            assert!(
                matches!(err, ResidentSelectedRootResolutionError::InvalidParams(_)),
                "expected InvalidParams for intra-workspace symlink, got {err:?}"
            );
        }

        // Genuinely new unignored workspace file -> StaleGeneration (resolvable by update_paths).
        std::fs::write(root.join("src/New.java"), "class New {}\n").unwrap();
        let new_rel = WorkspaceRelativePath::new("src/New.java").unwrap();
        assert!(matches!(
            verify_resident_selected_roots_against_generation(
                &root,
                snapshot.analyzer(),
                std::slice::from_ref(&new_rel),
                true,
                None,
            ),
            Err(ResidentSelectedRootResolutionError::StaleGeneration(_))
        ));
    }

    #[test]
    fn resident_selected_roots_fence_rejects_unreported_edit_and_unreported_file() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/A.java"), "class A {}\n").unwrap();
        let service = SearchToolsService::new_manual_ephemeral(root.clone()).unwrap();
        let snapshot = service.analyzer_snapshot().unwrap();
        let a_rel = WorkspaceRelativePath::new("src/A.java").unwrap();
        let dir_rel = WorkspaceRelativePath::new("src").unwrap();
        let missing_rel = WorkspaceRelativePath::new("src/Missing.java").unwrap();

        assert!(
            verify_resident_selected_roots_against_generation(
                &root,
                snapshot.analyzer(),
                std::slice::from_ref(&a_rel),
                true,
                None,
            )
            .is_ok()
        );
        assert!(matches!(
            verify_resident_selected_roots_against_generation(
                &root,
                snapshot.analyzer(),
                std::slice::from_ref(&dir_rel),
                true,
                None,
            ),
            Err(ResidentSelectedRootResolutionError::InvalidParams(_))
        ));
        assert!(matches!(
            verify_resident_selected_roots_against_generation(
                &root,
                snapshot.analyzer(),
                std::slice::from_ref(&missing_rel),
                true,
                None,
            ),
            Err(ResidentSelectedRootResolutionError::InvalidParams(_))
        ));

        // Unreported live edit triggers StaleGeneration (OID drift).
        std::fs::write(root.join("src/A.java"), "class A { int x; }\n").unwrap();
        assert!(matches!(
            verify_resident_selected_roots_against_generation(
                &root,
                snapshot.analyzer(),
                std::slice::from_ref(&a_rel),
                true,
                None,
            ),
            Err(ResidentSelectedRootResolutionError::StaleGeneration(_))
        ));

        // Unreported new file on disk triggers StaleGeneration.
        std::fs::write(root.join("src/New.java"), "class New {}\n").unwrap();
        let new_rel = WorkspaceRelativePath::new("src/New.java").unwrap();
        assert!(matches!(
            verify_resident_selected_roots_against_generation(
                &root,
                snapshot.analyzer(),
                std::slice::from_ref(&new_rel),
                true,
                None,
            ),
            Err(ResidentSelectedRootResolutionError::StaleGeneration(_))
        ));
    }
}
