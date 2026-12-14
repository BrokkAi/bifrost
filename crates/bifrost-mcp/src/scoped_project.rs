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

use crate::SearchToolsService;
use crate::analyzer::{
    AnalyzerConfig, FileSetProject, FilesystemProject, IAnalyzer, Language, Project, ProjectFile,
    SourceIngestionKind, ingest_source_bytes, semantic::WorkspaceRelativePath,
};
use crate::git_file::{PinnedRevisionTree, RevisionEntryMode, RevisionTreeEntry};
use crate::mcp_common::contains_glob_syntax;
use crate::tool_arguments::GitHistoryOverlay;
use brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext;
use brokk_bifrost_analysis::analyzer::source_admission::MAX_SOURCE_BYTES;
use brokk_bifrost_analysis::analyzer::tree_identity::{HostExternalContext, TreeScope};
use brokk_bifrost_analysis::path_utils::{is_windows_absolute_path, selector_has_glob_syntax};
use brokk_bifrost_analysis::revision_input::image::{RevisionImageProject, RevisionObjectDatabase};
use brokk_bifrost_analysis::revision_input::tree_builder::{
    SavedDiskCapture, SyntheticTreeBuilder, TreeChange,
};
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::analyzer::project::{
    WorkspaceFileOmission, WorkspaceFileOmissionReason, omission_is_supplied_but_unselected,
};
use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
use brokk_bifrost_core::cancellation::optional_is_cancelled;
use brokk_bifrost_core::gitblob::hash_blob_reader;
use brokk_bifrost_core::host_input::open_regular_file_beneath;
use glob::Pattern;
use std::collections::{BTreeMap, BTreeSet};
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
            if selector_has_glob_syntax(source) {
                normalize_source_pattern(source, root)
            } else {
                normalize_live_literal_source_path(source, root)
                    .map(|path| path_to_source_string(&path))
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
    pub(crate) static SOURCE_FENCE_START_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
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
        let (project, _listing_guard) = live_subset(&root, sources)?;
        // Isolate the partial file set while sharing persistent blob facts.
        return SearchToolsService::new_manual_scoped_persisted_for_project_with_host_activation_context(
            project,
            options.analyzer_config(),
            options.host_activation,
        None,
        );
    };
    // Resolve the revision once: every source probe and every blob read below
    // uses this pinned tree's exact entry modes and object ids, so a ref move
    // or a changed worktree path cannot decouple the probe from the bytes.
    let pinned = PinnedRevisionTree::open(&root, revision).map_err(|err| {
        format!("failed to pin git revision `{revision}` for scoped sources: {err}")
    })?;
    let inventory = pinned
        .inventory()
        .map_err(|err| format!("failed to inventory pinned git revision `{revision}`: {err}"))?;
    let authority = ScopedRevisionAuthority::new(&inventory);
    let rel_paths = resolve_sources_at_revision(&root, sources, revision, &authority)?;
    let mut admitted = Vec::with_capacity(rel_paths.len());
    let mut projections = Vec::new();
    let mut omissions = Vec::new();
    for rel_path in rel_paths {
        let display = rel_path.to_string_lossy().replace('\\', "/");
        let Some(oid) = authority.regular_blob_oid(&rel_path) else {
            return Err(format!(
                "scoped source `{display}` is not an admitted regular file at git revision `{revision}`"
            ));
        };
        let bytes = pinned.read_blob(&rel_path, oid).map_err(|err| {
            format!("failed to read scoped source `{display}` at git revision `{revision}`: {err}")
        })?;
        match ingest_source_bytes(&rel_path, &bytes) {
            Ok(source) => {
                if source.kind() != SourceIngestionKind::Exact {
                    if source.kind() == SourceIngestionKind::Projected {
                        eprintln!(
                            "[bifrost] using an offset-preserving source projection for `{display}` at `{revision}`"
                        );
                    }
                    projections.push((rel_path.clone(), source.into_string().into_bytes()));
                }
                admitted.push(rel_path);
            }
            Err(error) if looks_binary(&bytes) => {
                eprintln!(
                    "[bifrost] skipping binary-bearing scoped source `{display}` at `{revision}`: {error}"
                );
                omissions.push(WorkspaceFileOmission {
                    directory_entries: None,
                    link_target: None,
                    path: rel_path,
                    reason: WorkspaceFileOmissionReason::NotSupplied,
                    bounded: None,
                });
            }
            Err(error) => {
                return Err(format!(
                    "failed to ingest scoped source `{display}` at git revision `{revision}`: {error}"
                ));
            }
        }
    }
    // The revision was pinned above; derive the workspace subtree from that
    // tree id, never by resolving the ref again.
    let repo = git2::Repository::discover(&root).map_err(|error| error.to_string())?;
    let checkout = repo
        .workdir()
        .ok_or("scoped revision requires a working tree")?
        .canonicalize()
        .map_err(|error| error.to_string())?;
    let relative_root = root
        .strip_prefix(&checkout)
        .map_err(|error| error.to_string())?;
    let commit_tree = repo
        .find_tree(pinned.tree_id())
        .map_err(|error| error.to_string())?;
    let workspace_tree = if relative_root.as_os_str().is_empty() {
        commit_tree.id()
    } else {
        commit_tree
            .get_path(relative_root)
            .map_err(|error| error.to_string())?
            .id()
    };
    let commit_tree_for_workspace = repo
        .find_tree(workspace_tree)
        .map_err(|error| error.to_string())?;
    let objects = Arc::new(
        RevisionObjectDatabase::new_ephemeral(&[repo.commondir().join("objects")])
            .map_err(|error| format!("failed to open scoped revision object database: {error}"))?,
    );
    let changes = projections
        .into_iter()
        .map(|(rel_path, bytes)| {
            let entry = commit_tree_for_workspace
                .get_path(&rel_path)
                .map_err(|error| error.to_string())?;
            Ok(TreeChange::UpsertBytes {
                rel_path,
                bytes,
                mode: entry.filemode_raw(),
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let workspace_tree = if changes.is_empty() {
        workspace_tree.into()
    } else {
        SyntheticTreeBuilder::build(&objects, Some(workspace_tree.into()), &changes)
            .map_err(|error| format!("failed to project scoped revision `{revision}`: {error}"))?
    };
    let tree_project = Arc::new(
        RevisionImageProject::from_tree(
            objects,
            workspace_tree,
            root.clone(),
            TreeScope::Subset(Arc::new(admitted.into_iter().collect())),
            HostExternalContext {
                host_root: Some(root.clone()),
                host_config_dir: None,
                ..Default::default()
            },
            omissions,
            Some(root.clone()),
        )
        .map_err(|error| format!("failed to open scoped revision `{revision}`: {error}"))?,
    );
    let revision_blobs = tree_project.blob_identities();
    let project: Arc<dyn Project> = tree_project;
    crate::analyzer::generated_paths::refresh_project(project.as_ref());
    // Isolate the partial file set while sharing persistent blob facts.
    SearchToolsService::new_manual_scoped_persisted_for_project_with_host_activation_context(
        project,
        options.analyzer_config(),
        options.host_activation,
        Some(revision_blobs),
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

/// Per-file capture limit for CLI git-history overlay sessions.
///
/// Matches the default `semantic.max_source_bytes` / extension `source_bytes`
/// limit (16 MiB) rather than the smaller 1 MiB NUL-payload proof cap, so
/// ordinary large source files remain indexed while giant or sparse files stay
/// memory-bounded during tree capture.
const MAX_CLI_OVERLAY_CAPTURE_BYTES: usize = 16 * 1024 * 1024;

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
        let (project, _listing_guard) = live_subset(&root, sources)?;
        // Isolate the partial file set while sharing persistent blob facts.
        return SearchToolsService::new_manual_scoped_persisted_for_project_with_host_activation_context(
            project,
            options.analyzer_config(),
            options.host_activation,
        None,
        );
    }

    let alternates: Vec<PathBuf> = git2::Repository::discover(&root)
        .ok()
        .map(|repo| vec![repo.commondir().join("objects")])
        .unwrap_or_default();
    let objects = Arc::new(RevisionObjectDatabase::new_ephemeral(&alternates).map_err(
        |error| format!("failed to open the git history overlay object database: {error}"),
    )?);
    let (tree_oid, scope, capture_omissions) = if sources.is_empty() {
        let capture =
            SavedDiskCapture::capture(&root, &objects, MAX_CLI_OVERLAY_CAPTURE_BYTES as u64)
                .map_err(|error| {
                    format!("failed to capture the workspace for git history overlays: {error}")
                })?;
        // Refuse mounting a historical file over an existing live directory or
        // through a live non-directory ancestor, rather than replacing a whole
        // directory subtree silently.
        objects
            .with_repository(|repo| -> Result<(), String> {
                let tree = repo
                    .find_tree(capture.tree_oid.into())
                    .map_err(|error| format!("failed to open captured workspace tree: {error}"))?;
                for overlay in &overlays {
                    if let Ok(entry) = tree.get_path(&overlay.rel_path)
                        && entry.kind() == Some(git2::ObjectType::Tree)
                    {
                        return Err(format!(
                            "cannot apply git history overlay `{}`: path is a directory in the workspace",
                            overlay.rel_path.display()
                        ));
                    }
                    for ancestor in overlay.rel_path.ancestors().skip(1) {
                        if ancestor.as_os_str().is_empty() {
                            break;
                        }
                        if let Ok(entry) = tree.get_path(ancestor)
                            && entry.kind() != Some(git2::ObjectType::Tree)
                        {
                            return Err(format!(
                                "cannot apply git history overlay `{}`: ancestor `{}` is not a directory in the workspace",
                                overlay.rel_path.display(),
                                ancestor.display()
                            ));
                        }
                    }
                }
                Ok(())
            })
            .map_err(|error| format!("failed to inspect captured workspace tree: {error}"))??;
        let mut changes = Vec::with_capacity(overlays.len());
        for overlay in overlays {
            let blob_oid = objects
                .write_blob(overlay.content.as_bytes())
                .map_err(|error| {
                    format!(
                        "failed to write git history overlay `{}`: {error}",
                        overlay.rel_path.display()
                    )
                })?;
            changes.push(TreeChange::UpsertBlob {
                rel_path: overlay.rel_path,
                blob_oid,
                mode: 0o100644,
            });
        }
        let tree_oid = if changes.is_empty() {
            capture.tree_oid
        } else {
            SyntheticTreeBuilder::build(&objects, Some(capture.tree_oid), &changes)
                .map_err(|error| format!("failed to apply git history overlays: {error}"))?
        };
        (tree_oid, TreeScope::Whole, capture.omissions)
    } else {
        let selected = resolve_sources(&root, sources)?;
        let mut overlays_by_path: BTreeMap<PathBuf, String> = overlays
            .into_iter()
            .map(|overlay| (overlay.rel_path, overlay.content))
            .collect();
        let selected_set: BTreeSet<&Path> = selected.iter().map(PathBuf::as_path).collect();
        for overlay_path in overlays_by_path.keys() {
            for ancestor in overlay_path.ancestors().skip(1) {
                if ancestor.as_os_str().is_empty() {
                    break;
                }
                if selected_set.contains(ancestor) {
                    return Err(format!(
                        "cannot apply git history overlay `{}`: path conflicts with selected source `{}`",
                        overlay_path.display(),
                        ancestor.display()
                    ));
                }
            }
            if let Some(descendant) = selected_set
                .range::<Path, _>((std::ops::Bound::Excluded(overlay_path.as_path()), Unbounded))
                .next()
                && descendant.starts_with(overlay_path)
            {
                return Err(format!(
                    "cannot apply git history overlay `{}`: path conflicts with selected source `{}`",
                    overlay_path.display(),
                    descendant.display()
                ));
            }
        }
        let mut changes = Vec::with_capacity(selected.len() + overlays_by_path.len());
        let mut rel_paths = BTreeSet::new();
        let mut omissions = Vec::new();
        let max_read_bytes = (MAX_CLI_OVERLAY_CAPTURE_BYTES as u64).saturating_add(1);
        for rel_path in selected {
            if let Some(content) = overlays_by_path.remove(&rel_path) {
                let blob_oid = objects.write_blob(content.as_bytes()).map_err(|error| {
                    format!(
                        "failed to write git history overlay `{}`: {error}",
                        rel_path.display()
                    )
                })?;
                rel_paths.insert(rel_path.clone());
                changes.push(TreeChange::UpsertBlob {
                    rel_path,
                    blob_oid,
                    mode: 0o100644,
                });
                continue;
            }
            let display = rel_path.display().to_string();
            let opened = open_regular_file_beneath(&root, &rel_path)
                .map_err(|error| format!("failed to read selected source `{display}`: {error}"))?;
            let mut bytes = Vec::new();
            opened
                .take(max_read_bytes)
                .read_to_end(&mut bytes)
                .map_err(|error| format!("failed to read selected source `{display}`: {error}"))?;
            if bytes.len() > MAX_CLI_OVERLAY_CAPTURE_BYTES {
                omissions.push(WorkspaceFileOmission {
                    directory_entries: None,
                    link_target: None,
                    path: rel_path,
                    reason: WorkspaceFileOmissionReason::NotSupplied,
                    bounded: None,
                });
                continue;
            }
            let blob_oid = objects
                .write_blob(&bytes)
                .map_err(|error| format!("failed to store selected source `{display}`: {error}"))?;
            rel_paths.insert(rel_path.clone());
            changes.push(TreeChange::UpsertBlob {
                rel_path,
                blob_oid,
                mode: 0o100644,
            });
        }
        for (rel_path, content) in overlays_by_path {
            let blob_oid = objects.write_blob(content.as_bytes()).map_err(|error| {
                format!(
                    "failed to write git history overlay `{}`: {error}",
                    rel_path.display()
                )
            })?;
            rel_paths.insert(rel_path.clone());
            changes.push(TreeChange::UpsertBlob {
                rel_path,
                blob_oid,
                mode: 0o100644,
            });
        }
        let tree_oid = SyntheticTreeBuilder::build(&objects, None, &changes)
            .map_err(|error| format!("failed to build the scoped overlay tree: {error}"))?;
        (tree_oid, TreeScope::Subset(Arc::new(rel_paths)), omissions)
    };
    let tree_project = RevisionImageProject::from_tree(
        objects,
        tree_oid,
        root.clone(),
        scope,
        HostExternalContext {
            host_root: Some(root.clone()),
            host_config_dir: None,
            ..Default::default()
        },
        capture_omissions,
        Some(root.clone()),
    )
    .map_err(|error| format!("failed to open the git history overlay tree: {error}"))?
    .with_missing_revision_build_authority();
    let revision_blobs = tree_project.blob_identities();
    let project: Arc<dyn Project> = Arc::new(tree_project);
    crate::analyzer::generated_paths::refresh_project(project.as_ref());
    // Isolate the partial file set while sharing persistent blob facts.
    SearchToolsService::new_manual_scoped_persisted_for_project_with_host_activation_context(
        project,
        options.analyzer_config(),
        options.host_activation,
        Some(revision_blobs),
    )
}

fn live_filesystem(root: &Path) -> Result<Arc<FilesystemProject>, String> {
    let project = Arc::new(FilesystemProject::new(root).map_err(|error| error.to_string())?);
    crate::analyzer::generated_paths::refresh_project(project.as_ref());
    Ok(project)
}

fn live_subset(
    root: &Path,
    sources: &[String],
) -> Result<
    (
        Arc<FileSetProject>,
        brokk_bifrost_core::analyzer::project::ConstructionListingGuard,
    ),
    String,
> {
    // Source resolution already pays for the root inventory. Reuse that
    // authority for build discovery without retaining a frozen root inventory
    // in the source subset. One listing call supplies the files the selection
    // resolves against and its delegate's omissions.
    let delegate = live_filesystem(root)?;
    let (observed, listing_guard) = delegate
        .capture_construction_listing()
        .map_err(|error| error.to_string())?;
    let (inventory, delegate_omissions, _) = observed.listing.clone().into_parts();
    let selected = resolve_sources_in_files(root, sources, &inventory)?;
    #[cfg(test)]
    CONSTRUCTION_HOOK.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
    // The subset inherits the certification of the listing it was selected
    // from: selection_omissions drops only supplied-but-unselected rows, which
    // the NotSelected row covers, and keeps every omission that could hide a
    // delegate entry.
    let certified = observed.configuration_omissions_complete;
    let subset = FileSetProject::new(root, selected.clone());
    let omissions = selection_omissions(
        root,
        &inventory,
        &selected,
        &delegate_omissions,
        &subset.analyzer_languages(),
    );
    Ok((
        Arc::new(
            subset
                .with_omissions(Arc::new(omissions))
                .with_project_build(delegate)
                .with_live_sources_subset()
                .with_listing_certified(certified),
        ),
        listing_guard,
    ))
}

/// The omissions of a source subset's listing, given the whole-root listing it
/// was selected from.
///
/// The subset's listing is a recorded selection, so every file outside it is
/// unsupplied by request: it states one [`WorkspaceFileOmissionReason::NotSelected`]
/// row at the workspace root, after the root listing's own omissions. Even a
/// complete selection has a different path-absence authority from the root,
/// so it keeps this row.
///
/// A known-path row for a file the root listing supplied but the caller did
/// not select is outside the requested source domain. A covering language can
/// still adopt it or read it as build metadata. Drop the row only when every
/// such present language reads that path as native metadata through the root
/// build authority. An unselected adopted source, such as a C++ include,
/// remains unavailable and its row must stay. Hiding rows, rows not supplied
/// by the root, and rows for selected paths also stay.
fn selection_omissions(
    root: &Path,
    root_inventory: &BTreeSet<ProjectFile>,
    selected: &[PathBuf],
    root_omissions: &[WorkspaceFileOmission],
    present: &BTreeSet<Language>,
) -> Vec<WorkspaceFileOmission> {
    // One set for the whole pass: every omission is tested against it.
    let selected: std::collections::HashSet<&Path> =
        selected.iter().map(PathBuf::as_path).collect();
    let mut omissions = Vec::with_capacity(root_omissions.len() + 1);
    for omission in root_omissions {
        let unselected =
            omission_is_supplied_but_unselected(root, root_inventory, &selected, omission);
        let covered_by_build = unselected
            && brokk_bifrost_analysis::analyzer::languages::omission_is_native_build_input(
                omission, present,
            );
        if !unselected || !covered_by_build {
            omissions.push(omission.clone());
        }
    }
    omissions.push(WorkspaceFileOmission {
        directory_entries: None,
        link_target: None,
        path: PathBuf::new(),
        reason: WorkspaceFileOmissionReason::NotSelected,
        bounded: None,
    });
    omissions
}

pub fn resolve_sources(root: &Path, inputs: &[String]) -> Result<Vec<PathBuf>, String> {
    let workspace_files = crate::analyzer::generated_paths::collect_workspace_files(root)
        .map(|listing| listing.files)
        .map_err(|err| {
            format!(
                "Failed to enumerate workspace files under {}: {err}",
                root.display()
            )
        })?;
    resolve_sources_in_files(root, inputs, &workspace_files)
}

pub(crate) fn resolve_sources_in_files(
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

        // A glob is a pattern over the listing, never a literal path. Do not
        // probe it as a path: Windows cannot name a file `src/*.java`, so the
        // probe fails and the view reports `Indeterminate` before expansion.
        if selector_has_glob_syntax(trimmed) {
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

        let rel = normalize_live_literal_source_path(trimmed, root)?;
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
        // An indeterminate literal stops before the missing fallback: the view
        // cannot certify what this coordinate is.
        if kind == WorkspacePathKind::Indeterminate {
            return Err(format!(
                "source path `{trimmed}` is unavailable: the workspace cannot determine whether it exists"
            ));
        }
        // A known nonregular leaf is terminal for a file literal.
        if kind == WorkspacePathKind::Other {
            return Err(format!("source path is not a regular file: {trimmed}"));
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
    let (listing_files, listing_omissions, _) = membership
        .listing()
        .map_err(|_| {
            ResidentSelectedRootResolutionError::StaleGeneration(
                "resident workspace listing is unavailable; update_paths and retry".to_owned(),
            )
        })?
        .parts();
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
                crate::analyzer::generated_paths::collect_workspace_files(root)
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

/// The pinned tree evidence of one scoped historical view: every tree entry's
/// exact Git path and mode, plus the regular files the scoped service
/// admitted. The working tree never participates.
struct ScopedRevisionAuthority {
    /// Slash-separated exact Git path -> (mode, object id). Tree-only
    /// directories, symlinks, gitlinks and opaque entries are retained.
    entries: BTreeMap<String, (RevisionEntryMode, git2::Oid)>,
}

impl ScopedRevisionAuthority {
    fn new(inventory: &[RevisionTreeEntry]) -> Self {
        let entries = inventory
            .iter()
            .filter_map(|entry| {
                let path = std::str::from_utf8(&entry.path).ok()?;
                Some((path.to_owned(), (entry.mode, entry.oid)))
            })
            .collect();
        Self { entries }
    }

    /// The blob id of a regular file of the pinned tree. Source selection
    /// uses this before the view's admitted set exists; the view's admission
    /// is the `admitted` set below, filled with the ingested files.
    fn regular_blob_oid(&self, rel_path: &Path) -> Option<git2::Oid> {
        let slash = rel_path.to_string_lossy().replace('\\', "/");
        match self.entries.get(&slash) {
            Some((RevisionEntryMode::Regular | RevisionEntryMode::Executable, oid)) => Some(*oid),
            _ => None,
        }
    }

    /// The regular files of the pinned tree, slash-separated, for directory
    /// and glob source evidence.
    fn regular_files(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter(|(_, (mode, _))| {
                matches!(
                    mode,
                    RevisionEntryMode::Regular | RevisionEntryMode::Executable
                )
            })
            .map(|(path, _)| path.clone())
            .collect()
    }

    /// The coordinate's exact slash components, or why it cannot name a Git
    /// entry.
    fn slash_coordinate(rel_path: &Path) -> Result<String, WorkspacePathKind> {
        let mut slash = String::new();
        for component in rel_path.components() {
            match component {
                Component::CurDir => {}
                Component::Normal(part) => {
                    let Some(part) = part.to_str() else {
                        return Err(WorkspacePathKind::Indeterminate);
                    };
                    if !slash.is_empty() {
                        slash.push('/');
                    }
                    slash.push_str(part);
                }
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(WorkspacePathKind::Refused);
                }
            }
        }
        Ok(slash)
    }

    /// The pinned tree's answer for one workspace-relative coordinate, before
    /// scoped admission: a regular tree file is a file candidate here.
    fn tree_kind(&self, rel_path: &Path) -> WorkspacePathKind {
        let slash = match Self::slash_coordinate(rel_path) {
            Ok(slash) => slash,
            Err(kind) => return kind,
        };
        if slash.is_empty() {
            return WorkspacePathKind::Directory;
        }
        let mut prefix = String::new();
        for part in slash.split('/') {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            let leaf = prefix.len() == slash.len();
            match self.entries.get(prefix.as_str()) {
                None => return WorkspacePathKind::Absent,
                Some((RevisionEntryMode::Directory, _)) => {
                    if leaf {
                        return WorkspacePathKind::Directory;
                    }
                }
                Some((RevisionEntryMode::Symlink, _)) => return WorkspacePathKind::Refused,
                Some((RevisionEntryMode::Gitlink | RevisionEntryMode::Unknown(_), _)) => {
                    return WorkspacePathKind::Indeterminate;
                }
                Some((RevisionEntryMode::Regular | RevisionEntryMode::Executable, _)) => {
                    return if leaf {
                        WorkspacePathKind::File
                    } else {
                        WorkspacePathKind::Absent
                    };
                }
                Some((RevisionEntryMode::Other(_), _)) => {
                    return if leaf {
                        WorkspacePathKind::Other
                    } else {
                        WorkspacePathKind::Indeterminate
                    };
                }
            }
        }
        WorkspacePathKind::Absent
    }
}

fn looks_binary(bytes: &[u8]) -> bool {
    const BINARY_SNIFF_BYTES: usize = 8000;
    bytes.iter().take(BINARY_SNIFF_BYTES).any(|byte| *byte == 0)
}

fn resolve_sources_at_revision(
    root: &Path,
    inputs: &[String],
    revision: &str,
    authority: &ScopedRevisionAuthority,
) -> Result<Vec<PathBuf>, String> {
    let revision_rel_paths = authority.regular_files();
    resolve_sources_from_rel_paths(root, inputs, revision, &revision_rel_paths, authority)
}

fn resolve_sources_from_rel_paths(
    root: &Path,
    inputs: &[String],
    revision: &str,
    workspace_rel_paths: &[String],
    authority: &ScopedRevisionAuthority,
) -> Result<Vec<PathBuf>, String> {
    let mut selected = BTreeSet::new();
    for input in inputs {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            continue;
        }

        let rel = normalize_historical_source_path(trimmed, root)?;
        let rel_string = rel.to_string_lossy().replace('\\', "/");
        match authority.tree_kind(&rel) {
            WorkspacePathKind::File => {
                selected.insert(rel);
                continue;
            }
            WorkspacePathKind::Directory => {
                let prefix_slash = format!("{rel_string}/");
                let mut matched_any = false;
                for workspace_rel in workspace_rel_paths {
                    if workspace_rel.starts_with(&prefix_slash) {
                        matched_any = true;
                        selected.insert(PathBuf::from(workspace_rel));
                    }
                }
                if !matched_any {
                    return Err(format!(
                        "source directory `{trimmed}` contains no files at git revision `{revision}`"
                    ));
                }
                continue;
            }
            // A symlink specified explicitly fails admission with its reason.
            WorkspacePathKind::Refused => {
                return Err(format!(
                    "source path `{trimmed}` is a symbolic link at git revision `{revision}`; it was refused"
                ));
            }
            WorkspacePathKind::Other => {
                return Err(format!(
                    "source path `{trimmed}` is not a regular file at git revision `{revision}`"
                ));
            }
            WorkspacePathKind::Indeterminate => {
                return Err(format!(
                    "source path `{trimmed}` is unavailable at git revision `{revision}` (a gitlink or opaque entry)"
                ));
            }
            WorkspacePathKind::Absent => {}
        }

        if contains_glob_syntax(trimmed) {
            let pattern = normalize_historical_pattern(trimmed, root)?;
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

        // The working tree is consulted only to explain the miss, through a
        // contained root; a refusal or any error means no hint.
        let in_working_tree = brokk_bifrost_core::contained_read::ContainedRoot::open(root)
            .and_then(|contained| contained.metadata(&rel))
            .is_ok_and(|metadata| metadata.is_file() || metadata.is_dir());
        let hint = if in_working_tree {
            " (path exists in the working tree but not at this revision)"
        } else {
            ""
        };
        return Err(format!(
            "source path does not exist at git revision `{revision}`: {trimmed}{hint}"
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

fn normalize_source_pattern(raw: &str, root: &Path) -> Result<String, String> {
    crate::mcp_common::admit_windows_path(raw, root)?;
    if looks_like_absolute_path(raw) {
        normalize_relative_path(&normalize_absolute_source_string(raw, root)?)
            .map(|path| path_to_source_string(&path))
    } else {
        normalize_relative_path(raw).map(|path| path_to_source_string(&path))
    }
}

/// A source coordinate under the approved workspace spelling, normalized
/// lexically: the pinned tree, never the live filesystem, decides what a
/// historical path is.
fn normalize_historical_source_path(raw: &str, root: &Path) -> Result<PathBuf, String> {
    if looks_like_absolute_path(raw) {
        let raw_norm = raw.replace('\\', "/");
        let root_norm = root.display().to_string().replace('\\', "/");
        let relative = crate::mcp_common::strip_workspace_root(&raw_norm, &root_norm)
            .ok_or_else(|| crate::mcp_common::absolute_path_outside_workspace_error(raw, root))?;
        return normalize_relative_path(relative);
    }
    normalize_relative_path(raw)
}

/// The glob form of [`normalize_historical_source_path`], with the same
/// lexical-only rule for absolute patterns.
fn normalize_historical_pattern(raw: &str, root: &Path) -> Result<String, String> {
    if looks_like_absolute_path(raw) {
        let raw_norm = raw.replace('\\', "/");
        let root_norm = root.display().to_string().replace('\\', "/");
        let relative = crate::mcp_common::strip_workspace_root(&raw_norm, &root_norm)
            .ok_or_else(|| crate::mcp_common::absolute_path_outside_workspace_error(raw, root))?;
        return normalize_relative_path(relative).map(|path| path_to_source_string(&path));
    }
    normalize_relative_path(raw).map(|path| path_to_source_string(&path))
}

// Live explicit sources use the same lexical admission as the contained reader.
// Immutable revision and resident file sets keep their own membership authority.
fn normalize_live_literal_source_path(raw: &str, root: &Path) -> Result<PathBuf, String> {
    // Refuse reserved components before normalization probes the filesystem.
    #[cfg(windows)]
    refuse_live_reserved_source(raw, root)?;
    let relative = normalize_literal_source_path(raw, root)?;
    #[cfg(windows)]
    if Path::new(raw).is_absolute() {
        brokk_bifrost_core::contained_read::refuse_windows_reserved_path(&relative)
            .map_err(|error| error.to_string())?;
    }
    Ok(relative)
}

/// Refuse reserved components in a live source before filesystem access,
/// checking an unrelatable coordinate whole.
#[cfg(windows)]
fn refuse_live_reserved_source(raw: &str, root: &Path) -> Result<(), String> {
    // Verbatim paths treat `/` as a literal, but live admission treats it as a
    // separator. Check the spelling downstream will use; casing and `..` stay.
    let normalized;
    let path = Path::new(raw);
    let checked = if raw.contains('/')
        && matches!(
            path.components().next(),
            Some(Component::Prefix(prefix)) if prefix.kind().is_verbatim()
        ) {
        normalized = raw.replace('/', "\\");
        Path::new(&normalized)
    } else {
        path
    };
    let coordinate = if let Some(Component::Prefix(prefix)) = checked.components().next()
        && let std::path::Prefix::DeviceNS(name) = prefix.kind()
        && brokk_bifrost_core::contained_read::windows_reserved_component(name)
    {
        Path::new(name)
    } else {
        strip_lexical_windows_root(checked, root).unwrap_or(checked)
    };
    brokk_bifrost_core::contained_read::refuse_windows_reserved_path(coordinate)
        .map_err(|error| format!("source path `{raw}` was refused: {error}"))
}

/// The components of `path` below `root`, matching root coordinates.
/// Verbatim drive and UNC prefixes denote the same root as their ordinary form.
#[cfg(windows)]
fn strip_lexical_windows_root<'a>(path: &'a Path, root: &Path) -> Option<&'a Path> {
    let mut path_components = path.components();
    let mut root_components = root.components();
    let (Some(Component::Prefix(path_prefix)), Some(Component::Prefix(root_prefix))) =
        (path_components.next(), root_components.next())
    else {
        return None;
    };
    if ordinary_prefix(path_prefix.kind()) != ordinary_prefix(root_prefix.kind()) {
        return None;
    }
    for root_component in root_components {
        if path_components.next()?.as_os_str() != root_component.as_os_str() {
            return None;
        }
    }
    Some(path_components.as_path())
}

#[cfg(windows)]
fn ordinary_prefix<'a>(prefix: std::path::Prefix<'a>) -> std::path::Prefix<'a> {
    use std::path::Prefix;
    match prefix {
        Prefix::VerbatimDisk(drive) => Prefix::Disk(drive),
        Prefix::VerbatimUNC(server, share) => Prefix::UNC(server, share),
        prefix => prefix,
    }
}

fn normalize_literal_source_path(raw: &str, root: &Path) -> Result<PathBuf, String> {
    crate::mcp_common::admit_windows_path(raw, root)?;
    crate::mcp_common::before_path_probe();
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
mod selection_tests;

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
        assert_eq!(
            projected.kind(),
            crate::analyzer::SourceIngestionKind::Projected
        );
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
                .files()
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

    #[test]
    #[hardwon(
        "09c2303fb80f: scoped revisions admitted projected binary source but could not read it"
    )]
    fn historical_scope_serves_projected_source_with_its_blob_identity() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = git2::Repository::init(&root).unwrap();
        let packed = b"<?php function from_packed() { $x = 'a\0\xffb'; }\n";
        let valid = b"<?php function from_nul() { $x = 'a\0b'; }\n";
        let exact = b"<?php function exact() { return 1; }\n";
        for (name, bytes) in [
            ("packed.php", packed.as_slice()),
            ("valid.php", valid.as_slice()),
            ("exact.php", exact.as_slice()),
        ] {
            std::fs::write(root.join(name), bytes).unwrap();
        }
        let projected = ingest_source_bytes(Path::new("packed.php"), packed).unwrap();
        assert_eq!(projected.kind(), SourceIngestionKind::Projected);
        let projected_text = projected.into_string();
        let projected_oid =
            git2::Oid::hash_object(git2::ObjectType::Blob, projected_text.as_bytes()).unwrap();
        assert_ne!(
            projected_oid,
            git2::Oid::hash_object(git2::ObjectType::Blob, packed).unwrap()
        );
        let mut index = repo.index().unwrap();
        index
            .add_all(["*"].iter(), git2::IndexAddOption::DEFAULT, None)
            .unwrap();
        index.write().unwrap();
        let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
        let signature = git2::Signature::now("Test", "test@example.com").unwrap();
        let revision = repo
            .commit(Some("HEAD"), &signature, &signature, "sources", &tree, &[])
            .unwrap()
            .to_string();
        let scoped = create_scoped_service(
            root.clone(),
            &["packed.php".into(), "valid.php".into(), "exact.php".into()],
            Some(&revision),
        )
        .unwrap();
        let snapshot = scoped.analyzer_snapshot().unwrap();
        crate::searchtools_service::prepare_rust_resolution_for_test(&snapshot);
        let analyzer = snapshot.analyzer();
        let project = analyzer.project();
        let packed_file = ProjectFile::new(root.clone(), "packed.php");
        let exact_file = ProjectFile::new(root.clone(), "exact.php");
        assert!(project.all_files().unwrap().contains(&packed_file));
        assert_eq!(project.read_source(&packed_file).unwrap(), projected_text);
        assert_eq!(
            project.read_disk_bytes(&packed_file).unwrap(),
            projected_text.as_bytes()
        );
        assert_eq!(
            project.read_source_snapshot(&packed_file).unwrap().oid(),
            projected_oid
        );
        assert_eq!(analyzer.indexed_blob_oid(&packed_file), Some(projected_oid));
        assert_eq!(
            analyzer.indexed_blob_oid(&exact_file),
            Some(git2::Oid::hash_object(git2::ObjectType::Blob, exact).unwrap())
        );
        let names: BTreeSet<_> = analyzer
            .get_all_declarations()
            .into_iter()
            .map(|unit| unit.short_name().to_owned())
            .collect();
        assert!(names.contains("from_packed"), "{names:?}");
        assert!(names.contains("exact"), "{names:?}");
    }

    #[test]
    fn historical_explicit_sources_override_bifrostignore() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = git2::Repository::init(&root).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join(".bifrostignore"), "src/hidden.rs\n").unwrap();
        std::fs::write(
            root.join("src/hidden.rs"),
            "pub fn explicitly_selected() {}\n",
        )
        .unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new(".bifrostignore")).unwrap();
        index.add_path(Path::new("src/hidden.rs")).unwrap();
        index.write().unwrap();
        let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
        let signature = git2::Signature::now("Test", "test@example.com").unwrap();
        let revision = repo
            .commit(Some("HEAD"), &signature, &signature, "sources", &tree, &[])
            .unwrap()
            .to_string();
        let scoped = create_scoped_service(
            root.clone(),
            &[".bifrostignore".into(), "src/hidden.rs".into()],
            Some(&revision),
        )
        .unwrap();
        let snapshot = scoped.analyzer_snapshot().unwrap();
        crate::searchtools_service::prepare_rust_resolution_for_test(&snapshot);
        let analyzer = snapshot.analyzer();
        let file = ProjectFile::new(root.clone(), "src/hidden.rs");
        let project = analyzer.project();
        assert!(
            project
                .analyzable_files(Language::Rust)
                .unwrap()
                .contains(&file)
        );
        assert!(!project.is_bifrostignored(file.rel_path()).unwrap());
        let names: BTreeSet<_> = analyzer
            .get_all_declarations()
            .into_iter()
            .map(|unit| unit.short_name().to_owned())
            .collect();
        assert!(names.contains("explicitly_selected"), "{names:?}");
        let whole = RevisionImageProject::from_tree(
            Arc::new(RevisionObjectDatabase::new(&repo, &[])),
            tree.id().into(),
            root,
            TreeScope::Whole,
            HostExternalContext::default(),
            Vec::new(),
            None,
        )
        .unwrap();
        assert!(whole.is_bifrostignored(file.rel_path()).unwrap());
        assert!(
            !whole
                .analyzable_files(Language::Rust)
                .unwrap()
                .contains(&file)
        );
    }

    #[test]
    fn scoped_revision_project_reads_pinned_bytes_over_warm_live_store() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = git2::Repository::init(&root).unwrap();
        let sig = git2::Signature::now("Test", "test@example.com").unwrap();
        let commit_all = |message: &str| -> String {
            let mut index = repo.index().unwrap();
            index
                .add_all(["*"].iter(), git2::IndexAddOption::DEFAULT, None)
                .unwrap();
            index.write().unwrap();
            let tree_id = index.write_tree().unwrap();
            let tree = repo.find_tree(tree_id).unwrap();
            let parents: Vec<git2::Commit<'_>> = repo
                .head()
                .ok()
                .and_then(|head| head.peel_to_commit().ok())
                .into_iter()
                .collect();
            let parent_refs: Vec<&git2::Commit<'_>> = parents.iter().collect();
            repo.commit(Some("HEAD"), &sig, &sig, message, &tree, &parent_refs)
                .unwrap()
                .to_string()
        };

        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub fn from_history() {}\n").unwrap();
        let first_rev = commit_all("first");

        std::fs::write(root.join("src/lib.rs"), "pub fn from_live() {}\n").unwrap();
        let _second_rev = commit_all("second");

        // Warm the persistent store with the live working tree first.
        let live_service = SearchToolsService::new_one_shot(root.clone()).unwrap();
        let live_snapshot = live_service.analyzer_snapshot().unwrap();
        crate::searchtools_service::prepare_rust_resolution_for_test(&live_snapshot);
        let live_names: BTreeSet<String> = live_snapshot
            .analyzer()
            .get_all_declarations()
            .into_iter()
            .map(|unit| unit.short_name().to_owned())
            .collect();
        assert!(live_names.contains("from_live"), "{live_names:?}");
        drop(live_snapshot);
        drop(live_service);

        // Remove the live file after warming the store. The pinned session
        // must derive both bytes and identity from the first revision.
        std::fs::remove_file(root.join("src/lib.rs")).unwrap();
        let scoped =
            create_scoped_service(root.clone(), &["src/lib.rs".to_string()], Some(&first_rev))
                .unwrap();
        let snapshot = scoped.analyzer_snapshot().unwrap();
        crate::searchtools_service::prepare_rust_resolution_for_test(&snapshot);
        let project = snapshot.analyzer().project();
        let file = ProjectFile::new(&root, "src/lib.rs");
        assert_eq!(
            project.read_source(&file).unwrap(),
            "pub fn from_history() {}\n"
        );
        assert_eq!(
            snapshot.analyzer().indexed_blob_oid(&file),
            Some(
                git2::Oid::hash_object(git2::ObjectType::Blob, b"pub fn from_history() {}\n")
                    .unwrap()
            )
        );
        let hist_names: BTreeSet<String> = snapshot
            .analyzer()
            .get_all_declarations()
            .into_iter()
            .map(|unit| unit.short_name().to_owned())
            .collect();
        assert!(
            hist_names.contains("from_history") && !hist_names.contains("from_live"),
            "historical scoped analyzer must index committed bytes, got {hist_names:?}"
        );
    }

    #[test]
    fn cli_tool_service_bounds_oversized_selected_source_reads_with_overlays() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/small.rs"), "pub fn on_disk() {}\n").unwrap();
        // A valid NUL-free source file larger than the 1 MiB NUL-payload proof
        // limit (MAX_SOURCE_BYTES) must still be preserved and indexed.
        let mut large_valid = String::with_capacity(MAX_SOURCE_BYTES + 65_536);
        while large_valid.len() <= MAX_SOURCE_BYTES + 16_384 {
            large_valid.push_str("// padding line to exceed one megabyte cleanly\n");
        }
        large_valid.push_str("pub fn from_large_valid() {}\n");
        std::fs::write(root.join("src/large_valid.rs"), &large_valid).unwrap();
        let huge = std::fs::File::create(root.join("src/huge.rs")).unwrap();
        huge.set_len((MAX_CLI_OVERLAY_CAPTURE_BYTES + 4096) as u64)
            .unwrap();

        let service = create_cli_tool_service(
            root.clone(),
            "search_symbols",
            &serde_json::json!({}),
            &[
                "src/small.rs".to_string(),
                "src/large_valid.rs".to_string(),
                "src/huge.rs".to_string(),
            ],
            vec![GitHistoryOverlay {
                rel_path: PathBuf::from("src/small.rs"),
                content: "pub fn from_overlay() {}\n".to_string(),
            }],
        )
        .expect("oversized selected source must be omitted rather than exhausting memory");
        let snapshot = service.analyzer_snapshot().unwrap();
        crate::searchtools_service::prepare_rust_resolution_for_test(&snapshot);
        let names: BTreeSet<String> = snapshot
            .analyzer()
            .get_all_declarations()
            .into_iter()
            .map(|unit| unit.short_name().to_owned())
            .collect();
        assert!(names.contains("from_overlay"), "{names:?}");
        assert!(
            names.contains("from_large_valid"),
            "valid >1 MiB source must stay indexed: {names:?}"
        );
        assert!(!names.contains("on_disk"), "{names:?}");

        let listing = snapshot
            .analyzer()
            .project()
            .all_files_with_omissions()
            .unwrap();
        let (files, omissions) = (listing.files(), listing.omissions());
        assert!(
            files
                .iter()
                .all(|file| file.rel_path() != Path::new("src/huge.rs")),
            "oversized file must not be admitted as a live source: {files:?}"
        );
        assert!(
            omissions
                .iter()
                .any(|omission| omission.path == Path::new("src/huge.rs")
                    && omission.reason == WorkspaceFileOmissionReason::NotSupplied),
            "oversized file must be recorded as a listing omission: {omissions:?}"
        );
    }

    #[test]
    fn cli_tool_service_refuses_history_overlay_over_live_directory() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("src/pkg")).unwrap();
        std::fs::write(root.join("src/pkg/mod.rs"), "pub fn live_child() {}\n").unwrap();

        let err = match create_cli_tool_service(
            root.clone(),
            "search_symbols",
            &serde_json::json!({}),
            &[],
            vec![GitHistoryOverlay {
                rel_path: PathBuf::from("src/pkg"),
                content: "pub fn old_file() {}\n".to_string(),
            }],
        ) {
            Ok(_) => panic!("history overlay over a live directory must be refused"),
            Err(err) => err,
        };
        assert!(
            err.contains("directory"),
            "expected directory refusal error, got: {err}"
        );

        let scoped_err = match create_cli_tool_service(
            root,
            "search_symbols",
            &serde_json::json!({}),
            &["src/pkg/mod.rs".to_string()],
            vec![GitHistoryOverlay {
                rel_path: PathBuf::from("src/pkg"),
                content: "pub fn old_file() {}\n".to_string(),
            }],
        ) {
            Ok(_) => panic!("scoped history overlay colliding with directory must be refused"),
            Err(err) => err,
        };
        assert!(
            scoped_err.contains("conflicts with selected source"),
            "expected path conflict refusal error, got: {scoped_err}"
        );
    }
}
