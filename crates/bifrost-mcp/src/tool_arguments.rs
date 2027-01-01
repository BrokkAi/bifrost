use crate::analyzer::Language;
use crate::git_file::parse_rev_path;
use crate::git_file::{PinnedRevisionTree, RevisionPathDecision, resolve_git_file_path};
use crate::mcp_common::contains_glob_syntax;
use crate::workspace_document::has_portable_windows_path_prefix;
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;

pub(crate) fn host_workspace_root(project: &dyn crate::Project) -> Option<&Path> {
    match project.host_external_context() {
        Some(context) => context.host_root.as_deref(),
        None => Some(project.root()),
    }
}

pub(crate) fn normalize_query_arguments_for_project(
    mut arguments: Value,
    project: &dyn crate::Project,
) -> Result<Value, String> {
    let Some(host) = project.host_external_context() else {
        return normalize_tool_arguments("query_code", arguments, project.root());
    };
    let root = host.host_root.as_deref().unwrap_or_else(|| project.root());
    normalize_query_path_scopes_with(&mut arguments, |raw| {
        crate::mcp_common::admit_windows_path(raw.trim(), root)?;
        if looks_like_absolute_path(raw.trim()) {
            normalize_absolute_path_lexically(raw.trim(), root).map(Some)
        } else {
            Ok(None)
        }
    })?;
    normalize_workspace_file_field_lexically(&mut arguments, "query_file", root)?;
    Ok(arguments)
}

#[derive(Debug, Clone)]
pub struct GitHistoryOverlay {
    pub rel_path: PathBuf,
    pub content: String,
}

#[derive(Clone, Copy)]
enum ToolPathArgument {
    /// Exact indexed workspace keys. Relative paths are literal, including rev:path.
    IndexedPathArray(&'static str),
    StringArray(&'static str),
    /// Complexity selectors accept directories, including the workspace root.
    ComplexityArray(&'static str),
    ObjectArrayString(&'static str, &'static str),
    OptionalString(&'static str),
    GetFileContents,
    QueryCodeScopes,
    WorkspaceFile(&'static str),
    /// The `lsp` tool: validate the whole request, then require `filePath`
    /// to name an existing file, with the built-in tool's error texts.
    LspRequest,
}

fn tool_path_arguments(tool_name: &str) -> &'static [ToolPathArgument] {
    use ToolPathArgument::{
        ComplexityArray, GetFileContents, LspRequest, ObjectArrayString, OptionalString,
        QueryCodeScopes, StringArray, WorkspaceFile,
    };

    const GET_SUMMARIES: &[ToolPathArgument] = &[StringArray("targets")];
    const LIST_SYMBOLS: &[ToolPathArgument] = &[StringArray("file_patterns")];
    const SCAN_USAGES_BY_REFERENCE: &[ToolPathArgument] = &[StringArray("paths")];
    const SCAN_USAGES_BY_LOCATION: &[ToolPathArgument] =
        &[StringArray("paths"), ObjectArrayString("targets", "path")];
    const USAGE_GRAPH: &[ToolPathArgument] = &[StringArray("paths")];
    const MOST_RELEVANT_FILES: &[ToolPathArgument] = &[StringArray("seed_file_paths")];
    const RENAME_SYMBOL: &[ToolPathArgument] = &[OptionalString("path")];
    const GET_FILE_CONTENTS: &[ToolPathArgument] = &[GetFileContents];
    const QUERY_CODE: &[ToolPathArgument] = &[QueryCodeScopes, WorkspaceFile("query_file")];
    const SEARCH_FILE_CONTENTS: &[ToolPathArgument] = &[OptionalString("file_path")];
    const COMPLEXITY_FILES: &[ToolPathArgument] = &[StringArray("file_paths")];
    const SCOPED_COMPLEXITY: &[ToolPathArgument] = &[ComplexityArray("file_paths")];
    const LSP: &[ToolPathArgument] = &[LspRequest];

    match tool_name {
        "get_summaries" => GET_SUMMARIES,
        "list_symbols" => LIST_SYMBOLS,
        "scan_usages_by_reference" => SCAN_USAGES_BY_REFERENCE,
        "scan_usages_by_location" => SCAN_USAGES_BY_LOCATION,
        "file_graph" => &[ToolPathArgument::IndexedPathArray("paths")],
        // `usage_graph` takes the same `paths` selector as the scan tools, so
        // it accepts the same absolute spellings inside the workspace (#3092).
        "usage_graph" => USAGE_GRAPH,
        "most_relevant_files" => MOST_RELEVANT_FILES,
        "rename_symbol" => RENAME_SYMBOL,
        "get_file_contents" => GET_FILE_CONTENTS,
        "query_code" => QUERY_CODE,
        "search_file_contents" => SEARCH_FILE_CONTENTS,
        "lsp" => LSP,
        "list_function_sources" => SCAN_USAGES_BY_REFERENCE,
        "compute_cyclomatic_complexity" | "compute_cognitive_complexity" => SCOPED_COMPLEXITY,
        "report_comment_density_for_files"
        | "report_exception_handling_smells"
        | "report_test_assertion_smells"
        | "report_structural_clone_smells"
        | "report_long_method_and_god_object_smells"
        | "report_dead_code_and_unused_abstraction_smells" => COMPLEXITY_FILES,
        _ => &[],
    }
}

pub fn normalize_tool_arguments(
    tool_name: &str,
    mut arguments: Value,
    workspace_root: &Path,
) -> Result<Value, String> {
    for path_argument in tool_path_arguments(tool_name) {
        match *path_argument {
            ToolPathArgument::IndexedPathArray(field) => {
                normalize_string_array_field_with(&mut arguments, field, normalize_indexed_path)?
            }
            ToolPathArgument::StringArray(field) => {
                normalize_string_array_field(&mut arguments, field, workspace_root)?
            }
            ToolPathArgument::ComplexityArray(field) => {
                normalize_complexity_array_field(&mut arguments, field, workspace_root)?
            }
            ToolPathArgument::ObjectArrayString(array_field, string_field) => {
                normalize_object_array_string_field(
                    &mut arguments,
                    array_field,
                    string_field,
                    workspace_root,
                )?
            }
            ToolPathArgument::OptionalString(field) => {
                normalize_optional_string_field(&mut arguments, field, workspace_root)?
            }
            ToolPathArgument::GetFileContents => {
                normalize_get_file_contents_paths(&mut arguments, workspace_root)?
            }
            ToolPathArgument::QueryCodeScopes => {
                normalize_query_path_scopes(&mut arguments, workspace_root)?
            }
            ToolPathArgument::WorkspaceFile(field) => {
                normalize_workspace_file_field(&mut arguments, field, workspace_root)?
            }
            ToolPathArgument::LspRequest => normalize_lsp_request(&mut arguments, workspace_root)?,
        }
    }
    Ok(arguments)
}

fn normalize_lsp_request(arguments: &mut Value, workspace_root: &Path) -> Result<(), String> {
    crate::mcp_lsp::validate_arguments(arguments)?;
    // This is host admission: absolute checkout paths become workspace-relative
    // paths here, before a project snapshot is available.
    normalize_optional_string_field(arguments, "filePath", workspace_root)?;
    let raw = arguments
        .get("filePath")
        .and_then(Value::as_str)
        .expect("a validated lsp request has a string filePath")
        .to_owned();
    let relative = normalize_relative_slash_path(&slash_string(raw.trim()))
        .map_err(|_| format!("File does not exist: {raw}"))?;
    match std::fs::metadata(workspace_root.join(&relative)) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Err(format!("Path is not a file: {raw}")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!("File does not exist: {raw}"));
        }
        Err(error) => return Err(format!("Cannot access file: {raw}. {error}")),
    }
    arguments["filePath"] = Value::String(relative);
    Ok(())
}

/// The workspace files a location request names, after
/// [`normalize_tool_arguments`]. A request must observe the current content of
/// every file it names, so the service brings exactly these up to date before
/// answering when the watcher has not delivered their change yet.
pub fn tool_named_files(tool_name: &str, arguments: &Value) -> Vec<String> {
    let object_array_paths = |array_field: &str| {
        arguments
            .get(array_field)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|item| item.get("path").and_then(Value::as_str))
            .map(|path| path.trim().to_owned())
            .collect::<Vec<_>>()
    };
    match tool_name {
        "get_definitions_by_location" => object_array_paths("references"),
        "scan_usages_by_location" => object_array_paths("targets"),
        "rename_symbol" => arguments
            .get("path")
            .and_then(Value::as_str)
            .map(|path| vec![path.trim().to_owned()])
            .unwrap_or_default(),
        "lsp" => arguments
            .get("filePath")
            .and_then(Value::as_str)
            .map(|path| vec![path.trim().to_owned()])
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

pub fn normalize_tool_arguments_for_cli(
    tool_name: &str,
    mut arguments: Value,
    workspace_root: &Path,
) -> Result<(Value, Vec<GitHistoryOverlay>), String> {
    let mut overlays = GitHistoryOverlays::default();
    for path_argument in tool_path_arguments(tool_name) {
        match *path_argument {
            ToolPathArgument::StringArray(field) => normalize_cli_string_array_field(
                &mut arguments,
                field,
                workspace_root,
                &mut overlays,
            )?,
            ToolPathArgument::ObjectArrayString(array_field, string_field) => {
                normalize_cli_object_array_string_field(
                    &mut arguments,
                    array_field,
                    string_field,
                    workspace_root,
                    &mut overlays,
                )?
            }
            ToolPathArgument::OptionalString(field) => normalize_cli_optional_string_field(
                &mut arguments,
                field,
                workspace_root,
                &mut overlays,
            )?,
            ToolPathArgument::ComplexityArray(field) => normalize_cli_complexity_array_field(
                &mut arguments,
                field,
                workspace_root,
                &mut overlays,
            )?,
            ToolPathArgument::QueryCodeScopes => normalize_cli_string_array_field(
                &mut arguments,
                "where",
                workspace_root,
                &mut overlays,
            )?,
            // `lsp` has no revision paths or overlays; the shared pass below
            // validates the request and normalizes `filePath` as the MCP path does.
            ToolPathArgument::IndexedPathArray(_)
            | ToolPathArgument::GetFileContents
            | ToolPathArgument::WorkspaceFile(_)
            | ToolPathArgument::LspRequest => {}
        }
    }
    match tool_name {
        "get_symbol_sources" => normalize_cli_symbol_source_field(
            &mut arguments,
            "symbols",
            workspace_root,
            &mut overlays,
        )?,
        "get_declarations_by_location" | "get_definitions_by_location" | "get_type_by_location" => {
            normalize_cli_object_array_string_field(
                &mut arguments,
                "references",
                "path",
                workspace_root,
                &mut overlays,
            )?
        }
        _ => {}
    }

    let arguments = normalize_tool_arguments(tool_name, arguments, workspace_root)?;
    Ok((arguments, overlays.into_vec()))
}

fn normalize_get_file_contents_paths(
    arguments: &mut Value,
    workspace_root: &Path,
) -> Result<(), String> {
    let Some(array) = arguments
        .get_mut("file_paths")
        .and_then(Value::as_array_mut)
    else {
        return Ok(());
    };

    for item in array {
        let Some(raw) = item.as_str() else {
            continue;
        };
        if let Some(normalized) = normalize_get_file_contents_path(raw, workspace_root)? {
            *item = Value::String(normalized);
        }
    }
    Ok(())
}

fn normalize_get_file_contents_path(
    raw: &str,
    workspace_root: &Path,
) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    let Some((rev, path)) = parse_rev_path(trimmed) else {
        return normalize_mcp_path_argument(raw, workspace_root);
    };

    let normalized_path = normalize_rev_path_part(path, workspace_root)?;
    Ok(Some(format!("{rev}:{normalized_path}")))
}

fn normalize_rev_path_part(path: &str, workspace_root: &Path) -> Result<String, String> {
    let trimmed = path.trim();
    crate::mcp_common::admit_windows_path(trimmed, workspace_root)?;
    if looks_like_absolute_path(trimmed) {
        match normalize_mcp_path_argument(trimmed, workspace_root) {
            Ok(Some(normalized)) => return Ok(normalized),
            Ok(None) => {}
            Err(_) => return Ok(slash_string(trimmed)),
        }
    }

    if let Some(rest) = trimmed.strip_prefix("~/") {
        return Ok(format!("~/{rest}"));
    }

    normalize_relative_path_preserving_escape(trimmed)
}

#[derive(Default)]
struct GitHistoryOverlays {
    by_rel_path: HashMap<PathBuf, (String, String)>,
    /// The pinned tree of each revision this normalization admitted, opened
    /// once from the approved workspace repository and shared by every probe
    /// and read of that revision.
    pinned: HashMap<String, Rc<PinnedRevisionTree>>,
}

impl GitHistoryOverlays {
    /// The pinned tree of `rev`, opened once and shared by every probe and
    /// read of this normalization, so a concurrent ref move between probe and
    /// read cannot change the bytes or bypass admission.
    fn pinned_tree(
        &mut self,
        workspace_root: &Path,
        rev: &str,
    ) -> Result<Rc<PinnedRevisionTree>, String> {
        if let Some(tree) = self.pinned.get(rev) {
            return Ok(Rc::clone(tree));
        }
        let tree = Rc::new(
            PinnedRevisionTree::open(workspace_root, rev)
                .map_err(|err| format!("failed to pin git revision `{rev}`: {err}"))?,
        );
        self.pinned.insert(rev.to_string(), Rc::clone(&tree));
        Ok(tree)
    }

    fn add(
        &mut self,
        raw: &str,
        rev: &str,
        rel_path: PathBuf,
        workspace_root: &Path,
    ) -> Result<(), String> {
        if let Some((existing_rev, _)) = self.by_rel_path.get(&rel_path) {
            if existing_rev == rev {
                return Ok(());
            }
            return Err(format!(
                "cannot use multiple git revisions for `{}` in one --tool analyzer workspace: `{existing_rev}` and `{rev}`",
                path_to_slash_string(&rel_path)
            ));
        }
        let tree = self.pinned_tree(workspace_root, rev)?;
        let oid = match tree.lookup(&rel_path) {
            Ok(RevisionPathDecision::File { oid, .. }) => oid,
            Ok(RevisionPathDecision::Absent) => {
                return Err(format!(
                    "path `{}` is absent at git revision `{rev}`",
                    path_to_slash_string(&rel_path)
                ));
            }
            Ok(RevisionPathDecision::Refused) => {
                return Err(format!(
                    "git history path `{raw}` is a symbolic link at `{rev}`; it was refused"
                ));
            }
            Ok(RevisionPathDecision::Other) => {
                return Err(format!(
                    "git history path `{raw}` is not a regular file at `{rev}`"
                ));
            }
            Ok(RevisionPathDecision::Directory) => {
                return Err(format!(
                    "git history path `{raw}` is a directory at `{rev}`"
                ));
            }
            Ok(RevisionPathDecision::Indeterminate) => {
                return Err(format!(
                    "git history path `{raw}` is unavailable at `{rev}` (a gitlink or opaque entry)"
                ));
            }
            Err(error) => {
                return Err(format!(
                    "unable to inspect git history path `{raw}` at `{rev}`: {error}"
                ));
            }
        };
        let bytes = tree
            .read_blob(&rel_path, oid)
            .map_err(|err| format!("failed to read git history path `{raw}`: {err}"))?;
        if looks_binary(&bytes) {
            return Err(format!(
                "path `{}` at git revision `{rev}` is binary and cannot be returned as text",
                path_to_slash_string(&rel_path)
            ));
        }
        // Non-UTF8 text (legacy encodings like Windows-1252/GBK) passes the
        // binary check above; convert lossily so pinned-revision reads
        // tolerate the same files a live session does.
        let content = String::from_utf8_lossy(&bytes).into_owned();
        self.by_rel_path
            .insert(rel_path, (rev.to_string(), content));
        Ok(())
    }

    fn into_vec(self) -> Vec<GitHistoryOverlay> {
        self.by_rel_path
            .into_iter()
            .map(|(rel_path, (_, content))| GitHistoryOverlay { rel_path, content })
            .collect()
    }
}

/// The same classification libgit2's `git_blob_is_binary` applies: a NUL byte
/// in the first 8000 bytes.
fn looks_binary(bytes: &[u8]) -> bool {
    const BINARY_SNIFF_BYTES: usize = 8000;
    bytes.iter().take(BINARY_SNIFF_BYTES).any(|byte| *byte == 0)
}

fn normalize_cli_string_array_field(
    arguments: &mut Value,
    field: &str,
    workspace_root: &Path,
    overlays: &mut GitHistoryOverlays,
) -> Result<(), String> {
    normalize_string_array_field_with(arguments, field, |raw| {
        normalize_cli_path_argument(raw, workspace_root, overlays)
    })
}

fn normalize_cli_complexity_array_field(
    arguments: &mut Value,
    field: &str,
    workspace_root: &Path,
    overlays: &mut GitHistoryOverlays,
) -> Result<(), String> {
    normalize_string_array_field_with(arguments, field, |raw| {
        if parse_rev_path(raw.trim()).is_some() {
            return normalize_cli_path_argument(raw, workspace_root, overlays);
        }
        normalize_mcp_path_argument(raw, workspace_root).map(workspace_root_as_dot)
    })
}

/// An absolute path that names the workspace root normalizes to the empty
/// relative path, which a selector reads as blank. For a selector that accepts
/// directories the root is `.`. A relative empty string stays empty (it
/// normalizes to `None`) and is still rejected as blank.
fn workspace_root_as_dot(normalized: Option<String>) -> Option<String> {
    normalized.map(|path| {
        if path.is_empty() {
            ".".to_string()
        } else {
            path
        }
    })
}

fn normalize_cli_symbol_source_field(
    arguments: &mut Value,
    field: &str,
    workspace_root: &Path,
    overlays: &mut GitHistoryOverlays,
) -> Result<(), String> {
    normalize_string_array_field_with(arguments, field, |raw| {
        normalize_cli_symbol_source_argument(raw, workspace_root, overlays)
    })
}

fn normalize_cli_symbol_source_argument(
    raw: &str,
    workspace_root: &Path,
    overlays: &mut GitHistoryOverlays,
) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    crate::mcp_common::admit_windows_path(trimmed, workspace_root)?;
    if let Some((_, path)) = parse_rev_path(trimmed) {
        crate::mcp_common::admit_windows_path(path, workspace_root)?;
    }
    if let Some((rev, path)) = parse_rev_path(trimmed)
        && !is_analyzable_source_path(rev)
    {
        let (history_path, selector) =
            split_git_history_source_selector(rev, path, workspace_root, overlays)?;
        if is_analyzable_source_path(history_path) {
            let normalized = normalize_cli_revision_path_argument(
                raw,
                rev,
                history_path,
                workspace_root,
                overlays,
            )?;
            return Ok(Some(match selector {
                Some(selector) => format!("{normalized}#{selector}"),
                None => normalized,
            }));
        }
    }

    if !looks_like_absolute_path(trimmed) {
        return Ok(None);
    }

    // An absolute path inside the active workspace remains a supported file or
    // path-qualified symbol selector. Keep external absolute paths unchanged so
    // get_symbol_sources can return its syntax-specific relative-path recovery
    // guidance instead of failing CLI argument normalization first.
    match normalize_mcp_path_argument(raw, workspace_root) {
        Ok(normalized) => Ok(normalized),
        Err(_) => Ok(None),
    }
}

/// Splits a `REV:path#symbol` remainder into the historical file path and an
/// optional symbol selector. A committed filename can itself contain `#`
/// (e.g. `dir/Foo.VerifyGeneratedCode#01.verified.cs`), so a plain
/// `split_once('#')` can truncate the path mid-filename (#1216). This mirrors
/// the boundary rule that #1131 (commit c1053b7f) established for
/// working-tree `path#symbol` anchors in
/// `split_definition_selector_with_resolver` — prefer the `#`-position whose
/// left side names a real file — but resolves existence against the pinned
/// tree at `rev` (the historical file may not exist in the working tree at
/// all) and, per #1216's prefix-collision requirement, prefers the *longest*
/// resolvable path when more than one candidate exists: the unsplit path
/// (no selector) outranks every split, and among splits the rightmost `#`
/// (longest anchor) is tried before earlier ones.
///
/// A blocked anchor (symlink, nonregular entry, gitlink or opaque path, or an
/// unreadable object) terminates the whole input instead of trying another
/// `#` split or the live filesystem. When no candidate resolves against the
/// pinned tree (unknown revision, non-git workspace, or a path that
/// genuinely does not exist at `rev`), this falls back to the original
/// first-`#` split so behavior for those cases, and for `r#`-raw-identifier
/// selectors, is unchanged.
fn split_git_history_source_selector<'a>(
    rev: &str,
    path: &'a str,
    workspace_root: &Path,
    overlays: &mut GitHistoryOverlays,
) -> Result<(&'a str, Option<&'a str>), String> {
    if !path.contains('#') {
        return Ok((path, None));
    }

    match pinned_historical_anchor(rev, path, workspace_root, overlays) {
        HistoricalAnchor::File => return Ok((path, None)),
        HistoricalAnchor::Blocked(reason) => return Err(reason),
        HistoricalAnchor::NotFile => {}
    }

    for (index, _) in path.match_indices('#').rev() {
        let (anchor, rest) = path.split_at(index);
        let selector = &rest[1..];
        if anchor.is_empty() || selector.is_empty() {
            continue;
        }
        match pinned_historical_anchor(rev, anchor, workspace_root, overlays) {
            HistoricalAnchor::File => return Ok((anchor, Some(selector))),
            HistoricalAnchor::Blocked(reason) => return Err(reason),
            HistoricalAnchor::NotFile => {}
        }
    }

    Ok(match path.split_once('#') {
        Some((path, selector)) if !path.is_empty() && !selector.is_empty() => {
            (path, Some(selector))
        }
        _ => (path, None),
    })
}

/// The pinned admission of one historical anchor candidate.
enum HistoricalAnchor {
    /// A regular file of the pinned tree.
    File,
    /// Absent, a directory, or an unnormalizable coordinate: try the next
    /// candidate.
    NotFile,
    /// Symlink, nonregular, gitlink, opaque or unreadable coordinate: stop,
    /// never try another `#` split or the live filesystem.
    Blocked(String),
}

/// Lexical admission of `anchor` against the pinned tree of `rev`: the same
/// tree the overlay acquisition reads from, so a ref move between this probe
/// and the read cannot decouple them.
fn pinned_historical_anchor(
    rev: &str,
    anchor: &str,
    workspace_root: &Path,
    overlays: &mut GitHistoryOverlays,
) -> HistoricalAnchor {
    let normalized = match normalize_rev_path_part_inside_workspace(anchor, workspace_root) {
        Ok(normalized) => normalized,
        Err(_) => return HistoricalAnchor::NotFile,
    };
    let tree = match overlays.pinned_tree(workspace_root, rev) {
        Ok(tree) => tree,
        Err(error) => return HistoricalAnchor::Blocked(error),
    };
    match tree.lookup(Path::new(&normalized)) {
        Ok(RevisionPathDecision::File { .. }) => HistoricalAnchor::File,
        Ok(RevisionPathDecision::Absent | RevisionPathDecision::Directory) => {
            HistoricalAnchor::NotFile
        }
        Ok(RevisionPathDecision::Refused) => HistoricalAnchor::Blocked(format!(
            "git history anchor `{anchor}` is a symbolic link at `{rev}`; it was refused"
        )),
        Ok(RevisionPathDecision::Other) => HistoricalAnchor::Blocked(format!(
            "git history anchor `{anchor}` is not a regular file at `{rev}`"
        )),
        Ok(RevisionPathDecision::Indeterminate) => HistoricalAnchor::Blocked(format!(
            "git history anchor `{anchor}` is unavailable at `{rev}` (a gitlink or opaque entry)"
        )),
        Err(error) => HistoricalAnchor::Blocked(format!(
            "unable to inspect git history anchor `{anchor}` at `{rev}`: {error}"
        )),
    }
}

fn is_analyzable_source_path(path: &str) -> bool {
    Language::from_path(Path::new(path)) != Language::None
}

fn normalize_cli_optional_string_field(
    arguments: &mut Value,
    field: &str,
    workspace_root: &Path,
    overlays: &mut GitHistoryOverlays,
) -> Result<(), String> {
    normalize_optional_string_field_with(arguments, field, |raw| {
        normalize_cli_path_argument(raw, workspace_root, overlays)
    })
}

fn normalize_optional_string_field_with(
    arguments: &mut Value,
    field: &str,
    mut normalize: impl FnMut(&str) -> Result<Option<String>, String>,
) -> Result<(), String> {
    let Some(value) = arguments.get_mut(field) else {
        return Ok(());
    };
    let Some(raw) = value.as_str() else {
        return Ok(());
    };
    if let Some(normalized) = normalize(raw)? {
        *value = Value::String(normalized);
    }
    Ok(())
}

fn normalize_cli_object_array_string_field(
    arguments: &mut Value,
    array_field: &str,
    string_field: &str,
    workspace_root: &Path,
    overlays: &mut GitHistoryOverlays,
) -> Result<(), String> {
    normalize_object_array_string_field_with(arguments, array_field, string_field, |item, field| {
        normalize_cli_optional_string_field(item, field, workspace_root, overlays)
    })
}

fn normalize_cli_path_argument(
    raw: &str,
    workspace_root: &Path,
    overlays: &mut GitHistoryOverlays,
) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    let Some((rev, path)) = parse_rev_path(trimmed) else {
        return normalize_mcp_path_argument(raw, workspace_root);
    };

    normalize_cli_revision_path_argument(raw, rev, path, workspace_root, overlays).map(Some)
}

fn normalize_cli_revision_path_argument(
    raw: &str,
    rev: &str,
    path: &str,
    workspace_root: &Path,
    overlays: &mut GitHistoryOverlays,
) -> Result<String, String> {
    let normalized_path = normalize_rev_path_part_inside_workspace(path, workspace_root)?;
    let rel_path = PathBuf::from(&normalized_path);
    overlays.add(raw, rev, rel_path, workspace_root)?;
    Ok(normalized_path)
}

fn normalize_rev_path_part_inside_workspace(
    path: &str,
    workspace_root: &Path,
) -> Result<String, String> {
    let trimmed = path.trim();
    crate::mcp_common::admit_windows_path(trimmed, workspace_root)?;
    if looks_like_absolute_path(trimmed) {
        // Lexical coordinate under the approved workspace spelling: blocked
        // inputs terminate in the pinned admission, before any live leaf
        // canonicalization could run.
        return normalize_absolute_path_lexically(trimmed, workspace_root);
    }

    if trimmed.starts_with("~/") {
        let abs_path = resolve_git_file_path(trimmed, workspace_root);
        return normalize_absolute_path_lexically(&abs_path.display().to_string(), workspace_root);
    }

    normalize_relative_path_preserving_escape(trimmed)
}

fn normalize_string_array_field(
    arguments: &mut Value,
    field: &str,
    workspace_root: &Path,
) -> Result<(), String> {
    normalize_string_array_field_with(arguments, field, |raw| {
        normalize_mcp_path_argument(raw, workspace_root)
    })
}

fn normalize_complexity_array_field(
    arguments: &mut Value,
    field: &str,
    workspace_root: &Path,
) -> Result<(), String> {
    normalize_string_array_field_with(arguments, field, |raw| {
        normalize_mcp_path_argument(raw, workspace_root).map(workspace_root_as_dot)
    })
}

fn normalize_query_path_scopes(arguments: &mut Value, workspace_root: &Path) -> Result<(), String> {
    normalize_query_path_scopes_with(arguments, |raw| {
        normalize_mcp_path_argument(raw, workspace_root)
    })
}

fn normalize_query_path_scopes_with(
    arguments: &mut Value,
    mut normalize: impl FnMut(&str) -> Result<Option<String>, String>,
) -> Result<(), String> {
    let mut plans = vec![arguments];
    while let Some(plan) = plans.pop() {
        if let Some(scope) = plan.get_mut("where").and_then(Value::as_array_mut) {
            for entry in scope {
                let mut globs = match entry {
                    Value::Array(group) => group.iter_mut(),
                    value => std::slice::from_mut(value).iter_mut(),
                };
                for glob in &mut globs {
                    if let Some(raw) = glob.as_str()
                        && let Some(normalized) = normalize(raw)?
                    {
                        *glob = Value::String(normalized);
                    }
                }
            }
        }
        if let Some(object) = plan.as_object_mut() {
            for (field, value) in object {
                match (field.as_str(), value) {
                    ("union" | "intersect" | "except", Value::Array(branches)) => {
                        plans.extend(branches);
                    }
                    ("join", Value::Object(inputs)) => {
                        plans.extend(inputs.iter_mut().filter_map(|(name, child)| {
                            matches!(name.as_str(), "left" | "right").then_some(child)
                        }));
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

fn normalize_string_array_field_with(
    arguments: &mut Value,
    field: &str,
    mut normalize: impl FnMut(&str) -> Result<Option<String>, String>,
) -> Result<(), String> {
    let Some(array) = arguments.get_mut(field).and_then(Value::as_array_mut) else {
        return Ok(());
    };

    for item in array {
        let Some(raw) = item.as_str() else {
            continue;
        };
        if let Some(normalized) = normalize(raw)? {
            *item = Value::String(normalized);
        }
    }
    Ok(())
}

fn normalize_optional_string_field(
    arguments: &mut Value,
    field: &str,
    workspace_root: &Path,
) -> Result<(), String> {
    normalize_optional_string_field_with(arguments, field, |raw| {
        normalize_mcp_path_argument(raw, workspace_root)
    })
}

/// Normalize the `query_file` field. An absolute path resolves against the
/// canonical workspace root like every other literal MCP path field, so an
/// 8.3 short-name or symlinked root spelling is admitted when it lands inside
/// the workspace and an escaping symlink is still refused (#21929).
fn normalize_workspace_file_field(
    arguments: &mut Value,
    field: &str,
    workspace_root: &Path,
) -> Result<(), String> {
    normalize_workspace_file_field_with(
        arguments,
        field,
        workspace_root,
        normalize_absolute_literal_path,
    )
}

/// Tree-backed projects have a synthetic root. Strip an absolute query path
/// lexically against the host root instead of probing the live checkout
/// (#16342 M3a).
fn normalize_workspace_file_field_lexically(
    arguments: &mut Value,
    field: &str,
    workspace_root: &Path,
) -> Result<(), String> {
    normalize_workspace_file_field_with(
        arguments,
        field,
        workspace_root,
        normalize_absolute_path_lexically,
    )
}

fn normalize_workspace_file_field_with(
    arguments: &mut Value,
    field: &str,
    workspace_root: &Path,
    normalize_absolute: impl FnOnce(&str, &Path) -> Result<String, String>,
) -> Result<(), String> {
    let Some(value) = arguments.get_mut(field) else {
        return Ok(());
    };
    let Some(raw) = value.as_str() else {
        return Ok(());
    };
    let trimmed = raw.trim();
    crate::mcp_common::admit_windows_path(trimmed, workspace_root)?;
    if trimmed.is_empty() {
        return Err("query file path must not be empty".to_string());
    }

    let normalized = if looks_like_absolute_path(trimmed) {
        normalize_absolute(trimmed, workspace_root)?
    } else {
        normalize_relative_slash_path(&slash_string(trimmed))
            .map_err(|_| "query file path escapes active workspace".to_string())?
    };
    *value = Value::String(normalized);
    Ok(())
}

fn normalize_object_array_string_field(
    arguments: &mut Value,
    array_field: &str,
    string_field: &str,
    workspace_root: &Path,
) -> Result<(), String> {
    normalize_object_array_string_field_with(arguments, array_field, string_field, |item, field| {
        normalize_optional_string_field(item, field, workspace_root)
    })
}

fn normalize_object_array_string_field_with(
    arguments: &mut Value,
    array_field: &str,
    string_field: &str,
    mut normalize: impl FnMut(&mut Value, &str) -> Result<(), String>,
) -> Result<(), String> {
    let Some(array) = arguments.get_mut(array_field).and_then(Value::as_array_mut) else {
        return Ok(());
    };

    for item in array {
        normalize(item, string_field)?;
    }
    Ok(())
}

fn normalize_mcp_path_argument(raw: &str, workspace_root: &Path) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    crate::mcp_common::admit_windows_path(trimmed, workspace_root)?;
    if !looks_like_absolute_path(trimmed) {
        return Ok(None);
    }

    if contains_glob_syntax(trimmed) {
        return normalize_absolute_glob(trimmed, workspace_root).map(Some);
    }

    normalize_absolute_literal_path(trimmed, workspace_root).map(Some)
}

fn normalize_indexed_path(raw: &str) -> Result<Option<String>, String> {
    // Host path syntax decides: on Unix `C:main.py` and `\x.py` are file names
    // that file_graph can emit, while on Windows any root or prefix (`/x`,
    // `\x`, `C:x`, `C:\x`, UNC, verbatim) is not a workspace-relative key.
    if matches!(
        Path::new(raw).components().next(),
        Some(std::path::Component::Prefix(_) | std::path::Component::RootDir)
    ) {
        return Err("file_graph paths must be workspace-relative keys from `files`".to_owned());
    }
    #[cfg(windows)]
    if raw.contains('\\') {
        return Ok(Some(raw.replace('\\', "/")));
    }
    Ok(None)
}

fn normalize_absolute_literal_path(raw: &str, workspace_root: &Path) -> Result<String, String> {
    let path = Path::new(raw);
    crate::mcp_common::before_path_probe();
    if let Ok(canonical_path) = path.canonicalize() {
        let canonical_root = workspace_root
            .canonicalize()
            .unwrap_or_else(|_| workspace_root.to_path_buf());
        return canonical_path
            .strip_prefix(&canonical_root)
            .map(path_to_slash_string)
            .map_err(|_| {
                crate::mcp_common::absolute_path_outside_workspace_error(raw, workspace_root)
            });
    }

    normalize_absolute_path_lexically(raw, workspace_root)
}

fn normalize_absolute_glob(raw: &str, workspace_root: &Path) -> Result<String, String> {
    let Some(relative) = crate::mcp_common::canonical_relative_glob(raw, workspace_root) else {
        return normalize_absolute_path_lexically(raw, workspace_root);
    };
    normalize_relative_slash_path(&relative?)
        .map_err(|_| crate::mcp_common::absolute_path_outside_workspace_error(raw, workspace_root))
}

fn normalize_absolute_path_lexically(raw: &str, workspace_root: &Path) -> Result<String, String> {
    let raw_norm = slash_string(raw);
    let root_norm = slash_string(&workspace_root.display().to_string());
    let relative =
        crate::mcp_common::strip_workspace_root(&raw_norm, &root_norm).ok_or_else(|| {
            crate::mcp_common::absolute_path_outside_workspace_error(raw, workspace_root)
        })?;

    normalize_relative_slash_path(relative)
        .map_err(|_| crate::mcp_common::absolute_path_outside_workspace_error(raw, workspace_root))
}

fn normalize_relative_slash_path(relative: &str) -> Result<String, String> {
    let mut parts: Vec<&str> = Vec::new();
    for part in relative.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err("path escapes active workspace".to_string());
                }
            }
            _ => parts.push(part),
        }
    }
    Ok(parts.join("/"))
}

fn normalize_relative_path_preserving_escape(relative: &str) -> Result<String, String> {
    let path = Path::new(relative);
    if path.is_absolute() || path.has_root() {
        return Ok(slash_string(relative));
    }

    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(part) => normalized.push(part),
            std::path::Component::ParentDir => {
                if !normalized.pop() {
                    return Err("path escapes active workspace".to_string());
                }
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return Ok(slash_string(relative));
            }
        }
    }
    Ok(path_to_slash_string(&normalized))
}

fn looks_like_absolute_path(raw: &str) -> bool {
    Path::new(raw).is_absolute() || has_portable_windows_path_prefix(raw)
}

fn path_to_slash_string(path: &Path) -> String {
    slash_separators(&path.to_string_lossy())
}

fn slash_string(path: &str) -> String {
    let path = if let Some(rest) = path.strip_prefix("\\\\?\\UNC\\") {
        format!("\\\\{rest}")
    } else if let Some(rest) = path.strip_prefix("\\\\?\\") {
        rest.to_string()
    } else {
        path.to_string()
    };
    slash_separators(&path)
}

fn slash_separators(path: &str) -> String {
    path.replace('\\', "/")
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(unix)]
    fn file_graph_literal_keys_survive_cli_and_repeated_normalization() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("project");
        std::fs::create_dir_all(root.join("src")).unwrap();
        let literals = [
            "C:main.py",
            "HEAD:x.py",
            r"a\b.py",
            "src/draft[1].py",
            " x ",
        ];
        let expected = json!({"paths":literals});
        let (cli, overlays) =
            super::normalize_tool_arguments_for_cli("file_graph", expected.clone(), &root).unwrap();
        assert!(overlays.is_empty());
        assert_eq!(cli, expected);
        let normalized = super::normalize_tool_arguments("file_graph", cli, &root).unwrap();
        assert_eq!(normalized, expected);
        assert_eq!(
            super::normalize_tool_arguments("file_graph", normalized, &root).unwrap(),
            expected
        );

        std::fs::write(root.join("main.py"), "").unwrap();
        std::os::unix::fs::symlink("main.py", root.join("alias.py")).unwrap();
        for path in [
            root.join("main.py"),
            temp.path().to_owned(),
            root.join("alias.py"),
            root.join(r"a\b.py"),
            root.clone(),
            root.join("src/"),
        ] {
            let args = json!({"paths":[path]});
            let error = "file_graph paths must be workspace-relative keys from `files`";
            assert_eq!(
                super::normalize_tool_arguments("file_graph", args.clone(), &root).unwrap_err(),
                error
            );
            assert_eq!(
                super::normalize_tool_arguments_for_cli("file_graph", args, &root).unwrap_err(),
                error
            );
        }
    }

    #[test]
    fn file_graph_rooted_keys_are_refused_on_every_host() {
        let root = std::env::temp_dir();
        let error = "file_graph paths must be workspace-relative keys from `files`";
        let refused: &[&str] = if cfg!(windows) {
            &[
                "/src/lib.rs",
                r"\src\lib.rs",
                "C:main.py",
                r"C:\src\lib.rs",
                r"\\server\share\lib.rs",
                r"\\?\C:\src\lib.rs",
            ]
        } else {
            &["/src/lib.rs"]
        };
        for raw in refused {
            let args = json!({"paths":[raw]});
            assert_eq!(
                super::normalize_tool_arguments("file_graph", args.clone(), &root).unwrap_err(),
                error,
                "{raw}"
            );
            assert_eq!(
                super::normalize_tool_arguments_for_cli("file_graph", args, &root).unwrap_err(),
                error,
                "{raw}"
            );
        }
        let (relative, expected) = if cfg!(windows) {
            (
                json!({"paths":[r"src\lib.rs", r"src\"]}),
                json!({"paths":["src/lib.rs", "src/"]}),
            )
        } else {
            let keys = json!({"paths":[r"\x.py", r"C:\x.py", "C:main.py"]});
            (keys.clone(), keys)
        };
        let normalized = super::normalize_tool_arguments("file_graph", relative, &root).unwrap();
        assert_eq!(normalized, expected);
        assert_eq!(
            super::normalize_tool_arguments("file_graph", normalized, &root).unwrap(),
            expected
        );
    }

    #[test]
    fn synthetic_tree_normalizes_host_absolute_query_path() {
        use brokk_bifrost_analysis::revision_input::image::{
            RevisionImageProject, RevisionObjectDatabase,
        };
        use brokk_bifrost_core::analyzer::tree_identity::{
            HostExternalContext, LogicalRepoId, TreeLogicalRoot, TreeScope,
        };
        use std::sync::Arc;

        let host = tempfile::tempdir().unwrap();
        let host_root = host.path().canonicalize().unwrap();
        std::fs::write(host_root.join("app.rs"), "host contents").unwrap();
        let objects = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let blob = objects.write_blob(b"tree contents").unwrap();
        let mut tree = b"100644 app.rs\0".to_vec();
        tree.extend_from_slice(blob.as_bytes());
        let tree = objects.write_object(git2::ObjectType::Tree, &tree).unwrap();
        let logical =
            TreeLogicalRoot::for_repo(&LogicalRepoId::from_explicit_id("host-translation-test"));
        let project = RevisionImageProject::from_tree(
            Arc::clone(&objects),
            tree.into(),
            logical.as_path().to_owned(),
            TreeScope::Whole,
            HostExternalContext {
                host_root: Some(host_root.clone()),
                host_config_dir: None,
                ..Default::default()
            },
            Vec::new(),
            None,
        )
        .unwrap();
        let arguments = normalize_query_arguments_for_project(
            serde_json::json!({"where": [host_root.join("app.rs").to_string_lossy()]}),
            &project,
        )
        .unwrap();
        let rel = Path::new(arguments["where"][0].as_str().unwrap());
        let file = crate::Project::file_by_rel_path(&project, rel).unwrap();
        assert_eq!(
            crate::Project::read_file_snapshot(&project, &file)
                .unwrap()
                .bytes(),
            b"tree contents"
        );
        std::fs::create_dir_all(host_root.join(".bifrost/semantic-models")).unwrap();
        let subset = RevisionImageProject::from_tree(
            objects,
            tree.into(),
            logical.as_path().to_owned(),
            TreeScope::Subset(Arc::new([PathBuf::from("app.rs")].into_iter().collect())),
            HostExternalContext {
                host_root: Some(host_root.clone()),
                host_config_dir: None,
                ..Default::default()
            },
            Vec::new(),
            None,
        )
        .unwrap();
        assert!(
            brokk_bifrost_analysis::analyzer::packs_document::workspace_models_present(&subset)
        );

        #[cfg(unix)]
        {
            std::fs::remove_file(host_root.join("app.rs")).unwrap();
            std::os::unix::fs::symlink(host.path().parent().unwrap(), host_root.join("app.rs"))
                .unwrap();
            std::os::unix::fs::symlink(host.path().parent().unwrap(), host_root.join("src"))
                .unwrap();
            let arguments = normalize_query_arguments_for_project(
                serde_json::json!({
                    "where": [host_root.join("app.rs").to_string_lossy(), host_root.join("src/*.rs").to_string_lossy()],
                    "query_file": host_root.join("app.rs").to_string_lossy(),
                }),
                &project,
            ).unwrap();
            assert_eq!(
                arguments["where"],
                serde_json::json!(["app.rs", "src/*.rs"])
            );
            assert_eq!(arguments["query_file"], "app.rs");
            assert!(
                normalize_tool_arguments(
                    "query_code",
                    serde_json::json!({"where": [host_root.join("app.rs").to_string_lossy()]}),
                    &host_root
                )
                .is_err()
            );
            assert!(
                normalize_tool_arguments(
                    "query_code",
                    serde_json::json!({"query_file": host_root.join("app.rs").to_string_lossy()}),
                    &host_root
                )
                .is_err()
            );
        }
    }
    use super::{
        normalize_query_arguments_for_project, normalize_tool_arguments,
        normalize_tool_arguments_for_cli, tool_named_files,
    };
    use brokk_bifrost_test_macros::hardwon;
    use git2::{Repository, Signature};
    use serde_json::json;
    use std::fs;
    use std::path::{Path, PathBuf};
    use tempfile::TempDir;

    #[test]
    fn location_requests_refresh_the_named_source_file() {
        let references = json!({"references": [{"path": "src/Caller.java"}]});
        let targets = json!({"targets": [{"path": "src/Target.java"}]});
        assert_eq!(
            tool_named_files("get_definitions_by_location", &references),
            ["src/Caller.java"]
        );
        assert_eq!(
            tool_named_files("scan_usages_by_location", &targets),
            ["src/Target.java"]
        );
    }

    #[test]
    fn paths_normalize_for_all_location_and_scope_tools() {
        let root = TempDir::new().expect("workspace");
        let src = root.path().join("src");
        fs::create_dir(&src).expect("src");
        let file = src.join("Caller.java");
        fs::write(&file, "class Caller {}\n").expect("source");
        let absolute = file.to_string_lossy().to_string();
        let graph =
            normalize_tool_arguments("usage_graph", json!({"paths": [absolute]}), root.path())
                .expect("graph");
        assert_eq!(graph["paths"][0], "src/Caller.java");
        let refs = normalize_tool_arguments_for_cli(
            "get_definitions_by_location",
            json!({"references": [{"path": absolute, "line": 1, "column": 1}]}),
            root.path(),
        )
        .expect("references")
        .0;
        assert_eq!(refs["references"][0]["path"], "src/Caller.java");
        let plan = normalize_tool_arguments("query_code", json!({"union": [{"where": [src.join("*.java").to_string_lossy()]}, {"where": ["other/*.java"]}]}), root.path()).expect("plan");
        assert_eq!(plan["union"][0]["where"][0], "src/*.java");
    }

    #[test]
    fn history_selectors_preserve_revision_and_normalized_path() {
        let root = TempDir::new().expect("workspace");
        let repo = Repository::init(root.path()).expect("repo");
        fs::create_dir(root.path().join("src")).expect("src");
        fs::write(root.path().join("A.java"), "class Original {}\n").expect("source");
        fs::write(root.path().join("src/A.java"), "class Other {}\n").expect("source");
        fs::write(root.path().join("notes.txt"), "original note\n").expect("note");
        commit_paths(&repo, &["A.java", "src/A.java", "notes.txt"], "initial");
        fs::write(root.path().join("A.java"), "class Updated {}\n").expect("update");
        commit_paths(&repo, &["A.java"], "update");
        let contents = normalize_tool_arguments(
            "get_file_contents",
            json!({"file_paths": [" HEAD:src/../A.java "]}),
            root.path(),
        )
        .expect("contents");
        assert_eq!(contents["file_paths"][0], "HEAD:A.java");
        let (summaries, overlays) = normalize_tool_arguments_for_cli(
            "get_summaries",
            json!({"targets": ["HEAD~1:src/../A.java", "HEAD~1:A.java"]}),
            root.path(),
        )
        .expect("same revision");
        assert_eq!(summaries["targets"], json!(["A.java", "A.java"]));
        assert_eq!(overlays.len(), 1);
        assert_eq!(overlays[0].content, "class Original {}\n");
        let conflict = normalize_tool_arguments_for_cli(
            "get_summaries",
            json!({"targets": ["HEAD:A.java", "HEAD~1:A.java"]}),
            root.path(),
        )
        .expect_err("different revisions");
        assert!(conflict.contains("multiple git revisions"), "{conflict}");
        let (search, overlays) = normalize_tool_arguments_for_cli(
            "search_file_contents",
            json!({"file_path": "HEAD:notes.txt"}),
            root.path(),
        )
        .expect("history note");
        assert_eq!(search["file_path"], "notes.txt");
        assert_eq!(overlays[0].content, "original note\n");
    }

    #[test]
    fn general_cli_arrays_reject_missing_historical_non_source_files() {
        let root = TempDir::new().expect("workspace");
        let repo = Repository::init(root.path()).expect("repo");
        fs::write(root.path().join("notes.txt"), "current note\n").expect("note");
        commit_paths(&repo, &["notes.txt"], "initial");

        assert!(
            normalize_tool_arguments_for_cli(
                "get_summaries",
                json!({"targets": ["HEAD:missing.txt"]}),
                root.path(),
            )
            .is_err()
        );

        let (_, overlays) = normalize_tool_arguments_for_cli(
            "get_summaries",
            json!({"targets": ["HEAD:notes.txt"]}),
            root.path(),
        )
        .expect("existing historical text file");
        assert_eq!(overlays[0].content, "current note\n");
    }

    #[test]
    fn invalid_query_file_and_lexical_paths_are_handled() {
        let root = TempDir::new().expect("workspace");
        assert!(
            normalize_tool_arguments("query_code", json!({"query_file": ""}), root.path())
                .unwrap_err()
                .contains("empty")
        );
        fs::create_dir(root.path().join("src")).expect("src");
        let parent_path = root
            .path()
            .join("src/../Missing.java")
            .to_string_lossy()
            .to_string();
        let normalized = normalize_tool_arguments(
            "get_file_contents",
            json!({"file_paths": [parent_path]}),
            root.path(),
        )
        .expect("parent");
        assert_eq!(normalized["file_paths"][0], "Missing.java");
        let dot_path = root
            .path()
            .join("./src/*.java")
            .to_string_lossy()
            .to_string();
        let patterns = normalize_tool_arguments(
            "list_symbols",
            json!({"file_patterns": [dot_path]}),
            root.path(),
        )
        .expect("dot");
        assert_eq!(patterns["file_patterns"][0], "src/*.java");
    }

    #[cfg(unix)]
    #[test]
    fn existing_paths_obey_canonical_workspace_boundaries() {
        use std::os::unix::fs::symlink;
        let root = TempDir::new().expect("workspace");
        let outside = TempDir::new().expect("outside");
        fs::write(outside.path().join("secret.txt"), "outside").expect("outside file");
        symlink(
            outside.path().join("secret.txt"),
            root.path().join("link.txt"),
        )
        .expect("link");
        let linked_file = root.path().join("link.txt").to_string_lossy().to_string();
        assert!(
            normalize_tool_arguments(
                "get_file_contents",
                json!({"file_paths": [linked_file]}),
                root.path()
            )
            .is_err()
        );

        fs::write(root.path().join("inside.txt"), "inside").expect("inside file");
        let alias = outside.path().join("workspace");
        symlink(root.path(), &alias).expect("workspace alias");
        let alias_file = alias.join("inside.txt").to_string_lossy().to_string();
        let normalized = normalize_tool_arguments(
            "get_file_contents",
            json!({"file_paths": [alias_file]}),
            &alias,
        )
        .expect("aliased root");
        assert_eq!(normalized["file_paths"][0], "inside.txt");
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#21929: absolute query_file paths under a non-canonical root spelling were rejected"
    )]
    fn absolute_query_file_accepts_canonical_root_aliases_and_rejects_escapes() {
        use std::os::unix::fs::symlink;
        let root = TempDir::new().expect("workspace");
        let canonical_root = root.path().canonicalize().expect("canonical root");
        let outside = TempDir::new().expect("outside");
        fs::write(canonical_root.join("query.rql"), "(symbols)").expect("query file");
        fs::write(outside.path().join("outside.rql"), "(symbols)").expect("outside query");
        let alias = outside.path().join("workspace-alias");
        symlink(&canonical_root, &alias).expect("workspace alias");

        let normalized = normalize_tool_arguments(
            "query_code",
            json!({"query_file": alias.join("query.rql").to_string_lossy()}),
            &canonical_root,
        )
        .expect("absolute query path through an aliased root spelling");
        assert_eq!(normalized["query_file"], "query.rql");

        symlink(
            outside.path().join("outside.rql"),
            canonical_root.join("escape.rql"),
        )
        .expect("escaping query link");
        let error = normalize_tool_arguments(
            "query_code",
            json!({"query_file": alias.join("escape.rql").to_string_lossy()}),
            &canonical_root,
        )
        .expect_err("escaping query link");
        assert!(error.contains("outside active workspace"), "{error}");
    }

    #[test]
    fn mcp_revision_paths_do_not_change_mutating_tool_targets() {
        let root = TempDir::new().expect("workspace");
        let normalized = normalize_tool_arguments(
            "rename_symbol",
            json!({"path": "HEAD:src/A.java"}),
            root.path(),
        )
        .expect("rename arguments");
        assert_eq!(normalized["path"], "HEAD:src/A.java");
    }

    #[test]
    fn complexity_discovery_uses_the_execution_default() {
        let descriptors = crate::mcp_slopcop::slopcop_tool_descriptors();
        let cyclomatic = descriptors
            .iter()
            .find(|item| item["name"] == "compute_cyclomatic_complexity")
            .expect("cyclomatic descriptor");
        assert_eq!(
            cyclomatic["inputSchema"]["properties"]["threshold"]["default"],
            10
        );
        for name in [
            "compute_cyclomatic_complexity",
            "compute_cognitive_complexity",
        ] {
            let tool = descriptors
                .iter()
                .find(|item| item["name"] == name)
                .expect("complexity descriptor");
            let schema = &tool["inputSchema"];
            // `file_paths` is optional: omitted means the whole workspace.
            assert!(schema.get("required").is_none(), "{name}: {schema}");
            assert_eq!(schema["properties"]["include_tests"]["default"], false);
            assert_eq!(schema["properties"]["include_all"]["default"], false);
            assert_eq!(schema["properties"]["limit"]["minimum"], 1);
            assert_eq!(schema["properties"]["offset"]["default"], 0);
        }
    }

    #[test]
    fn complexity_paths_normalize_directories_and_globs_and_tolerate_omission() {
        let root = TempDir::new().expect("workspace");
        for tool in [
            "compute_cyclomatic_complexity",
            "compute_cognitive_complexity",
        ] {
            let normalized = normalize_tool_arguments(
                tool,
                json!({ "file_paths": ["src/", "**/*.rs"], "include_all": true }),
                root.path(),
            )
            .expect("selectors");
            assert_eq!(normalized["file_paths"], json!(["src/", "**/*.rs"]));
            let omitted = normalize_tool_arguments(tool, json!({}), root.path()).expect("omitted");
            assert_eq!(omitted, json!({}));
        }
    }

    #[test]
    fn complexity_selectors_keep_the_absolute_workspace_root_as_dot() {
        let root = TempDir::new().expect("workspace");
        let abs = root.path().display().to_string();
        let with_slash = format!("{abs}/");
        let dotted = format!("{abs}/sub/..");
        for tool in [
            "compute_cyclomatic_complexity",
            "compute_cognitive_complexity",
        ] {
            let arguments = || json!({ "file_paths": [abs, with_slash, dotted, ""] });
            let normalized =
                normalize_tool_arguments(tool, arguments(), root.path()).expect("selectors");
            assert_eq!(
                normalized["file_paths"],
                json!([".", ".", ".", ""]),
                "{tool}"
            );
            let (cli, overlays) =
                normalize_tool_arguments_for_cli(tool, arguments(), root.path()).expect("cli");
            assert_eq!(cli["file_paths"], json!([".", ".", ".", ""]), "{tool}");
            assert!(overlays.is_empty());
        }
        // A file-only argument keeps its normalization: the root is no file.
        let seeds = normalize_tool_arguments(
            "most_relevant_files",
            json!({ "seed_file_paths": [abs] }),
            root.path(),
        )
        .expect("seeds");
        assert_eq!(seeds["seed_file_paths"], json!([""]));
    }

    /// Stages and commits `paths` (already written under `repo`'s workdir),
    /// mirroring `tests/bifrost_tool_cli.rs`'s `commit_paths` helper so unit
    /// tests here can build small real git histories without process-spawning
    /// the CLI binary.
    fn commit_paths(repo: &Repository, paths: &[&str], message: &str) {
        let signature = Signature::now("Bifrost Test", "bifrost@example.com").expect("signature");
        crate::test_git_support::commit_paths(repo, paths, message, &signature);
    }

    fn rejected_outside_workspace_path(root: &Path, raw: &str) -> String {
        let error =
            normalize_tool_arguments("get_file_contents", json!({ "file_paths": [raw] }), root)
                .expect_err("outside path should fail");
        assert!(error.contains("outside active workspace"), "{error}");
        error
    }

    #[test]
    #[hardwon("8b0bd1e947cd: Windows absolute tool paths regressed during normalization")]
    fn normalizes_windows_absolute_literal_paths_for_tool_fields() {
        let root = Path::new("C:/work/root");

        let normalized = normalize_tool_arguments(
            "get_file_contents",
            json!({ "file_paths": ["C:/work/root/src/A.java"] }),
            root,
        )
        .expect("normalize");

        assert_eq!(normalized["file_paths"][0], "src/A.java");
    }

    #[test]
    #[hardwon("8b0bd1e947cd: Windows REV:path selectors were split at the drive colon")]
    fn normalizes_get_file_contents_windows_rev_path_part() {
        let root = Path::new("C:/work/root");

        let normalized = normalize_tool_arguments(
            "get_file_contents",
            json!({ "file_paths": ["HEAD:C:/work/root/src/relative.py"] }),
            root,
        )
        .expect("normalize");

        assert_eq!(normalized["file_paths"][0], "HEAD:src/relative.py");
    }

    #[test]
    fn normalizes_conjunctive_query_path_groups_without_flattening() {
        let root = TempDir::new().expect("temp dir");
        let absolute = root
            .path()
            .join("src")
            .join("**")
            .to_string_lossy()
            .to_string();
        let normalized = normalize_tool_arguments(
            "query_code",
            json!({"match": {"kind": "call"}, "where": [[absolute], ["**/*.py", "**/*.rb"]]}),
            root.path(),
        )
        .unwrap();
        assert_eq!(
            normalized["where"],
            json!([["src/**"], ["**/*.py", "**/*.rb"]])
        );
    }

    #[test]
    fn normalizes_nested_join_operand_scopes() {
        let root = TempDir::new().expect("temp dir");
        let left = root.path().join("src/a.rs").to_string_lossy().to_string();
        let right = root.path().join("src/b.rs").to_string_lossy().to_string();
        let nested = root.path().join("src/c.rs").to_string_lossy().to_string();
        let normalized = normalize_tool_arguments(
            "query_code",
            json!({
                "join": {"kind": "anti", "on": ["id", "id"],
                    "left": {"match": {"kind": "method"}, "where": [left]},
                    "right": {"union": [
                        {"match": {"kind": "method"}, "where": [right]},
                        {"join": {"kind": "inner", "on": ["id", "id"],
                            "left": {"match": {"kind": "method"}, "where": [nested]},
                            "right": {"match": {"kind": "method"}}}}
                    ]}
                }
            }),
            root.path(),
        )
        .unwrap();
        assert_eq!(normalized["join"]["left"]["where"][0], "src/a.rs");
        assert_eq!(
            normalized["join"]["right"]["union"][0]["where"][0],
            "src/b.rs"
        );
        assert_eq!(
            normalized["join"]["right"]["union"][1]["join"]["left"]["where"][0],
            "src/c.rs"
        );
    }

    #[test]
    fn join_does_not_change_composite_operand_normalization() {
        let root = TempDir::new().expect("temp dir");
        let absolute = root.path().join("src/a.rs").to_string_lossy().to_string();
        let composite = json!({
            "correlate": {
                "code": {"match": {"kind": "method"}, "where": [absolute]},
                "configuration": {"configuration_facts": {}}
            }
        });
        let top = normalize_tool_arguments("query_code", composite.clone(), root.path()).unwrap();
        let nested = normalize_tool_arguments(
            "query_code",
            json!({"join": {"kind": "inner", "on": ["id", "id"],
                "left": composite.clone(), "right": {"match": {"kind": "method"}}}}),
            root.path(),
        )
        .unwrap();
        assert_eq!(top, composite);
        assert_eq!(nested["join"]["left"], composite);
    }

    #[test]
    #[hardwon("1b28944cef98: CLI path normalization left source selectors outside tool recovery")]
    fn get_symbol_sources_cli_leaves_colon_selectors_for_tool_recovery() {
        let root = TempDir::new().expect("temp dir");
        let symbols = json!([
            "src/A.java:1-32",
            "src/A.java:A.method2",
            "src/A.java:A.rs",
            "void ns::helper(int value)"
        ]);

        let (normalized, overlays) = normalize_tool_arguments_for_cli(
            "get_symbol_sources",
            json!({ "symbols": symbols.clone() }),
            root.path(),
        )
        .expect("normalize");

        assert!(overlays.is_empty());
        assert_eq!(normalized["symbols"], symbols);
    }

    #[test]
    #[hardwon("1b28944cef98: CLI normalization mishandled in-workspace source selectors")]
    fn get_symbol_sources_cli_normalizes_only_in_workspace_absolute_paths() {
        let root = TempDir::new().expect("root dir");
        let source = root.path().join("src").join("A.java");
        fs::create_dir_all(source.parent().unwrap()).expect("src dir");
        fs::write(&source, "class A {}\n").expect("write source");

        let outside = TempDir::new().expect("outside dir");
        let external = outside.path().join("src").join("A.java");
        fs::create_dir_all(external.parent().unwrap()).expect("external src dir");
        fs::write(&external, "class A {}\n").expect("write external source");

        let (normalized, overlays) = normalize_tool_arguments_for_cli(
            "get_symbol_sources",
            json!({
                "symbols": [source.display().to_string(), external.display().to_string()]
            }),
            root.path(),
        )
        .expect("normalize");

        assert!(overlays.is_empty());
        assert_eq!(normalized["symbols"][0], "src/A.java");
        assert_eq!(normalized["symbols"][1], external.display().to_string());
    }

    #[test]
    fn normalizes_query_code_windows_absolute_where_globs_against_verbatim_root() {
        let root = Path::new(r"\\?\C:\work\root");

        let normalized = normalize_tool_arguments(
            "query_code",
            json!({
                "where": [r"C:\work\root\src\*.java"],
                "match": { "kind": "class" }
            }),
            root,
        )
        .expect("normalize");

        assert_eq!(normalized["where"][0], "src/*.java");
    }

    #[test]
    #[hardwon("8b0bd1e947cd: Windows absolute paths escaped the workspace boundary")]
    fn rejects_windows_absolute_paths_outside_workspace() {
        let root = Path::new("C:/work/root");
        let err = rejected_outside_workspace_path(root, "C:/work/outside/secret.txt");
        assert!(err.contains("C:/work/outside/secret.txt"), "{err}");
    }

    #[test]
    #[hardwon("8b0bd1e947cd: nonexistent Windows paths were not normalized beneath the workspace")]
    fn normalizes_nonexistent_windows_absolute_paths_inside_workspace() {
        let root = Path::new("C:/work/root");

        let normalized = normalize_tool_arguments(
            "get_file_contents",
            json!({ "file_paths": ["C:/work/root/src/Missing.java"] }),
            root,
        )
        .expect("normalize");

        assert_eq!(normalized["file_paths"][0], "src/Missing.java");
    }

    #[test]
    fn rejects_nonexistent_parent_dir_escapes() {
        let root = TempDir::new().expect("temp dir");
        let raw = format!("{}/../outside/Missing.java", root.path().display());

        rejected_outside_workspace_path(root.path(), &raw);
    }

    #[test]
    #[hardwon("8b0bd1e947cd: Windows parent-directory paths escaped the workspace boundary")]
    fn rejects_windows_absolute_parent_dir_escapes() {
        let root = Path::new("C:/work/root");

        rejected_outside_workspace_path(root, "C:/work/root/../outside/Missing.java");
    }

    // #1216 regression pin: an ordinary (no `#` in the filename) historical
    // `REV:path#symbol` selector must still split at its one `#` exactly as
    // before, with a single overlay for the historical path.
    #[test]
    #[hardwon(
        "eac69a1547ef: historical source selector parsing changed the ordinary REV:path#symbol form"
    )]
    fn git_history_symbol_source_ordinary_selector_splits_unchanged() {
        let root = TempDir::new().expect("temp dir");
        fs::write(root.path().join("Demo.java"), "class OldDemo {}\n").expect("write v1");
        let repo = Repository::init(root.path()).expect("init repo");
        commit_paths(&repo, &["Demo.java"], "v1");
        fs::write(root.path().join("Demo.java"), "class NewDemo {}\n").expect("write v2");
        commit_paths(&repo, &["Demo.java"], "v2");

        let (normalized, overlays) = normalize_tool_arguments_for_cli(
            "get_symbol_sources",
            json!({ "symbols": ["HEAD~1:Demo.java#OldDemo"] }),
            root.path(),
        )
        .expect("normalize");

        assert_eq!(normalized["symbols"][0], "Demo.java#OldDemo");
        assert_eq!(overlays.len(), 1, "{overlays:?}");
        assert_eq!(overlays[0].rel_path, PathBuf::from("Demo.java"));
        assert_eq!(overlays[0].content, "class OldDemo {}\n");
    }

    // #1216: a committed filename containing `#` with NO trailing symbol
    // selector (the bug's original repro shape, e.g.
    // `dir/Foo.VerifyGeneratedCode#01.verified.cs`) must keep the whole
    // filename as the historical path rather than truncating it at the `#`.
    // Before the fix, `split_once('#')` split this into path `Foo` (no
    // extension, so `is_analyzable_source_path` rejected it) and a bogus
    // selector `bar.py`, which made `normalize_cli_symbol_source_argument`
    // bail out with `Ok(None)` and leave the raw `HEAD:...` string
    // unnormalized with zero overlays.
    #[test]
    #[hardwon("eac69a1547ef: historical filenames containing # were split as symbol selectors")]
    fn git_history_symbol_source_hash_named_file_without_selector_keeps_full_path() {
        let root = TempDir::new().expect("temp dir");
        fs::write(
            root.path().join("Foo#bar.py"),
            "class Foo:\n    def value(self):\n        return 1\n",
        )
        .expect("write file");
        let repo = Repository::init(root.path()).expect("init repo");
        commit_paths(&repo, &["Foo#bar.py"], "v1");

        let (normalized, overlays) = normalize_tool_arguments_for_cli(
            "get_symbol_sources",
            json!({ "symbols": ["HEAD:Foo#bar.py"] }),
            root.path(),
        )
        .expect("normalize");

        assert_eq!(
            normalized["symbols"][0], "Foo#bar.py",
            "the full `#`-bearing filename must survive normalization unsplit"
        );
        assert_eq!(overlays.len(), 1, "{overlays:?}");
        assert_eq!(overlays[0].rel_path, PathBuf::from("Foo#bar.py"));
        assert_eq!(
            overlays[0].content,
            "class Foo:\n    def value(self):\n        return 1\n"
        );
    }

    // #1216 acceptance criterion: when both a short path and a longer
    // `#`-bearing path exist at the same revision (`Demo.py` and
    // `Demo.py#extra.py`), the longest resolvable historical path must win.
    // Before the fix, `split_once('#')` always took the *first* `#`, so the
    // overlay materialized for `Demo.py#extra.py#Bar` was the short, wrong
    // file (`Demo.py`) with a bogus `extra.py#Bar` selector tail.
    #[test]
    #[hardwon("eac69a1547ef: historical selector parsing chose a shorter colliding path")]
    fn git_history_symbol_source_prefix_collision_selects_longest_committed_path() {
        let root = TempDir::new().expect("temp dir");
        fs::write(
            root.path().join("Demo.py"),
            "class Foo:\n    def value(self):\n        return 1\n",
        )
        .expect("write short file");
        let repo = Repository::init(root.path()).expect("init repo");
        commit_paths(&repo, &["Demo.py"], "v1");
        fs::write(
            root.path().join("Demo.py#extra.py"),
            "class Bar:\n    def value(self):\n        return 2\n",
        )
        .expect("write long file");
        commit_paths(&repo, &["Demo.py#extra.py"], "v2");

        let (normalized, overlays) = normalize_tool_arguments_for_cli(
            "get_symbol_sources",
            json!({ "symbols": ["HEAD:Demo.py#extra.py#Bar"] }),
            root.path(),
        )
        .expect("normalize");

        assert_eq!(normalized["symbols"][0], "Demo.py#extra.py#Bar");
        assert_eq!(overlays.len(), 1, "{overlays:?}");
        assert_eq!(
            overlays[0].rel_path,
            PathBuf::from("Demo.py#extra.py"),
            "the longer, resolvable historical path must win the collision"
        );
        assert_eq!(
            overlays[0].content,
            "class Bar:\n    def value(self):\n        return 2\n"
        );
    }

    // #1216 regression pin: a historical selector whose symbol is itself a
    // Rust raw identifier (`r#type`) must keep splitting at the first `#`
    // (`lib.rs` / `r#type`), the same byte-for-byte behavior as before this
    // fix and as the working-tree case fixed by #1128/#1131.
    #[test]
    #[hardwon("eac69a1547ef: historical raw-identifier selectors must keep their delimiter")]
    fn git_history_symbol_source_raw_identifier_selector_unaffected() {
        let root = TempDir::new().expect("temp dir");
        fs::write(
            root.path().join("lib.rs"),
            "pub struct DbColumn {\n    pub r#type: String,\n}\n",
        )
        .expect("write file");
        let repo = Repository::init(root.path()).expect("init repo");
        commit_paths(&repo, &["lib.rs"], "v1");

        let (normalized, overlays) = normalize_tool_arguments_for_cli(
            "get_symbol_sources",
            json!({ "symbols": ["HEAD:lib.rs#r#type"] }),
            root.path(),
        )
        .expect("normalize");

        assert_eq!(normalized["symbols"][0], "lib.rs#r#type");
        assert_eq!(overlays.len(), 1, "{overlays:?}");
        assert_eq!(overlays[0].rel_path, PathBuf::from("lib.rs"));
        assert_eq!(
            overlays[0].content,
            "pub struct DbColumn {\n    pub r#type: String,\n}\n"
        );
    }

    #[test]
    fn normalizes_absolute_literal_paths_for_tool_fields() {
        let root = TempDir::new().expect("temp dir");
        let src = root.path().join("src");
        fs::create_dir(&src).expect("src dir");
        let file = src.join("A.java");
        fs::write(&file, "class A {}\n").expect("write file");

        let normalized = normalize_tool_arguments(
            "get_file_contents",
            json!({ "file_paths": [file.display().to_string()] }),
            root.path(),
        )
        .expect("normalize");

        assert_eq!(normalized["file_paths"][0], "src/A.java");
    }

    #[test]
    fn normalizes_get_file_contents_rev_path_part() {
        let root = TempDir::new().expect("temp dir");
        let src = root.path().join("src");
        fs::create_dir(&src).expect("src dir");
        let file = src.join("relative.py");
        fs::write(&file, "print('ok')\n").expect("write file");

        let normalized = normalize_tool_arguments(
            "get_file_contents",
            json!({ "file_paths": [format!("HEAD:{}", file.display())] }),
            root.path(),
        )
        .expect("normalize");

        assert_eq!(normalized["file_paths"][0], "HEAD:src/relative.py");
    }

    #[test]
    fn normalizes_absolute_globs_lexically() {
        let root = TempDir::new().expect("temp dir");
        let raw = format!("{}/src/**/*.rs", root.path().display());

        let normalized = normalize_tool_arguments(
            "list_symbols",
            json!({ "file_patterns": [raw] }),
            root.path(),
        )
        .expect("normalize");

        assert_eq!(normalized["file_patterns"][0], "src/**/*.rs");
    }

    #[test]
    fn normalizes_query_code_absolute_where_globs_for_cli() {
        let root = TempDir::new().expect("temp dir");
        let raw = format!("{}/src/**/*.py", root.path().display());

        let (normalized, overlays) = normalize_tool_arguments_for_cli(
            "query_code",
            json!({
                "where": [raw],
                "match": { "kind": "call" }
            }),
            root.path(),
        )
        .expect("normalize");

        assert!(overlays.is_empty());
        assert_eq!(normalized["where"][0], "src/**/*.py");
    }

    #[test]
    fn rejects_existing_absolute_paths_outside_workspace() {
        let root = TempDir::new().expect("root dir");
        let outside = TempDir::new().expect("outside dir");
        let file = outside.path().join("secret.txt");
        fs::write(&file, "secret").expect("write outside");

        let raw = file.display().to_string();
        let err = rejected_outside_workspace_path(root.path(), &raw);
        assert!(err.contains(&file.display().to_string()), "{err}");
    }

    #[test]
    fn leaves_non_path_fields_untouched() {
        let root = TempDir::new().expect("temp dir");
        let absolute_looking_symbol = format!("{}/src/A.java", root.path().display());

        let normalized = normalize_tool_arguments(
            "scan_usages_by_reference",
            json!({ "symbols": [absolute_looking_symbol] }),
            root.path(),
        )
        .expect("normalize");

        assert_eq!(normalized["symbols"][0], absolute_looking_symbol);
    }

    #[test]
    fn normalizes_scan_usages_paths_field() {
        let root = TempDir::new().expect("temp dir");
        let src = root.path().join("src");
        fs::create_dir(&src).expect("src dir");
        let file = src.join("lib.rs");
        fs::write(&file, "fn helper() {}\n").expect("write file");

        let normalized = normalize_tool_arguments(
            "scan_usages_by_reference",
            json!({
                "symbols": ["pkg.helper"],
                "paths": [file.display().to_string()]
            }),
            root.path(),
        )
        .expect("normalize");

        assert_eq!(normalized["paths"][0], "src/lib.rs");
    }

    #[test]
    fn normalizes_scan_usages_target_paths_field() {
        let root = TempDir::new().expect("temp dir");
        let src = root.path().join("src");
        fs::create_dir(&src).expect("src dir");
        let file = src.join("lib.rs");
        fs::write(&file, "fn helper() {}\n").expect("write file");

        let normalized = normalize_tool_arguments(
            "scan_usages_by_location",
            json!({
                "targets": [{
                    "path": file.display().to_string(),
                    "line": 1,
                    "column": 4
                }]
            }),
            root.path(),
        )
        .expect("normalize");

        assert_eq!(normalized["targets"][0]["path"], "src/lib.rs");
        assert_eq!(normalized["targets"][0]["line"], 1);
        assert_eq!(normalized["targets"][0]["column"], 4);
    }

    #[test]
    fn normalizes_only_path_fields_for_mixed_argument_tools() {
        let root = TempDir::new().expect("temp dir");
        let src = root.path().join("src");
        fs::create_dir(&src).expect("src dir");
        let file = src.join("lib.rs");
        fs::write(&file, "fn helper() {}\n").expect("write file");
        let fq_name = format!("{}/src/lib.rs", root.path().display());

        let normalized = normalize_tool_arguments(
            "report_dead_code_and_unused_abstraction_smells",
            json!({
                "file_paths": [file.display().to_string()],
                "fq_names": [fq_name]
            }),
            root.path(),
        )
        .expect("normalize");

        assert_eq!(normalized["file_paths"][0], "src/lib.rs");
        assert_eq!(normalized["fq_names"][0], fq_name);
    }

    #[test]
    #[hardwon("#14869: plain and absolute historical CLI paths share one pinned tree admission")]
    fn historical_plain_and_absolute_cli_paths_use_the_pinned_tree() {
        let root = TempDir::new().expect("workspace");
        let repo = Repository::init(root.path()).expect("repo");
        fs::create_dir(root.path().join("src")).expect("src");
        fs::write(root.path().join("src/A.java"), "class A {}\n").expect("source");
        commit_paths(&repo, &["src/A.java"], "initial");

        let (plain, plain_overlays) = normalize_tool_arguments_for_cli(
            "get_summaries",
            json!({"targets": ["HEAD:src/A.java"]}),
            root.path(),
        )
        .expect("plain revision path");
        assert_eq!(plain["targets"], json!(["src/A.java"]));
        assert_eq!(plain_overlays.len(), 1);
        assert_eq!(plain_overlays[0].content, "class A {}\n");

        let absolute = root.path().join("src/A.java").to_string_lossy().to_string();
        let (absolute, absolute_overlays) = normalize_tool_arguments_for_cli(
            "get_summaries",
            json!({"targets": [format!("HEAD:{absolute}")]}),
            root.path(),
        )
        .expect("absolute revision path");
        assert_eq!(absolute["targets"], json!(["src/A.java"]));
        assert_eq!(absolute_overlays.len(), 1);
        assert_eq!(absolute_overlays[0].content, "class A {}\n");
    }

    #[test]
    #[hardwon("#14869: a ref move cannot decouple the CLI historical probe from its pinned read")]
    fn historical_cli_ref_move_keeps_the_first_pinned_bytes() {
        let root = TempDir::new().expect("workspace");
        let repo = Repository::init(root.path()).expect("repo");
        fs::write(root.path().join("a.txt"), "v1\n").expect("v1");
        commit_paths(&repo, &["a.txt"], "v1");

        let (_, first_overlays) = normalize_tool_arguments_for_cli(
            "get_summaries",
            json!({"targets": ["HEAD:a.txt"]}),
            root.path(),
        )
        .expect("first normalization");

        // Move the ref after the first normalization pinned its tree.
        fs::write(root.path().join("a.txt"), "v2\n").expect("v2");
        commit_paths(&repo, &["a.txt"], "v2");

        // The first normalization's overlay is the content its pinned tree
        // admitted; it cannot be rewritten by the ref move.
        assert_eq!(first_overlays.len(), 1);
        assert_eq!(first_overlays[0].content, "v1\n");

        let (_, moved_overlays) = normalize_tool_arguments_for_cli(
            "get_summaries",
            json!({"targets": ["HEAD~1:a.txt"]}),
            root.path(),
        )
        .expect("historical revision after the move");
        assert_eq!(moved_overlays[0].content, "v1\n");

        let (_, head_overlays) = normalize_tool_arguments_for_cli(
            "get_summaries",
            json!({"targets": ["HEAD:a.txt"]}),
            root.path(),
        )
        .expect("moved head");
        assert_eq!(head_overlays[0].content, "v2\n");
    }

    #[test]
    #[hardwon("#14869: a `#`-bearing committed filename stays whole under pinned admission")]
    fn historical_hash_filename_selector_stays_unsplit() {
        let root = TempDir::new().expect("workspace");
        let repo = Repository::init(root.path()).expect("repo");
        fs::create_dir_all(root.path().join("dir")).expect("dir");
        fs::write(
            root.path().join("dir/VerifyGeneratedCode#01.verified.cs"),
            "class Verify {}\n",
        )
        .expect("source");
        commit_paths(
            &repo,
            &["dir/VerifyGeneratedCode#01.verified.cs"],
            "initial",
        );

        let (normalized, overlays) = normalize_tool_arguments_for_cli(
            "get_symbol_sources",
            json!({"symbols": ["HEAD:dir/VerifyGeneratedCode#01.verified.cs"]}),
            root.path(),
        )
        .expect("#-bearing filename stays whole");
        assert_eq!(
            normalized["symbols"],
            json!(["dir/VerifyGeneratedCode#01.verified.cs"])
        );
        assert_eq!(overlays.len(), 1);
        assert_eq!(overlays[0].content, "class Verify {}\n");
    }

    #[test]
    #[hardwon("#14869: blocked historical coordinates terminate before any live fallback")]
    fn historical_blocked_coordinates_terminate() {
        let root = TempDir::new().expect("workspace");
        let repo = Repository::init(root.path()).expect("repo");
        fs::create_dir(root.path().join("src")).expect("src");
        fs::write(root.path().join("src/A.java"), "class A {}\n").expect("source");
        commit_paths(&repo, &["src/A.java"], "initial");

        // A symlink and a gitlink enter the tree directly, so this also runs
        // on hosts without filesystem symlink privileges.
        let head_tree = repo
            .head()
            .unwrap()
            .peel_to_commit()
            .unwrap()
            .tree()
            .unwrap();
        let blob = repo.blob(b"src/A.java").unwrap();
        let mut builder = repo.treebuilder(Some(&head_tree)).unwrap();
        builder
            .insert("linked.java", blob, 0o120000)
            .expect("symlink entry");
        builder
            .insert("vendored", blob, 0o160000)
            .expect("gitlink entry");
        let blocked_tree = builder.write().unwrap();
        let signature = Signature::now("Bifrost Test", "bifrost@example.com").expect("signature");
        let parent = repo.head().unwrap().peel_to_commit().unwrap();
        repo.commit(
            Some("HEAD"),
            &signature,
            &signature,
            "blocked entries",
            &repo.find_tree(blocked_tree).unwrap(),
            &[&parent],
        )
        .expect("blocked commit");

        let symlink = normalize_tool_arguments_for_cli(
            "get_summaries",
            json!({"targets": ["HEAD:linked.java"]}),
            root.path(),
        )
        .expect_err("symlink is refused");
        assert!(symlink.contains("symbolic link"), "{symlink}");

        let gitlink = normalize_tool_arguments_for_cli(
            "get_summaries",
            json!({"targets": ["HEAD:vendored"]}),
            root.path(),
        )
        .expect_err("gitlink is unavailable");
        assert!(gitlink.contains("unavailable"), "{gitlink}");

        let directory = normalize_tool_arguments_for_cli(
            "get_summaries",
            json!({"targets": ["HEAD:src"]}),
            root.path(),
        )
        .expect_err("directory is not a file");
        assert!(directory.contains("directory"), "{directory}");
    }

    #[test]
    fn cli_symbol_source_with_raw_ident_hash_skips_git_revision_probe() {
        let root = TempDir::new().expect("tempdir");
        let (arguments, overlays) = normalize_tool_arguments_for_cli(
            "get_symbol_sources",
            json!({"symbols": ["src/lib.rs:r#type"]}),
            root.path(),
        )
        .expect("working-tree source selector with raw identifier must reach tool lookup");
        assert_eq!(arguments, json!({"symbols": ["src/lib.rs:r#type"]}));
        assert!(overlays.is_empty());
    }
}
