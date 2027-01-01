//! The fast file-to-file dependency graph behind the `file_graph` MCP tool.
//!
//! The graph is the coarse structured direct-dependency graph the relevance
//! ranking already builds and caches: each edge runs from a dependent or
//! importing file to the file it imports or otherwise directly depends on.
//! It is deliberately not the exact symbol-level `usage_graph`: a missing
//! edge means no structured file dependency was resolved, not that no symbol
//! in one file can reference another file.

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::UsageEcosystem;
use brokk_bifrost_analysis::path_utils::workspace_relative_slash_path;
use brokk_bifrost_core::analyzer::capabilities::WorkspaceImportGapCause;
use brokk_bifrost_core::analyzer::project::SubsetCoverage;
use brokk_bifrost_core::analyzer::query_token::{QueryScope, QueryToken};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::hash::HashMap;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

use crate::relevance::{
    AcquiredFileUsageGraph, acquire_file_usage_graph_with_cause_counts,
    build_file_usage_graph_uncached_with_cause_counts,
};
use crate::result_incomplete::{ToolResultIncomplete, ToolResultIncompleteReason};
use crate::searchtools::summaries::{ReadCompleted, SummaryIncompleteReason};

/// Inputs to [`file_graph_with_cancellation`].
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileGraphParams {
    #[serde(default, deserialize_with = "decode_paths")]
    pub paths: Option<Vec<String>>,
}

fn decode_paths<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<Option<Vec<String>>, D::Error> {
    let paths = Vec::<String>::deserialize(decoder)?;
    if paths.is_empty() || paths.iter().any(String::is_empty) {
        return Err(serde::de::Error::custom(
            "paths must contain one or more non-empty strings",
        ));
    }
    Ok(Some(paths))
}

fn selected_ranges<'a, K: AsRef<str>>(
    keys: &[K],
    selectors: &'a [String],
) -> (Vec<std::ops::Range<usize>>, Vec<&'a str>) {
    let mut ranges = Vec::new();
    let mut missing = Vec::new();
    for selector in selectors {
        let before = ranges.len();
        if selector == "." {
            // The workspace root always exists: an empty graph is not a miss.
            if !keys.is_empty() {
                ranges.push(0..keys.len());
            }
            continue;
        }
        let mut prefix = selector.clone();
        if !selector.ends_with('/') {
            if let Ok(i) = keys.binary_search_by(|key| key.as_ref().cmp(selector)) {
                ranges.push(i..i + 1);
            }
            prefix.push('/');
        }
        let start = keys.partition_point(|key| key.as_ref() < prefix.as_str());
        let count = keys[start..].partition_point(|key| key.as_ref().starts_with(&prefix));
        if count > 0 {
            ranges.push(start..start + count);
        }
        if ranges.len() == before {
            missing.push(selector.as_str());
        }
    }
    ranges.sort_unstable_by_key(|range| range.start);
    ranges.dedup_by(|next, prev| {
        if next.start > prev.end {
            return false;
        }
        prev.end = prev.end.max(next.end);
        true
    });
    (ranges, missing)
}

fn matches_scope(selectors: &[String], path: &str) -> bool {
    let contains = |s: &str| {
        selectors
            .binary_search_by(|item| item.as_str().cmp(s))
            .is_ok()
    };
    // A gap at `path` covers the selection when a selector names `path`, one
    // of its ancestors, or one of its descendants (an omitted directory hides
    // every selected file under it). The workspace root `""` covers everything.
    let prefix = format!("{path}/");
    let first_descendant = selectors.partition_point(|s| s.as_str() < prefix.as_str());
    path.is_empty()
        || contains(".")
        || contains(path)
        || path
            .match_indices('/')
            .any(|(i, _)| contains(&path[..i]) || contains(&path[..=i]))
        || selectors
            .get(first_descendant)
            .is_some_and(|s| s.starts_with(&prefix))
}

/// One direct file-to-file dependency: `from` is the dependent or importing
/// file, `to` is the imported or dependency target file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct FileGraphEdge {
    pub from: String,
    pub to: String,
}

/// The file dependency graph for the indexed workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct FileGraphResult {
    /// Sorted, deduplicated project-relative paths, including isolates.
    pub files: Vec<String>,
    /// Direct dependencies sorted by `(from, to)`, with no self-edges.
    pub edges: Vec<FileGraphEdge>,
    /// Whether the graph is provably complete; equals `incomplete.is_empty()`.
    pub complete: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<ToolResultIncomplete>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_subset: Option<SubsetCoverage>,
}

impl ReadCompleted for FileGraphResult {
    fn reports_complete(&self) -> bool {
        self.complete
    }

    fn mark_read_incomplete(&mut self, reason: SummaryIncompleteReason) {
        self.complete = false;
        let entry = ToolResultIncomplete {
            reason: ToolResultIncompleteReason::from(reason),
            detail: None,
        };
        if !self.incomplete.contains(&entry) {
            self.incomplete.push(entry);
        }
    }
}

/// Why a `file_graph` request was refused instead of answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileGraphError {
    /// The request was cancelled or exceeded its time budget before the
    /// graph was built; no partial graph is returned.
    Cancelled,
}

impl fmt::Display for FileGraphError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("file graph request was cancelled"),
        }
    }
}

impl std::error::Error for FileGraphError {}

/// The detail for an incomplete graph build: the builder's import-gap cause
/// counts in a deterministic order, or a fixed fallback when the build was
/// incomplete without any counted import gaps (an incomplete inventory,
/// import-facts, additional-dependencies, or read-completion leg).
fn incomplete_detail(cause_counts: &HashMap<WorkspaceImportGapCause, usize>) -> String {
    if cause_counts.is_empty() {
        return "workspace file dependency graph was incomplete".to_string();
    }
    let mut entries: Vec<(&'static str, usize)> = cause_counts
        .iter()
        .map(|(cause, count)| (gap_cause_label(*cause), *count))
        .collect();
    entries.sort_unstable();
    entries
        .iter()
        .map(|(label, count)| format!("{label} ({count})"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn gap_cause_label(cause: WorkspaceImportGapCause) -> &'static str {
    match cause {
        WorkspaceImportGapCause::UnresolvedInKotlinPackage => "unresolved_in_kotlin_package",
        WorkspaceImportGapCause::StaticKotlinMember => "static_kotlin_member",
        WorkspaceImportGapCause::KotlinPackageStar => "kotlin_package_star",
        WorkspaceImportGapCause::TypeMemberStar => "type_member_star",
        WorkspaceImportGapCause::ScalaToKotlinUnsupported => "scala_to_kotlin_unsupported",
        WorkspaceImportGapCause::RustImportSummaryUncertified => "rust_import_summary_uncertified",
        WorkspaceImportGapCause::RustImportResolutionNotPrepared => {
            "rust_import_resolution_not_prepared"
        }
        WorkspaceImportGapCause::RustImportResolutionIncomplete => {
            "rust_import_resolution_incomplete"
        }
        WorkspaceImportGapCause::RustImportOperationUnavailable => {
            "rust_import_operation_unavailable"
        }
        WorkspaceImportGapCause::PythonImportRootUnavailable => "python_import_root_unavailable",
    }
}

fn workspace_ecosystems(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
) -> BTreeSet<UsageEcosystem> {
    analyzer
        .languages()
        .into_iter()
        .map(UsageEcosystem::of)
        .filter(|ecosystem| *ecosystem != UsageEcosystem::Unknown)
        .collect()
}

/// Serve the complete indexed workspace's fast file-dependency graph.
pub fn file_graph_with_cancellation(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    params: FileGraphParams,
    cancellation: &CancellationToken,
) -> Result<FileGraphResult, FileGraphError> {
    file_graph_with_build_cancellation(analyzer, params, &CancellationToken::new(), cancellation)
}

/// Serve the graph using the caller's workspace build cancellation token.
pub fn file_graph_with_build_cancellation(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    params: FileGraphParams,
    build: &CancellationToken,
    cancellation: &CancellationToken,
) -> Result<FileGraphResult, FileGraphError> {
    if cancellation.is_cancelled() {
        return Err(FileGraphError::Cancelled);
    }
    use brokk_bifrost_analysis::analyzer::{
        Language, QueryReadIncomplete, ResolutionEnsureOutcome,
    };
    let preparation_incomplete = if analyzer.languages().contains(&Language::Rust)
        && !analyzer.rust_declaration_placement_ready()
        && analyzer
            .source_file_inventory()
            .rows
            .iter()
            .any(|file| analyzer.file_dispatch_language(file) == Language::Rust)
    {
        let outcome = analyzer.ensure_resolution_for_languages_for_tool(
            &[Language::Rust],
            build,
            cancellation,
        );
        if cancellation.is_cancelled() {
            return Err(FileGraphError::Cancelled);
        }
        match outcome {
            Ok(ResolutionEnsureOutcome::Ready(_)) => None,
            Ok(ResolutionEnsureOutcome::Cancelled) => return Err(FileGraphError::Cancelled),
            Ok(
                ResolutionEnsureOutcome::NotPrepared { .. }
                | ResolutionEnsureOutcome::StillPreparing { .. },
            ) => {
                analyzer.record_query_incomplete(QueryReadIncomplete::ProviderNotPrepared);
                Some(QueryReadIncomplete::ProviderNotPrepared)
            }
            Err(error) if error.is_cancelled() => return Err(FileGraphError::Cancelled),
            // The result reports this failure; recording it would make MCP drop the partial graph.
            Err(error) => Some(QueryReadIncomplete::StoreFailure(error)),
        }
    } else {
        None
    };
    let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
    let session_subset = brokk_bifrost_analysis::analyzer::session_subset(analyzer);
    let acquire: fn(
        &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        QueryToken<'_>,
        &BTreeSet<UsageEcosystem>,
        &CancellationToken,
    ) -> AcquiredFileUsageGraph = if preparation_incomplete.is_some() {
        // The cache key and currentness check do not encode Rust placement
        // readiness, and the graph builder cannot see this refusal.
        build_file_usage_graph_uncached_with_cause_counts
    } else {
        acquire_file_usage_graph_with_cause_counts
    };
    let mut result = file_graph_for_ecosystems(
        analyzer,
        workspace_ecosystems(analyzer),
        &scope,
        cancellation,
        session_subset,
        params.paths,
        acquire,
    )?;
    if let Some(reason) = preparation_incomplete {
        result.complete = false;
        let entry = reason.into();
        if !result.incomplete.contains(&entry) {
            result.incomplete.push(entry);
        }
    }
    if scope.captured_rust_placement_stop().is_some() {
        result.complete = false;
        let entry = QueryReadIncomplete::ProviderNotPrepared.into();
        if !result.incomplete.contains(&entry) {
            result.incomplete.push(entry);
        }
    }
    Ok(result)
}

/// The incomplete entry an uncertain source inventory always contributes.
fn inventory_incomplete_entry() -> ToolResultIncomplete {
    ToolResultIncomplete {
        reason: ToolResultIncompleteReason::SemanticEvidenceIncomplete,
        detail: Some("workspace source inventory was incomplete".to_string()),
    }
}

/// Fold an uncertain source inventory into a result: the answer is not
/// complete, and the inventory entry is present alongside any graph-gap
/// detail the build already reported.
fn apply_inventory_completion(
    complete: &mut bool,
    incomplete: &mut Vec<ToolResultIncomplete>,
    inventory_complete: bool,
) {
    if inventory_complete {
        return;
    }
    *complete = false;
    let entry = inventory_incomplete_entry();
    if !incomplete.contains(&entry) {
        incomplete.push(entry);
    }
}

fn select_files(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    files: &mut Vec<&str>,
    mut selectors: Vec<String>,
    incomplete: &mut Vec<ToolResultIncomplete>,
    cancellation: &CancellationToken,
) -> Result<(), FileGraphError> {
    selectors.sort_unstable();
    selectors.dedup();
    let (ranges, missing) = selected_ranges(files, &selectors);
    let mut indices = ranges.into_iter().flatten().peekable();
    let mut index = 0;
    files.retain(|_| {
        let keep = indices.next_if_eq(&index).is_some();
        index += 1;
        keep
    });
    // The same filter as `scoped_source_gaps`, but the inventory read honors
    // this request's token instead of falling back to an uncancellable pass.
    use brokk_bifrost_analysis::analyzer::selected_source_gaps::{
        refused_source_covers_scope, reverse_source_inventory_with_cancellation,
    };
    let sources = reverse_source_inventory_with_cancellation(analyzer, Some(cancellation))
        .map_err(|_| FileGraphError::Cancelled)?;
    if cancellation.is_cancelled() {
        return Err(FileGraphError::Cancelled);
    }
    let present_languages = analyzer.languages();
    let gaps = sources
        .into_iter()
        .filter(|source| {
            refused_source_covers_scope(
                source,
                source
                    .owner
                    .unwrap_or(brokk_bifrost_analysis::analyzer::Language::None),
                &[],
                &present_languages,
                |path| matches_scope(&selectors, path),
            )
        })
        .map(|source| source.message())
        .collect::<BTreeSet<_>>();
    // Missing selectors and source messages are individually unique and have
    // distinct prefixes. Only earlier semantic evidence can overlap.
    let existing = incomplete
        .iter()
        .filter(|entry| entry.reason == ToolResultIncompleteReason::SemanticEvidenceIncomplete)
        .filter_map(|entry| entry.detail.clone())
        .collect::<brokk_bifrost_core::hash::HashSet<_>>();
    for detail in missing
        .into_iter()
        .map(|s| format!("paths selector matched no indexed file: {s}"))
        .chain(gaps)
    {
        if cancellation.is_cancelled() {
            return Err(FileGraphError::Cancelled);
        }
        if !existing.contains(&detail) {
            incomplete.push(ToolResultIncomplete {
                reason: ToolResultIncompleteReason::SemanticEvidenceIncomplete,
                detail: Some(detail),
            });
        }
    }
    Ok(())
}

fn file_graph_for_ecosystems(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    selected_ecosystems: BTreeSet<UsageEcosystem>,
    scope: &brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope<'_>,
    cancellation: &CancellationToken,
    session_subset: Option<SubsetCoverage>,
    paths: Option<Vec<String>>,
    acquire: fn(
        &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        QueryToken<'_>,
        &BTreeSet<UsageEcosystem>,
        &CancellationToken,
    ) -> AcquiredFileUsageGraph,
) -> Result<FileGraphResult, FileGraphError> {
    if cancellation.is_cancelled() {
        return Err(FileGraphError::Cancelled);
    }
    if selected_ecosystems.is_empty() {
        let inventory_complete =
            brokk_bifrost_analysis::analyzer::i_analyzer::SourceInventoryPreflight::acquire(
                analyzer,
            )
            .completion
            .is_complete();
        let mut complete = true;
        let mut incomplete: Vec<ToolResultIncomplete> = Vec::new();
        apply_inventory_completion(&mut complete, &mut incomplete, inventory_complete);
        if let Some(selectors) = paths {
            select_files(
                analyzer,
                &mut Vec::new(),
                selectors,
                &mut incomplete,
                cancellation,
            )?;
            complete = incomplete.is_empty();
        }
        let mut result = FileGraphResult {
            files: Vec::new(),
            edges: Vec::new(),
            complete,
            incomplete,
            session_subset,
        };
        crate::searchtools::summaries::fold_root_read_gap(&mut result, scope, Some(cancellation));
        if cancellation.is_cancelled() {
            return Err(FileGraphError::Cancelled);
        }
        return Ok(result);
    }
    let acquired = acquire(analyzer, scope.token(), &selected_ecosystems, cancellation);
    let (graph, mut incomplete) = match acquired {
        AcquiredFileUsageGraph::Complete(graph) => (graph, Vec::new()),
        AcquiredFileUsageGraph::Incomplete(graph, cause_counts) => (
            graph,
            vec![ToolResultIncomplete {
                reason: ToolResultIncompleteReason::SemanticEvidenceIncomplete,
                detail: Some(incomplete_detail(&cause_counts)),
            }],
        ),
        AcquiredFileUsageGraph::Cancelled => return Err(FileGraphError::Cancelled),
    };

    let mut keys = Vec::with_capacity(graph.nodes.len());
    for node in &graph.nodes {
        if cancellation.is_cancelled() {
            return Err(FileGraphError::Cancelled);
        }
        keys.push(workspace_relative_slash_path(node.primary_file.rel_path()));
    }
    let mut files: Vec<_> = keys.iter().map(String::as_str).collect();
    files.sort_unstable();
    files.dedup();
    let mut node_selected = Vec::new();
    if let Some(selectors) = paths {
        select_files(
            analyzer,
            &mut files,
            selectors,
            &mut incomplete,
            cancellation,
        )?;
        // Multiple graph nodes can share a rendered file key.
        let selected = files
            .iter()
            .copied()
            .collect::<brokk_bifrost_core::hash::HashSet<_>>();
        node_selected.reserve(keys.len());
        for key in &keys {
            if cancellation.is_cancelled() {
                return Err(FileGraphError::Cancelled);
            }
            node_selected.push(selected.contains(key.as_str()));
        }
    }
    let mut edge_set = BTreeSet::new();
    for edge in &graph.edges {
        if cancellation.is_cancelled() {
            return Err(FileGraphError::Cancelled);
        }
        if !node_selected.is_empty() && !node_selected[edge.from] {
            continue;
        }
        if edge.from != edge.to {
            edge_set.insert((&keys[edge.from], &keys[edge.to]));
        }
    }
    let mut edges = Vec::with_capacity(edge_set.len());
    for (from, to) in edge_set {
        if cancellation.is_cancelled() {
            return Err(FileGraphError::Cancelled);
        }
        edges.push(FileGraphEdge {
            from: from.clone(),
            to: to.clone(),
        });
    }
    let files = files.into_iter().map(str::to_owned).collect();
    let complete = incomplete.is_empty();
    if cancellation.is_cancelled() {
        return Err(FileGraphError::Cancelled);
    }
    let mut result = FileGraphResult {
        files,
        edges,
        complete,
        incomplete,
        session_subset,
    };
    // Library callers get the same read-completion fold the MCP dispatch
    // applies, so `complete == incomplete.is_empty()` holds either way.
    crate::searchtools::summaries::fold_root_read_gap(&mut result, scope, Some(cancellation));
    if cancellation.is_cancelled() {
        return Err(FileGraphError::Cancelled);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_analysis::AnalyzerConfig;
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_analysis::inline_project::{BuiltInlineTestProject, InlineTestProject};
    use brokk_bifrost_core::analyzer::model::ProjectFile;

    fn whole_workspace(
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    ) -> FileGraphResult {
        file_graph_with_cancellation(
            analyzer,
            FileGraphParams::default(),
            &CancellationToken::new(),
        )
        .expect("whole-workspace file graph must succeed")
    }

    #[test]
    fn file_graph_empty_workspace_root_is_not_missing() {
        let built =
            InlineTestProject::with_language(brokk_bifrost_core::analyzer::Language::Python)
                .build();
        let workspace = built.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let whole = whole_workspace(analyzer);
        assert!(whole.complete && whole.files.is_empty(), "{whole:?}");
        assert_eq!(scoped(analyzer, &["."]), whole);
        let missing = scoped(analyzer, &["missing.py"]);
        assert!(!missing.complete);
        assert_eq!(
            missing.incomplete[0].detail.as_deref(),
            Some("paths selector matched no indexed file: missing.py")
        );
        assert!(
            selected_ranges::<String>(&[], &[".".to_owned()])
                .1
                .is_empty()
        );
    }

    #[test]
    fn file_graph_gap_scope_respects_directory_boundaries() {
        let selectors = ["lib/file.rs", "src/", "tests"].map(String::from);
        for path in ["", "lib/file.rs", "lib", "src", "src/main.rs", "tests/a.rs"] {
            assert!(matches_scope(&selectors, path), "{path}");
        }
        for path in ["lib/file", "lib2", "src2/x", "tests2/a.rs"] {
            assert!(!matches_scope(&selectors, path), "{path}");
        }
        assert!(!matches_scope(&["src2/x".to_owned()], "src"));
    }

    #[cfg(unix)]
    #[test]
    fn file_graph_refused_directory_child_only_marks_related_scopes() {
        let built = InlineTestProject::new()
            .file("ok.py", "def healthy(): pass\n")
            .file(r"denied/a\b.py", "def refused(): pass\n")
            .build();
        let workspace = built.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let denied = scoped(analyzer, &["denied/"]);
        let gap = denied
            .incomplete
            .iter()
            .find(|entry| {
                entry
                    .detail
                    .as_deref()
                    .is_some_and(|detail| detail.starts_with("source admission refused denied/"))
            })
            .unwrap_or_else(|| panic!("{denied:?}"));
        assert_eq!(
            gap.reason,
            ToolResultIncompleteReason::SemanticEvidenceIncomplete
        );
        let healthy = scoped(analyzer, &["ok.py"]);
        assert_eq!(healthy.files, ["ok.py"]);
        assert!(!healthy.incomplete.contains(gap));
        // The scoped gap pass only adds detail: the whole graph is already
        // incomplete, and selecting everything agrees with it.
        let whole = whole_workspace(analyzer);
        assert!(!whole.complete, "{whole:?}");
        assert_eq!(scoped(analyzer, &["."]).complete, whole.complete);
    }

    fn scoped(
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        paths: &[&str],
    ) -> FileGraphResult {
        file_graph_with_cancellation(
            analyzer,
            FileGraphParams {
                paths: Some(paths.iter().map(|s| s.to_string()).collect()),
            },
            &CancellationToken::new(),
        )
        .unwrap()
    }

    #[cfg(unix)]
    fn verify_partition(
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        whole: &FileGraphResult,
    ) {
        let mut files = Vec::new();
        let mut edges = Vec::new();
        for file in &whole.files {
            let part = scoped(analyzer, &[file]);
            assert_eq!(part.files, [file.as_str()]);
            assert_eq!(
                part.edges,
                whole
                    .edges
                    .iter()
                    .filter(|edge| edge.from == *file)
                    .cloned()
                    .collect::<Vec<_>>()
            );
            files.extend(part.files);
            edges.extend(part.edges);
        }
        assert_eq!(files, whole.files);
        assert_eq!(edges, whole.edges);
        assert_eq!(&whole_workspace(analyzer), whole);
    }

    #[cfg(unix)]
    #[test]
    fn file_graph_exact_scopes_partition_live_inventory() {
        let built = InlineTestProject::new()
            .file("C:main.py", "import middle\n")
            .file("middle.py", "import target\n")
            .file("target.py", "def value(): pass\n")
            .file("src/draft[1].py", "def draft(): pass\n")
            .file("src/draft1.py", "def isolate(): pass\n")
            .build();

        let workspace = built.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let whole = whole_workspace(analyzer);
        assert_eq!(
            whole.files,
            [
                "C:main.py",
                "middle.py",
                "src/draft1.py",
                "src/draft[1].py",
                "target.py"
            ],
            "{whole:?}"
        );
        assert_eq!(
            edge_pairs(&whole),
            [("C:main.py", "middle.py"), ("middle.py", "target.py")]
        );
        verify_partition(analyzer, &whole);
        assert_eq!(scoped(analyzer, &["."]), whole);
        let src = scoped(analyzer, &["src"]);
        assert_eq!(src.files, ["src/draft1.py", "src/draft[1].py"]);
        assert_eq!(src, scoped(analyzer, &["src/"]));
        let partial = scoped(
            analyzer,
            &["missing", "middle.py", "missing", "src/draft1.py/"],
        );
        assert_eq!(partial.files, ["middle.py"]);
        assert_eq!(edge_pairs(&partial), [("middle.py", "target.py")]);
        assert!(!partial.complete);
        assert_eq!(
            partial.incomplete,
            ["missing", "src/draft1.py/"].map(|s| ToolResultIncomplete {
                reason: ToolResultIncompleteReason::SemanticEvidenceIncomplete,
                detail: Some(format!("paths selector matched no indexed file: {s}"))
            })
        );

        drop(workspace);
        // The live inventory omits the link even though its target is inside the workspace.
        std::os::unix::fs::symlink("target.py", built.root().join("alias.py")).unwrap();
        let linked = built.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = linked.analyzer();
        let inventory = whole_workspace(analyzer);
        assert_eq!(inventory.files, whole.files);
        assert!(!inventory.complete);
        verify_partition(analyzer, &inventory);
        let alias = scoped(analyzer, &["alias.py/"]);
        assert!(!alias.complete && alias.files.is_empty());
        assert!(alias.incomplete.iter().any(|entry| entry.detail.as_deref()
            == Some("paths selector matched no indexed file: alias.py/")));
    }

    #[test]
    fn file_graph_range_selection_bounds_inventory_probes() {
        use std::cell::Cell;
        struct Key<'a>(String, &'a Cell<usize>);
        impl AsRef<str> for Key<'_> {
            fn as_ref(&self) -> &str {
                self.1.set(self.1.get() + 1);
                &self.0
            }
        }
        let probes = Cell::new(0);
        let keys: Vec<_> = (0..20000)
            .map(|i| Key(format!("{:04}/{}.py", i / 10, i % 10), &probes))
            .collect();
        let selectors: Vec<_> = (0..2000).step_by(2).map(|i| format!("{i:04}/")).collect();
        let (ranges, missing) = selected_ranges(&keys, &selectors);
        assert!(missing.is_empty());
        let matched = ranges.into_iter().flatten().count();
        assert_eq!(matched, 10000);
        assert!(
            probes.get()
                <= selectors.len() * (2 * keys.len().next_power_of_two().ilog2() as usize + 4)
                    + matched
        );
        let keys = ["a", "a.py", "a/b", "a/b/c", "a1", "b", "c/d"];
        let selectors = ["a", "a/b", "c/"].map(String::from);
        let expected: Vec<_> = keys
            .iter()
            .filter(|key| {
                selectors.iter().any(|s| {
                    **key == s || key.starts_with(&format!("{}/", s.trim_end_matches('/')))
                })
            })
            .copied()
            .collect();
        assert_eq!(
            selected_ranges(&keys, &selectors)
                .0
                .into_iter()
                .flatten()
                .map(|i| keys[i])
                .collect::<Vec<_>>(),
            expected
        );
    }

    fn edge_pairs(result: &FileGraphResult) -> Vec<(&str, &str)> {
        result
            .edges
            .iter()
            .map(|edge| (edge.from.as_str(), edge.to.as_str()))
            .collect()
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3737: import-free Rust files paid a certificate read on every file-graph cache miss"
    )]
    fn rust_import_free_files_skip_certificate_reads_on_file_graph_cache_miss() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::selected_sql_trace::{
            begin_production_general_sql_trace, finish_production_general_sql_trace,
        };
        let built = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='graph_reads'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "mod empty_a; mod empty_b; mod importer;\n")
            .file("src/empty_a.rs", "pub struct Item;\n")
            .file("src/empty_b.rs", "pub fn b() {}\n")
            .file(
                "src/importer.rs",
                "use crate::empty_a::Item; pub fn f(_: Item) {}\n",
            )
            .build();
        let workspace: WorkspaceAnalyzer = built.workspace_analyzer(AnalyzerConfig::default());
        let token = CancellationToken::new();
        {
            let analyzer = workspace.analyzer();
            assert!(!analyzer.rust_declaration_placement_ready());
            let scope =
                brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(
                    analyzer,
                );
            let file = built.file("src/empty_a.rs");
            let provider = analyzer.import_analysis_provider_for_file(&file).unwrap();
            let imports = provider.import_info_of(scope.token(), &file);
            assert!(imports.is_empty());
            let answer = provider.workspace_imported_files_from_infos(&file, &imports);
            assert!(
                answer.files.is_empty() && answer.gaps.is_empty(),
                "{answer:?}"
            );
            assert!(!scope.has_rust_placement_unpublished());
            assert!(scope.read_completion().is_ok());
        }
        workspace
            .ensure_resolution_for_languages(
                &[brokk_bifrost_analysis::analyzer::Language::Rust],
                &token,
                &token,
            )
            .unwrap();
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let trace_scope = begin_production_general_sql_trace(store);
        let result = whole_workspace(workspace.analyzer());
        let trace = finish_production_general_sql_trace(store);
        drop(trace_scope);
        assert!(result.complete, "{result:?}");
        assert!(
            edge_pairs(&result).contains(&("src/importer.rs", "src/empty_a.rs")),
            "{result:?}"
        );
        let certificates = trace
            .statements
            .iter()
            .filter(|sql| {
                sql.contains("FROM selected_rust_import_graph_members AS members")
                    && sql.contains(
                        "rust_resolution_unit_summary_binding_completeness AS completeness",
                    )
            })
            .count();
        let surfaces = trace
            .statements
            .iter()
            .filter(|sql| {
                sql.contains("requested_members AS (")
                    && sql.contains("rust_resolution_unit_summary_effective_bindings AS bindings")
            })
            .count();
        assert_eq!(
            (certificates, surfaces),
            (1, 1),
            "only the file with a use should read certificates and surfaces"
        );
    }

    #[test]
    fn cancelled_request_returns_explicit_cancellation_error() {
        let built = rust_project();
        let workspace: WorkspaceAnalyzer = built.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let error = file_graph_with_cancellation(
            workspace.analyzer(),
            FileGraphParams::default(),
            &cancellation,
        )
        .expect_err("a cancelled request must fail explicitly");
        assert_eq!(FileGraphError::Cancelled, error);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3737: file_graph Rust preparation used a fresh build token that session retirement could not cancel"
    )]
    fn file_graph_rust_preparation_receives_caller_build_cancellation() {
        let built = InlineTestProject::new()
            .file("src/lib.rs", "pub fn f() {}\n")
            .build();
        let file = built.file("src/lib.rs");
        let analyzer = CrossEcosystemAnalyzer {
            inner: brokk_bifrost_analysis::analyzer::EmptyAnalyzer::new(built.project_dyn()),
            files: vec![file.clone()],
            app: file.clone(),
            helper: file,
            extra_edge: None,
            rust_build_observed: Some(std::sync::atomic::AtomicBool::new(false)),
        };
        let build = CancellationToken::new();
        build.cancel();
        let result = file_graph_with_build_cancellation(
            &analyzer,
            FileGraphParams::default(),
            &build,
            &CancellationToken::new(),
        );
        assert_eq!(result.unwrap_err(), FileGraphError::Cancelled);
        assert!(
            analyzer
                .rust_build_observed
                .unwrap()
                .load(std::sync::atomic::Ordering::SeqCst)
        );
    }

    #[test]
    fn file_graph_cancellation_during_cached_graph_assembly() {
        let mut project = InlineTestProject::new().file(
            "Cargo.toml",
            "[package]\nname = \"cancel_assembly\"\nversion = \"0.1.0\"\n",
        );
        for i in 0..80 {
            project = project.file(format!("src/mod{i}.rs"), "pub fn f() {}\n");
        }
        let built = project.file("src/lib.rs", "pub fn root() {}\n").build();
        let workspace: WorkspaceAnalyzer = built.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        assert!(whole_workspace(analyzer).complete);
        let ecosystems = workspace_ecosystems(analyzer);
        let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(analyzer);
        let probe = CancellationToken::cancel_after_checks_for_test(20);
        assert!(matches!(
            acquire_file_usage_graph_with_cause_counts(
                analyzer,
                scope.token(),
                &ecosystems,
                &probe
            ),
            AcquiredFileUsageGraph::Complete(_)
        ));
        assert!(
            !probe.cancel_after_checks_tripped_for_test(),
            "cache acquisition must finish before the checkpoint"
        );
        let token = CancellationToken::cancel_after_checks_for_test(20);
        let result = file_graph_for_ecosystems(
            analyzer,
            ecosystems,
            &scope,
            &token,
            None,
            None,
            acquire_file_usage_graph_with_cause_counts,
        );
        assert!(matches!(result, Err(FileGraphError::Cancelled)));
        assert!(token.cancel_after_checks_tripped_for_test());
    }

    #[test]
    fn incomplete_detail_is_sorted_and_falls_back_without_causes() {
        let mut counts: HashMap<WorkspaceImportGapCause, usize> = HashMap::default();
        counts.insert(WorkspaceImportGapCause::TypeMemberStar, 1);
        counts.insert(WorkspaceImportGapCause::UnresolvedInKotlinPackage, 3);
        counts.insert(WorkspaceImportGapCause::KotlinPackageStar, 2);
        assert_eq!(
            "kotlin_package_star (2), type_member_star (1), unresolved_in_kotlin_package (3)",
            incomplete_detail(&counts)
        );
        // Insertion order must not matter: the same counts built in another
        // order render identically.
        let mut reversed: HashMap<WorkspaceImportGapCause, usize> = HashMap::default();
        reversed.insert(WorkspaceImportGapCause::KotlinPackageStar, 2);
        reversed.insert(WorkspaceImportGapCause::UnresolvedInKotlinPackage, 3);
        reversed.insert(WorkspaceImportGapCause::TypeMemberStar, 1);
        assert_eq!(incomplete_detail(&counts), incomplete_detail(&reversed));
        assert_eq!(
            "workspace file dependency graph was incomplete",
            incomplete_detail(&HashMap::default())
        );

        let mut rust_counts: HashMap<WorkspaceImportGapCause, usize> = HashMap::default();
        rust_counts.insert(WorkspaceImportGapCause::RustImportSummaryUncertified, 2);
        rust_counts.insert(WorkspaceImportGapCause::RustImportResolutionIncomplete, 1);
        rust_counts.insert(WorkspaceImportGapCause::RustImportOperationUnavailable, 3);
        assert_eq!(
            "rust_import_operation_unavailable (3), rust_import_resolution_incomplete (1), rust_import_summary_uncertified (2)",
            incomplete_detail(&rust_counts)
        );
    }

    #[test]
    fn read_completed_flips_complete_and_keeps_the_invariant() {
        let mut result = FileGraphResult {
            files: vec!["src/lib.rs".to_string()],
            edges: Vec::new(),
            complete: true,
            incomplete: Vec::new(),
            session_subset: None,
        };
        assert!(result.reports_complete());
        result.mark_read_incomplete(SummaryIncompleteReason::SemanticEvidenceGap);
        assert!(!result.complete);
        assert_eq!(result.complete, result.incomplete.is_empty());
        assert_eq!(
            vec![ToolResultIncomplete {
                reason: ToolResultIncompleteReason::SemanticEvidenceIncomplete,
                detail: None,
            }],
            result.incomplete
        );
        // A second fold does not duplicate the entry.
        result.mark_read_incomplete(SummaryIncompleteReason::SemanticEvidenceGap);
        assert_eq!(1, result.incomplete.len());
        assert_eq!(result.complete, result.incomplete.is_empty());
    }

    fn rust_project() -> BuiltInlineTestProject {
        InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"file_graph_rust\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub mod child;\npub use child::value;\n")
            .file("src/child.rs", "pub fn value() -> u32 { 1 }\n")
            .file("src/isolate.rs", "pub fn alone() -> u32 { 2 }\n")
            .build()
    }

    fn mixed_project() -> BuiltInlineTestProject {
        InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='graph_mixed'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub mod child;\n")
            .file("src/child.rs", "pub fn value() {}\n")
            .file("main.py", "import helper\nhelper.value()\n")
            .file("helper.py", "def value(): pass\n")
            .build()
    }

    fn assert_partial_mixed_graph(result: &FileGraphResult) {
        assert!(!result.complete, "{result:?}");
        assert_eq!(
            result.files,
            vec!["helper.py", "main.py", "src/child.rs", "src/lib.rs"]
        );
        assert!(
            edge_pairs(result).contains(&("main.py", "helper.py")),
            "{result:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3737: a pinned cold Rust file graph must refuse unprepared placement"
    )]
    fn pinned_cold_rust_graph_is_incomplete_without_publication() {
        let built = mixed_project();
        let workspace = built.certified_workspace_analyzer(AnalyzerConfig::default());
        let token = CancellationToken::new();
        let pinned = workspace.pin_current_view(&token).unwrap();
        let analyzer = pinned.analyzer().analyzer();
        assert!(!analyzer.rust_declaration_placement_ready());
        let epoch = workspace.store().unwrap().rust_resolution_write_epoch();
        let result = whole_workspace(analyzer);
        assert_partial_mixed_graph(&result);
        assert_eq!(
            result
                .incomplete
                .iter()
                .filter(
                    |reason| reason.detail.as_deref() == Some("external provider is not prepared")
                )
                .count(),
            1,
            "{result:?}"
        );
        assert_eq!(
            workspace.store().unwrap().rust_resolution_write_epoch(),
            epoch
        );
        assert!(!analyzer.rust_declaration_placement_ready());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21152: a cold Rust import stop must keep a partial file graph incomplete"
    )]
    fn pinned_cold_rust_import_graph_reports_placement_incomplete() {
        let built = mixed_project();
        built
            .file("src/lib.rs")
            .write("pub mod child;\npub use child::value;\n")
            .unwrap();
        let workspace = built.certified_workspace_analyzer(AnalyzerConfig::default());
        let token = CancellationToken::new();
        let pinned = workspace.pin_current_view(&token).unwrap();
        let result = whole_workspace(pinned.analyzer().analyzer());
        assert_partial_mixed_graph(&result);
        assert!(result.incomplete.iter().any(|reason| reason.detail.as_deref() == Some("external provider is not prepared")), "{result:?}");
        assert!(matches!(
            workspace
                .ensure_resolution_for_languages(
                    &[brokk_bifrost_analysis::analyzer::Language::Rust],
                    &token,
                    &token
                )
                .unwrap(),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        let ready = whole_workspace(workspace.analyzer());
        assert!(ready.complete, "{ready:?}");
        assert!(
            edge_pairs(&ready).contains(&("src/lib.rs", "src/child.rs")),
            "{ready:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3737: Rust file graph preparation errors must not certify an empty graph"
    )]
    fn rust_graph_preparation_failure_is_incomplete() {
        let built = mixed_project();
        let workspace = built.certified_workspace_analyzer(AnalyzerConfig::default());
        brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::fail_next_rust_context_prepare_for_test(
            built.root(), true,
        );
        let result = whole_workspace(workspace.analyzer());
        assert_partial_mixed_graph(&result);
        assert_eq!(
            result
                .incomplete
                .iter()
                .filter(|reason| reason
                    .detail
                    .as_deref()
                    .is_some_and(|detail| detail.contains("indexed reads failed")))
                .count(),
            1,
            "{result:?}"
        );
        let warm = whole_workspace(workspace.analyzer());
        assert!(warm.complete, "{warm:?}");
        assert!(
            edge_pairs(&warm).contains(&("src/lib.rs", "src/child.rs")),
            "{warm:?}"
        );
        assert!(
            edge_pairs(&warm).contains(&("main.py", "helper.py")),
            "{warm:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3737: lazy Rust file graph must prepare import evidence before caching"
    )]
    fn rust_lazy_graph_cold_then_prepared() {
        let built = rust_project();
        let workspace: WorkspaceAnalyzer = built.workspace_analyzer(AnalyzerConfig::default());
        assert!(!workspace.analyzer().rust_declaration_placement_ready());
        let first = whole_workspace(workspace.analyzer());
        assert!(first.complete, "{first:?}");
        assert!(workspace.analyzer().rust_declaration_placement_ready());
        let second = whole_workspace(workspace.analyzer());
        assert_eq!(first, second);
        assert_eq!(vec![("src/lib.rs", "src/child.rs")], edge_pairs(&second));
    }

    #[test]
    fn whole_workspace_lists_isolates_and_deduplicates_rust_edges() {
        let built = rust_project();
        let workspace: WorkspaceAnalyzer = built.workspace_analyzer(AnalyzerConfig::default());
        let result = whole_workspace(workspace.analyzer());
        assert!(
            result.complete,
            "cold whole-workspace graph must be complete: {result:?}"
        );
        assert_eq!(result.complete, result.incomplete.is_empty());
        assert_eq!(
            vec!["src/child.rs", "src/isolate.rs", "src/lib.rs"],
            result.files
        );
        // `mod child;` and `pub use child::value;` are one file edge, and no
        // file edges itself.
        assert_eq!(vec![("src/lib.rs", "src/child.rs")], edge_pairs(&result));
        let directory_only = scoped(workspace.analyzer(), &["src/lib.rs/"]);
        assert!(!directory_only.complete && directory_only.files.is_empty());
        assert_eq!(
            directory_only.incomplete[0].detail.as_deref(),
            Some("paths selector matched no indexed file: src/lib.rs/")
        );
        // A repeat call answers identically from the shared in-memory graph
        // cache.
        let repeated = whole_workspace(workspace.analyzer());
        assert_eq!(result, repeated);
    }

    #[test]
    fn mod_declaration_without_use_still_creates_a_rust_edge() {
        let built = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"file_graph_mod\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub mod child;\n")
            .file("src/child.rs", "pub fn value() -> u32 { 1 }\n")
            .build();
        let workspace: WorkspaceAnalyzer = built.workspace_analyzer(AnalyzerConfig::default());
        let result = whole_workspace(workspace.analyzer());
        assert_eq!(vec![("src/lib.rs", "src/child.rs")], edge_pairs(&result));
    }

    #[test]
    fn go_import_fans_out_to_package_files_without_intra_package_edges() {
        let built = InlineTestProject::new()
            .file("go.mod", "module example.com/x\n\ngo 1.21\n")
            .file(
                "main.go",
                "package main\n\nimport \"example.com/x/b\"\n\nvar _ = b.B\n",
            )
            .file("other.go", "package main\n\nvar Other = 1\n")
            .file("b/b.go", "package b\n\nconst B = 1\n")
            .file("b/c.go", "package b\n\nconst C = 1\n")
            .build();
        let workspace: WorkspaceAnalyzer = built.workspace_analyzer(AnalyzerConfig::default());
        let result = whole_workspace(workspace.analyzer());
        assert!(
            result.complete,
            "cold Go graph must be complete: {result:?}"
        );
        assert_eq!(
            vec!["b/b.go", "b/c.go", "main.go", "other.go"],
            result.files
        );
        assert_eq!(
            vec![("main.go", "b/b.go"), ("main.go", "b/c.go")],
            edge_pairs(&result)
        );
    }

    #[cfg(unix)]
    #[test]
    fn file_graph_unix_backslash_and_directory_files_are_distinct() {
        let built = InlineTestProject::new()
            .file("a\\b.py", "import left_target\n")
            .file("a/b.py", "import right_target\n")
            .file("left_target.py", "def left(): pass\n")
            .file("right_target.py", "def right(): pass\n")
            .file(r"\\server\share.py", "def server(): pass\n")
            .file(r"C:\foo.py", "def drive(): pass\n")
            .build();
        let backslash_file = built.file("a\\b.py");
        let nested_file = built.file("a/b.py");
        let left = built.file("left_target.py");
        let right = built.file("right_target.py");
        let server = built.file(r"\\server\share.py");
        let drive = built.file(r"C:\foo.py");
        let analyzer = CrossEcosystemAnalyzer {
            inner: brokk_bifrost_analysis::analyzer::EmptyAnalyzer::new(built.project_dyn()),
            files: vec![
                backslash_file.clone(),
                nested_file.clone(),
                left.clone(),
                right.clone(),
                server,
                drive,
            ],
            app: backslash_file,
            helper: left,
            extra_edge: Some((nested_file, right)),
            rust_build_observed: None,
        };
        let analyzer = &analyzer;
        let whole = whole_workspace(analyzer);
        verify_partition(analyzer, &whole);
        for path in [r"\\server\share.py", r"C:\foo.py"] {
            assert!(whole.files.iter().any(|file| file == path));
        }
        assert!(whole.files.contains(&"a\\b.py".to_string()), "{whole:?}");
        assert!(whole.files.contains(&"a/b.py".to_string()), "{whole:?}");
        assert!(
            edge_pairs(&whole).contains(&("a\\b.py", "left_target.py")),
            "{whole:?}"
        );
        assert!(
            edge_pairs(&whole).contains(&("a/b.py", "right_target.py")),
            "{whole:?}"
        );
    }

    #[test]
    fn incomplete_graph_reports_sorted_gap_causes() {
        // The Java->Kotlin import routes from the JVM shared-realm suite:
        // static member import, unresolved package import, package star,
        // type-member star, and the Scala client's Kotlin import each leave
        // one counted gap.
        let built = InlineTestProject::new()
            .file(
                "api/Service.kt",
                "package api\nclass Service { companion object { @JvmStatic fun run() {} } }\n",
            )
            .file(
                "api/Facade.kt",
                "@file:JvmName(\"Utils\")\npackage api\nfun helper() {}\n",
            )
            .file("other/Helper.java", "package other; public class Helper {}")
            .file(
                "api/Outer.kt",
                "package api\nclass Outer { class Inner }\n",
            )
            .file(
                "api/JavaUtil.java",
                "package api; public class JavaUtil { public static int VALUE = 1; }",
            )
            .file(
                "client/Client.java",
                "package client; import api.Service; import static api.Service.run; import api.Utils; import api.*; import api.Outer.*; import static api.JavaUtil.VALUE; import other.Helper; class Client {}",
            )
            .file(
                "client/Client.scala",
                "package client\nimport api.Service\nclass ScalaClient\n",
            )
            .build();
        let workspace: WorkspaceAnalyzer = built.workspace_analyzer(AnalyzerConfig::default());
        let result = whole_workspace(workspace.analyzer());
        assert!(!result.complete, "{result:?}");
        assert_eq!(result.complete, result.incomplete.is_empty());
        assert_eq!(1, result.incomplete.len());
        assert_eq!(
            ToolResultIncompleteReason::SemanticEvidenceIncomplete,
            result.incomplete[0].reason
        );
        assert_eq!(
            Some(
                "kotlin_package_star (1), scala_to_kotlin_unsupported (1), \
                 static_kotlin_member (1), type_member_star (1), \
                 unresolved_in_kotlin_package (1)"
                    .to_string()
            ),
            result.incomplete[0].detail
        );
        // The resolved edges are still served alongside the gap report.
        assert!(
            edge_pairs(&result).contains(&("client/Client.java", "api/Service.kt")),
            "{result:?}"
        );
    }

    #[brokk_bifrost_test_macros::hardwon("#20732: bulk JavaScript facts dropped PHP imports")]
    #[test]
    fn php_import_survives_bulk_javascript_facts() {
        for mixed in [false, true] {
            let project = InlineTestProject::new()
                .file("helper.php", "<?php function helper() {}")
                .file("app.php", "<?php require __DIR__ . '/helper.php';");
            let built = if mixed {
                project.file("lib.js", "export const x = 1;")
            } else {
                project
            }
            .build();
            let result = if mixed {
                let workspace = built.workspace_analyzer(AnalyzerConfig::default());
                whole_workspace(workspace.analyzer())
            } else {
                whole_workspace(&brokk_bifrost_php_analysis::PhpAnalyzer::new(
                    built.project_dyn(),
                ))
            };
            assert!(
                edge_pairs(&result).contains(&("app.php", "helper.php")),
                "{result:?}"
            );
            assert!(result.complete, "{result:?}");
        }
    }

    /// A delegate with neither bulk nor checked import facts: the per-file
    /// fallback must leave its files out instead of publishing empty imports.
    #[test]
    fn unavailable_per_file_imports_stay_incomplete() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::{AnalyzerDelegate, MultiAnalyzer};
        use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;
        let built = InlineTestProject::new()
            .file("helper.php", "<?php function helper() {}")
            .file("app.php", "<?php require __DIR__ . '/helper.php';")
            .build();
        let (app, helper) = (built.file("app.php"), built.file("helper.php"));
        let delegate = CrossEcosystemAnalyzer {
            inner: brokk_bifrost_analysis::analyzer::EmptyAnalyzer::new(built.project_dyn()),
            files: vec![app.clone(), helper.clone()],
            app,
            helper,
            extra_edge: None,
            rust_build_observed: None,
        };
        let files = delegate.files.clone();
        let analyzer = MultiAnalyzer::new(std::collections::BTreeMap::from([(
            brokk_bifrost_core::analyzer::Language::Php,
            AnalyzerDelegate::new(delegate),
        )]));
        let facts = analyzer.file_dependency_facts_for_files(&files);
        assert_eq!(Some(HashMap::default()), facts);
        let result = whole_workspace(&analyzer);
        assert!(!result.complete, "{result:?}");
    }

    impl brokk_bifrost_analysis::analyzer::semantic::ProgramSemanticsProvider
        for CrossEcosystemAnalyzer
    {
        fn current_artifact_source(
            &self,
            _: &ProjectFile,
            _: usize,
        ) -> Result<
            brokk_bifrost_analysis::analyzer::semantic::SemanticArtifactSourceOutcome<
                brokk_bifrost_analysis::analyzer::semantic::SemanticArtifactSourceSnapshot,
            >,
            brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
        > {
            unimplemented!()
        }
        fn materialize(
            &self,
            _: &ProjectFile,
            _: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
        ) -> Result<
            brokk_bifrost_analysis::analyzer::semantic::SemanticOutcome<
                std::sync::Arc<brokk_bifrost_analysis::analyzer::semantic::SemanticArtifact>,
            >,
            brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
        > {
            unimplemented!()
        }
    }

    impl brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer for CrossEcosystemAnalyzer {
        fn analyzer(&self) -> &dyn brokk_bifrost_analysis::analyzer::IAnalyzer {
            self
        }
        fn program_semantics_provider(
            &self,
        ) -> &dyn brokk_bifrost_analysis::analyzer::semantic::ProgramSemanticsProvider {
            self
        }
        fn import_analysis_provider(
            &self,
        ) -> Option<&dyn brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider>
        {
            Some(self)
        }
        fn type_hierarchy_provider(
            &self,
        ) -> Option<&dyn brokk_bifrost_analysis::analyzer::TypeHierarchyProvider> {
            None
        }
        fn type_alias_provider(
            &self,
        ) -> Option<&dyn brokk_bifrost_analysis::analyzer::TypeAliasProvider> {
            None
        }
        fn test_detection_provider(
            &self,
        ) -> Option<&dyn brokk_bifrost_analysis::analyzer::TestDetectionProvider> {
            None
        }
        fn update(
            &self,
            _: &BTreeSet<ProjectFile>,
            _: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
        ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
            unimplemented!()
        }
        fn update_all_with_progress(
            &self,
            _: Option<brokk_bifrost_analysis::analyzer::BuildProgress>,
        ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
            unimplemented!()
        }
        fn update_all_with_membership(
            &self,
            _: Option<brokk_bifrost_analysis::analyzer::BuildProgress>,
            _: std::sync::Arc<
                brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership,
            >,
        ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
            unimplemented!()
        }
        fn with_generation_membership(
            &self,
            _: std::sync::Arc<
                brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership,
            >,
        ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
            unimplemented!()
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
        fn clone_box(
            &self,
        ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
            unimplemented!()
        }
    }

    struct CrossEcosystemAnalyzer {
        inner: brokk_bifrost_analysis::analyzer::EmptyAnalyzer,
        files: Vec<ProjectFile>,
        app: ProjectFile,
        helper: ProjectFile,
        extra_edge: Option<(ProjectFile, ProjectFile)>,
        rust_build_observed: Option<std::sync::atomic::AtomicBool>,
    }

    impl brokk_bifrost_core::analyzer::CodeUnitIndex for CrossEcosystemAnalyzer {
        fn project(&self) -> &dyn brokk_bifrost_core::analyzer::project::Project {
            self.inner.project()
        }
        fn languages(&self) -> BTreeSet<brokk_bifrost_core::analyzer::Language> {
            if self.rust_build_observed.is_some() {
                return [brokk_bifrost_core::analyzer::Language::Rust]
                    .into_iter()
                    .collect();
            }
            [
                brokk_bifrost_core::analyzer::Language::Php,
                brokk_bifrost_core::analyzer::Language::JavaScript,
                brokk_bifrost_core::analyzer::Language::Python,
            ]
            .into_iter()
            .collect()
        }
        fn analyzed_files(&self) -> Vec<ProjectFile> {
            self.inner.analyzed_files()
        }
        fn declarations(
            &self,
            f: &ProjectFile,
        ) -> BTreeSet<brokk_bifrost_core::analyzer::model::CodeUnit> {
            self.inner.declarations(f)
        }
        fn all_declarations(
            &self,
        ) -> Box<dyn Iterator<Item = brokk_bifrost_core::analyzer::model::CodeUnit> + '_> {
            self.inner.all_declarations()
        }
        fn search_definitions(
            &self,
            p: &str,
            q: bool,
        ) -> BTreeSet<brokk_bifrost_core::analyzer::model::CodeUnit> {
            self.inner.search_definitions(p, q)
        }
        fn enclosing_code_unit(
            &self,
            f: &ProjectFile,
            r: &brokk_bifrost_core::analyzer::model::Range,
        ) -> Option<brokk_bifrost_core::analyzer::model::CodeUnit> {
            self.inner.enclosing_code_unit(f, r)
        }
        fn enclosing_code_unit_for_lines(
            &self,
            f: &ProjectFile,
            a: usize,
            b: usize,
        ) -> Option<brokk_bifrost_core::analyzer::model::CodeUnit> {
            self.inner.enclosing_code_unit_for_lines(f, a, b)
        }
        fn get_skeleton(
            &self,
            u: &brokk_bifrost_core::analyzer::model::CodeUnit,
        ) -> Option<String> {
            self.inner.get_skeleton(u)
        }
        fn get_skeleton_header(
            &self,
            u: &brokk_bifrost_core::analyzer::model::CodeUnit,
        ) -> Option<String> {
            self.inner.get_skeleton_header(u)
        }
        fn get_sources(
            &self,
            u: &brokk_bifrost_core::analyzer::model::CodeUnit,
            c: bool,
        ) -> BTreeSet<String> {
            self.inner.get_sources(u, c)
        }
    }
    impl brokk_bifrost_analysis::analyzer::IAnalyzer for CrossEcosystemAnalyzer {
        fn rust_declaration_placement_ready(&self) -> bool {
            false
        }
        fn ensure_resolution_for_languages_for_tool(
            &self,
            _: &[brokk_bifrost_analysis::analyzer::Language],
            build: &CancellationToken,
            _: &CancellationToken,
        ) -> Result<
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome,
            brokk_bifrost_analysis::analyzer::store::StoreError,
        > {
            let observed = self
                .rust_build_observed
                .as_ref()
                .expect("non-Rust file graph must not request resolution preparation");
            observed.store(build.is_cancelled(), std::sync::atomic::Ordering::SeqCst);
            Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Cancelled)
        }
        fn source_file_inventory(
            &self,
        ) -> brokk_bifrost_core::analyzer::query_batch::QueryBatch<ProjectFile> {
            brokk_bifrost_core::analyzer::query_batch::QueryBatch::complete(
                self.files.clone(),
                self.files.len(),
            )
        }
        fn import_analysis_provider(
            &self,
        ) -> Option<&dyn brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider>
        {
            Some(self)
        }
        fn update_with_listing(
            &self,
            _: &BTreeSet<ProjectFile>,
            _: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
        ) -> Self {
            unimplemented!()
        }
        fn update_all(&self) -> Self {
            unimplemented!()
        }
        fn is_access_expression(&self, _: &ProjectFile, _: usize, _: usize) -> bool {
            false
        }
        fn find_nearest_declaration(
            &self,
            _: &ProjectFile,
            _: usize,
            _: usize,
            _: &str,
        ) -> Option<brokk_bifrost_core::analyzer::model::DeclarationInfo> {
            None
        }
    }
    impl brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider for CrossEcosystemAnalyzer {
        fn imported_code_units_of(
            &self,
            _: &ProjectFile,
        ) -> std::sync::Arc<
            brokk_bifrost_core::retention_budget::Accounted<
                brokk_bifrost_core::hash::HashSet<brokk_bifrost_core::analyzer::model::CodeUnit>,
            >,
        > {
            brokk_bifrost_core::analyzer::capabilities::uncharged_imported_code_units(
                brokk_bifrost_core::hash::HashSet::default,
            )
        }
        fn referencing_files_of(
            &self,
            _: &ProjectFile,
        ) -> brokk_bifrost_core::hash::HashSet<ProjectFile> {
            Default::default()
        }
        fn workspace_imported_files_from_infos(
            &self,
            file: &ProjectFile,
            _: &[brokk_bifrost_core::analyzer::model::ImportInfo],
        ) -> brokk_bifrost_core::analyzer::capabilities::WorkspaceImportedFiles {
            brokk_bifrost_core::analyzer::capabilities::WorkspaceImportedFiles {
                files: if file == &self.app {
                    [self.helper.clone()].into_iter().collect()
                } else if let Some((source, target)) = &self.extra_edge
                    && file == source
                {
                    [target.clone()].into_iter().collect()
                } else {
                    Default::default()
                },
                gaps: Vec::new(),
            }
        }
    }
    // An empty analyzer with controlled inventory failure, so the empty-ecosystem
    // path is exercised without relying on filesystem permissions.
    #[cfg(unix)]
    struct FailingInventory(brokk_bifrost_analysis::analyzer::EmptyAnalyzer);

    #[cfg(unix)]
    impl brokk_bifrost_core::analyzer::CodeUnitIndex for FailingInventory {
        fn project(&self) -> &dyn brokk_bifrost_core::analyzer::project::Project {
            self.0.project()
        }
        fn languages(&self) -> BTreeSet<brokk_bifrost_core::analyzer::Language> {
            self.0.languages()
        }
        fn analyzed_files(&self) -> Vec<ProjectFile> {
            self.0.analyzed_files()
        }
        fn declarations(
            &self,
            f: &ProjectFile,
        ) -> BTreeSet<brokk_bifrost_core::analyzer::model::CodeUnit> {
            self.0.declarations(f)
        }
        fn all_declarations(
            &self,
        ) -> Box<dyn Iterator<Item = brokk_bifrost_core::analyzer::model::CodeUnit> + '_> {
            self.0.all_declarations()
        }
        fn search_definitions(
            &self,
            p: &str,
            q: bool,
        ) -> BTreeSet<brokk_bifrost_core::analyzer::model::CodeUnit> {
            self.0.search_definitions(p, q)
        }
        fn enclosing_code_unit(
            &self,
            f: &ProjectFile,
            r: &brokk_bifrost_core::analyzer::model::Range,
        ) -> Option<brokk_bifrost_core::analyzer::model::CodeUnit> {
            self.0.enclosing_code_unit(f, r)
        }
        fn enclosing_code_unit_for_lines(
            &self,
            f: &ProjectFile,
            a: usize,
            b: usize,
        ) -> Option<brokk_bifrost_core::analyzer::model::CodeUnit> {
            self.0.enclosing_code_unit_for_lines(f, a, b)
        }
        fn get_skeleton(
            &self,
            u: &brokk_bifrost_core::analyzer::model::CodeUnit,
        ) -> Option<String> {
            self.0.get_skeleton(u)
        }
        fn get_skeleton_header(
            &self,
            u: &brokk_bifrost_core::analyzer::model::CodeUnit,
        ) -> Option<String> {
            self.0.get_skeleton_header(u)
        }
        fn get_sources(
            &self,
            u: &brokk_bifrost_core::analyzer::model::CodeUnit,
            c: bool,
        ) -> BTreeSet<String> {
            self.0.get_sources(u, c)
        }
    }
    #[cfg(unix)]
    impl brokk_bifrost_analysis::analyzer::IAnalyzer for FailingInventory {
        fn begin_query(
            &self,
            c: &std::sync::Arc<brokk_bifrost_analysis::analyzer::AnalyzerQueryContext>,
        ) {
            self.0.begin_query(c)
        }
        fn end_query(
            &self,
            c: &std::sync::Arc<brokk_bifrost_analysis::analyzer::AnalyzerQueryContext>,
        ) {
            self.0.end_query(c)
        }
        fn source_file_inventory(
            &self,
        ) -> brokk_bifrost_core::analyzer::query_batch::QueryBatch<ProjectFile> {
            self.0
                .record_query_failure(brokk_bifrost_store::analyzer::store::StoreError::new(
                    "synthetic inventory failure",
                ));
            brokk_bifrost_core::analyzer::query_batch::QueryBatch::incomplete(Vec::new(), 0)
        }
        fn update_with_listing(
            &self,
            _: &BTreeSet<ProjectFile>,
            _: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
        ) -> Self {
            unimplemented!()
        }
        fn update_all(&self) -> Self {
            unimplemented!()
        }
        fn is_access_expression(&self, _: &ProjectFile, _: usize, _: usize) -> bool {
            false
        }
        fn find_nearest_declaration(
            &self,
            _: &ProjectFile,
            _: usize,
            _: usize,
            _: &str,
        ) -> Option<brokk_bifrost_core::analyzer::model::DeclarationInfo> {
            None
        }
    }

    /// Hide a directory behind a symlink inside the workspace root so the
    /// source inventory acquires omissions and reports itself uncertain
    /// (the #2744 fixture shape). Returns the outside directory, kept alive
    /// for the duration of the test, and asserts the inventory really is
    /// uncertain so a fixture/platform change fails loudly here.
    #[cfg(unix)]
    fn hide_directory_behind_symlink(
        root: &std::path::Path,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    ) -> tempfile::TempDir {
        let outside = tempfile::tempdir().expect("outside tempdir");
        std::os::unix::fs::symlink(outside.path(), root.join("linked"))
            .expect("symlink directory into workspace");
        let completion =
            brokk_bifrost_analysis::analyzer::i_analyzer::SourceInventoryPreflight::acquire(
                analyzer,
            )
            .completion;
        assert!(
            !completion.is_complete(),
            "symlink fixture must make the source inventory uncertain, got {completion:?}"
        );
        outside
    }

    #[test]
    #[cfg(unix)]
    fn incomplete_inventory_marks_empty_ecosystem_whole_workspace_incomplete() {
        let root = tempfile::tempdir().expect("workspace tempdir");
        let project = std::sync::Arc::new(
            brokk_bifrost_analysis::analyzer::FilesystemProject::new(root.path()).expect("project"),
        );
        let analyzer = FailingInventory(brokk_bifrost_analysis::analyzer::EmptyAnalyzer::new(
            project,
        ));
        let result = whole_workspace(&analyzer);
        assert!(
            result.files.is_empty() && result.edges.is_empty(),
            "{result:?}"
        );
        assert!(!result.complete, "{result:?}");
        assert_eq!(result.complete, result.incomplete.is_empty());
        assert!(
            result.incomplete.contains(&inventory_incomplete_entry()),
            "{result:?}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn incomplete_inventory_marks_whole_workspace_incomplete() {
        let built = rust_project();
        let workspace: WorkspaceAnalyzer = built.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let _outside = hide_directory_behind_symlink(built.root(), analyzer);
        let result = whole_workspace(analyzer);
        assert!(!result.complete, "{result:?}");
        let selected = scoped(analyzer, &["linked/"]);
        assert!(!selected.complete);
        assert!(
            selected
                .incomplete
                .iter()
                .any(|entry| result.incomplete.contains(entry)),
            "{selected:?}"
        );
        // A cancelled scoped request reads the inventory once, through the
        // request token, and fails closed instead of reporting partial gaps.
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let mut incomplete = Vec::new();
        brokk_bifrost_analysis::analyzer::selected_source_gaps::take_reverse_source_inventory_reads_for_test();
        assert_eq!(
            select_files(
                analyzer,
                &mut vec!["src/lib.rs"],
                vec!["linked/".to_owned()],
                &mut incomplete,
                &cancelled,
            ),
            Err(FileGraphError::Cancelled)
        );
        assert!(incomplete.is_empty(), "{incomplete:?}");
        assert_eq!(
            brokk_bifrost_analysis::analyzer::selected_source_gaps::take_reverse_source_inventory_reads_for_test(),
            1
        );

        // An incomplete inventory has no import gaps to describe.
        assert!(
            result.incomplete.contains(&ToolResultIncomplete {
                reason: ToolResultIncompleteReason::SemanticEvidenceIncomplete,
                detail: Some("workspace file dependency graph was incomplete".to_string()),
            }),
            "{result:?}"
        );
        assert!(!result.files.is_empty(), "{result:?}");
    }

    #[test]
    fn recorded_query_failure_folds_through_scope_read_completion() {
        let built = rust_project();
        let workspace: WorkspaceAnalyzer = built.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(analyzer);
        analyzer.record_query_failure(brokk_bifrost_store::analyzer::store::StoreError::new(
            "synthetic listing failure",
        ));
        let mut result = FileGraphResult {
            files: Vec::new(),
            edges: Vec::new(),
            complete: true,
            incomplete: Vec::new(),
            session_subset: None,
        };
        crate::searchtools::summaries::fold_root_read_gap(&mut result, &scope, None);
        assert!(!result.complete, "{result:?}");
        assert_eq!(result.complete, result.incomplete.is_empty());
    }

    /// Build a fresh workspace twice from one fixture: answer the graph cold
    /// (no `ensure_resolution_for_languages`), then on the second workspace
    /// ensure resolution first and answer again. Returns both results.
    fn cold_and_ensured(
        make: impl Fn() -> InlineTestProject,
    ) -> (FileGraphResult, FileGraphResult) {
        let cold_built = make().build();
        let cold_ws: WorkspaceAnalyzer = cold_built.workspace_analyzer(AnalyzerConfig::default());
        let cold = whole_workspace(cold_ws.analyzer());

        let warm_built = make().build();
        let warm_ws: WorkspaceAnalyzer = warm_built.workspace_analyzer(AnalyzerConfig::default());
        let languages: Vec<_> = warm_ws.analyzer().languages().into_iter().collect();
        let cancellation = CancellationToken::new();
        let outcome = warm_ws
            .ensure_resolution_for_languages(&languages, &cancellation, &cancellation)
            .expect("ensure resolution for languages");
        assert!(
            matches!(
                outcome,
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
            ),
            "ensured workspace must report Ready, got {outcome:?}"
        );
        let warm = whole_workspace(warm_ws.analyzer());
        (cold, warm)
    }

    /// The 11 language fixtures produce the same file graph cold and after
    /// resolution preparation, so `file_graph` does not force workspace-wide
    /// resolution. If a
    /// language later needs backfill for file edges, its readiness boundary
    /// must request that preparation instead of relying on a global gate.
    #[test]
    fn cold_graph_matches_ensured_graph_for_every_language() {
        type LanguageFixture = (&'static str, fn() -> InlineTestProject);
        let cases: Vec<LanguageFixture> = vec![
            ("rust", || {
                InlineTestProject::new()
                        .file(
                            "Cargo.toml",
                            "[package]\nname = \"cold_rust\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                        )
                        .file("src/lib.rs", "pub mod child;\npub use child::value;\n")
                        .file("src/child.rs", "pub fn value() -> u32 { 1 }\n")
            }),
            ("go", || {
                InlineTestProject::new()
                    .file("go.mod", "module example.com/x\n\ngo 1.21\n")
                    .file(
                        "main.go",
                        "package main\n\nimport \"example.com/x/b\"\n\nvar _ = b.B\n",
                    )
                    .file("other.go", "package main\n\nvar Other = 1\n")
                    .file("b/b.go", "package b\n\nconst B = 1\n")
                    .file("b/c.go", "package b\n\nconst C = 1\n")
            }),
            ("python", || {
                InlineTestProject::new()
                    .file("a.py", "import b\n\nx = b.y\n")
                    .file("b.py", "y = 1\n")
                    .file("isolate.py", "z = 2\n")
            }),
            ("java", || {
                InlineTestProject::new()
                    .file("p/A.java", "package p;\npublic class A {}\n")
                    .file("p/B.java", "package p;\npublic class B { A field; }\n")
                    .file(
                        "q/C.java",
                        "package q;\nimport p.A;\npublic class C { A field; }\n",
                    )
            }),
            ("kotlin", || {
                InlineTestProject::new()
                    .file("p/A.kt", "package p\nclass A\n")
                    .file("p/B.kt", "package p\nclass B(val a: A)\n")
                    .file("q/C.kt", "package q\nimport p.A\nclass C(val a: A)\n")
            }),
            ("scala", || {
                InlineTestProject::new()
                    .file("p/A.scala", "package p\nclass A\n")
                    .file("p/B.scala", "package p\nclass B(val a: A)\n")
                    .file("q/C.scala", "package q\nimport p.A\nclass C(val a: A)\n")
            }),
            ("cpp", || {
                InlineTestProject::new()
                    .file("b.h", "#pragma once\ninline int g() { return 1; }\n")
                    .file("a.cpp", "#include \"b.h\"\nint f() { return g(); }\n")
            }),
            ("csharp", || {
                InlineTestProject::new()
                    .file("B.cs", "namespace Lib { public class B {} }\n")
                    .file("A.cs", "using Lib;\npublic class A { public B Field; }\n")
            }),
            ("typescript", || {
                InlineTestProject::new()
                    .file("b.ts", "export const g = 1;\n")
                    .file("a.ts", "import { g } from \"./b\";\nexport const f = g;\n")
            }),
            ("php", || {
                InlineTestProject::new()
                    .file("target.php", "<?php\nfunction target() {}\n")
                    .file(
                        "plain.php",
                        "<?php\nfunction load_plain() { require 'target.php'; }\n",
                    )
            }),
            ("ruby", || {
                InlineTestProject::new()
                    .file("b.rb", "B_VALUE = 1\n")
                    .file("a.rb", "require_relative 'b'\n")
            }),
        ];
        let mut problems: Vec<String> = Vec::new();
        for (name, make) in cases {
            let (cold, warm) = cold_and_ensured(make);
            eprintln!(
                "PROBE {name} cold_complete={} cold_edges={:?} warm_complete={} warm_edges={:?}",
                cold.complete,
                edge_pairs(&cold),
                warm.complete,
                edge_pairs(&warm),
            );
            if cold.complete != warm.complete {
                problems.push(format!(
                    "{name}: cold complete={} != ensured complete={} (cold: {cold:?}; warm: {warm:?})",
                    cold.complete, warm.complete
                ));
            }
            if cold.files != warm.files {
                problems.push(format!(
                    "{name}: cold files {:?} != ensured files {:?}",
                    cold.files, warm.files
                ));
            }
            if edge_pairs(&cold) != edge_pairs(&warm) {
                problems.push(format!(
                    "{name}: cold edges {:?} != ensured edges {:?}",
                    edge_pairs(&cold),
                    edge_pairs(&warm)
                ));
            }
            if name == "php" {
                assert!(cold.complete && warm.complete, "{cold:?} {warm:?}");
            }
            if edge_pairs(&warm).is_empty() {
                problems.push(format!(
                    "{name}: fixture yields no edges even after resolution preparation (invalid fixture): {warm:?}"
                ));
            }
        }
        assert!(
            problems.is_empty(),
            "cold/ensured mismatches:\n{}",
            problems.join("\n")
        );
    }
}
