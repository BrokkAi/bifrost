//! Shared core of `compute_cyclomatic_complexity` and
//! `compute_cognitive_complexity` (#20348): selection of files, test
//! classification, structured per-function rows, deterministic ordering,
//! paging and the legacy Markdown `report`. Each tool supplies only its
//! scorer, its report wording and its default threshold ([`ComplexityTool`]).

use crate::code_quality::MAX_REPORT_LINES;
use crate::code_quality::ReportLines;
use crate::code_quality::append_ambiguous_path_notes;
use crate::code_quality::declared_functions_in_file;
use crate::searchtools::SCAN_USAGES_SCOPE_PATH_LIMIT;
use crate::searchtools::scan_usages::{
    bounded_scope_paths, format_invalid_path_selector, is_test_like_file,
};
use crate::searchtools::summaries::{ReadCompleted, SummaryIncompleteReason};
use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerQueryScope, IAnalyzer};
use brokk_bifrost_analysis::analyzer::primary_range;
use brokk_bifrost_analysis::analyzer::selected_source_gaps::scoped_source_gaps;
use brokk_bifrost_analysis::path_utils::{
    AmbiguousPathInput, WorkspaceFileResolver, WorkspacePathSelector,
};
use brokk_bifrost_core::analyzer::common::{language_for_target, languages_may_analyze};
use brokk_bifrost_core::analyzer::model::{
    CodeUnit, DeclarationId, Language, ParseCompleteness, ProjectFile, Range, SummaryFileProjection,
};
use brokk_bifrost_core::analyzer::test_paths;
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::path_utils::rel_path_string;
use brokk_bifrost_store::analyzer::store::StoreError;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

/// Arguments shared by both complexity tools.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ComplexityParams {
    /// Files, directories or globs (the `usage_graph.paths` selector
    /// vocabulary). Empty or omitted selects every analyzed workspace file.
    #[serde(default)]
    pub file_paths: Vec<String>,
    /// Functions scoring above this are flagged; values `<= 0` select the
    /// tool's default.
    #[serde(default)]
    pub threshold: i32,
    /// Keep functions classified as tests (default `false`).
    #[serde(default)]
    pub include_tests: bool,
    /// List every analyzed function instead of only those above `threshold`.
    #[serde(default)]
    pub include_all: bool,
    /// Rows per call. `None` returns every matching row; `Some(0)` is invalid.
    #[serde(default)]
    pub limit: Option<usize>,
    /// Rows skipped before the page starts.
    #[serde(default)]
    pub offset: usize,
}

/// One analyzed function. `declaration_id` is the exact `usage_graph` node id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct FunctionComplexityRow {
    #[schemars(with = "String")]
    pub declaration_id: DeclarationId,
    pub fqn: String,
    pub name: String,
    pub path: String,
    pub language: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// One-based line of the primary declaration range; null when unavailable.
    pub start_line: Option<usize>,
    pub end_line: Option<usize>,
    pub score: u32,
    pub exceeds_threshold: bool,
    /// Null when the test classification could not be read.
    pub is_test: Option<bool>,
}

impl FunctionComplexityRow {
    /// `(score desc, path, start_line [none last], declaration_id)`.
    fn cmp_rank(&self, other: &Self) -> Ordering {
        other
            .score
            .cmp(&self.score)
            .then_with(|| self.cmp_source_order(other))
    }

    /// `(path, start_line [none last], declaration_id)`: the order of the
    /// Markdown `report`, which lists a nested method after its enclosing one.
    fn cmp_source_order(&self, other: &Self) -> Ordering {
        self.path
            .cmp(&other.path)
            .then_with(|| match (self.start_line, other.start_line) {
                (Some(left), Some(right)) => left.cmp(&right),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => Ordering::Equal,
            })
            .then_with(|| self.declaration_id.cmp(&other.declaration_id))
    }
}

/// Counts over the whole selection, not the returned page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ComplexitySummary {
    /// Files the scorer ran on; `skipped_files` names those it could not
    /// fully score.
    pub files_analyzed: usize,
    /// Scored functions kept after test exclusion.
    pub functions_analyzed: usize,
    pub functions_over_threshold: usize,
    /// Functions dropped because `include_tests` is false.
    pub test_functions_excluded: usize,
    /// Functions the selection lists: all analyzed with `include_all`, else
    /// those over the threshold. Equals `page.total`.
    pub functions_matching: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ComplexityPage {
    pub offset: usize,
    pub returned: usize,
    pub total: usize,
    /// Pass as `offset` to read the next page; null on the last page.
    pub next_offset: Option<usize>,
    /// True exactly when `next_offset` is present.
    pub truncated: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ComplexityScope {
    pub whole_workspace: bool,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub paths: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub paths_omitted: Option<usize>,
    /// Selectors that name no workspace file or directory, and globs that
    /// match no workspace file. Marks the result incomplete: a scan of zero
    /// files proves nothing.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub unmatched_paths: Vec<String>,
    /// Selectors whose workspace path could not be classified; marks the
    /// result incomplete instead of proving absence.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub indeterminate_paths: Vec<String>,
    /// Selectors naming a path outside the workspace or in the
    /// analyzer-owned namespace (suffixed `(analyzer-owned <class> path)`);
    /// refused unread, so the result is incomplete instead of proving absence.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub refused_paths: Vec<String>,
    /// Blank selectors and uncompilable globs. They select nothing, so the
    /// result is incomplete.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub invalid_paths: Vec<String>,
}

/// Why a file was not (fully) scored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ComplexitySkipReason {
    /// An explicitly named file whose language this workspace has no analyzer for.
    UnsupportedLanguage,
    /// A file of a supported language that the selection covers (named, or
    /// under a glob, directory or the whole workspace) but the analyzer has not
    /// indexed.
    NoAnalyzer,
    /// The indexed source (or a declaration range into it) could not be read.
    SourceUnavailable,
    /// The scorer returned no score for a declared function.
    NotComputed,
    /// A function body exceeded the cyclomatic scan limit and was scored as 1.
    OversizedSource,
}

impl ComplexitySkipReason {
    /// The incompleteness a reason causes; `None` when the file simply is not
    /// code this analysis covers.
    fn incompleteness(self) -> Option<SummaryIncompleteReason> {
        match self {
            Self::UnsupportedLanguage => None,
            Self::NoAnalyzer | Self::NotComputed => {
                Some(SummaryIncompleteReason::StructureUnavailable)
            }
            Self::SourceUnavailable | Self::OversizedSource => {
                Some(SummaryIncompleteReason::SourceUnavailable)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ComplexitySkippedFile {
    pub path: String,
    pub reason: ComplexitySkipReason,
}

/// Result of both complexity tools.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ComplexityResult {
    /// Markdown list of functions above the threshold (at most
    /// `MAX_REPORT_LINES`), in path and line order.
    pub report: String,
    /// `report` was cut at its line cap, or `functions` omits matching rows
    /// (a later page remains, or a non-zero `offset` skipped earlier rows).
    pub truncated: bool,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub ambiguous_paths: Vec<AmbiguousPathInput>,
    /// Always serialized. `false` when any read behind the result failed or
    /// was refused, or a scored function is not a faithful score (#12929).
    pub complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incomplete_reason: Option<SummaryIncompleteReason>,
    /// Source inventory gaps that prevent a complete answer.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub incomplete_details: Vec<String>,
    pub functions: Vec<FunctionComplexityRow>,
    pub summary: ComplexitySummary,
    pub page: ComplexityPage,
    pub scope: ComplexityScope,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub skipped_files: Vec<ComplexitySkippedFile>,
}

crate::code_quality::impl_read_completed_report!(ComplexityResult);

/// What a scorer reads about one file before scoring it.
pub(crate) struct FileInventory {
    pub projection: Option<Arc<SummaryFileProjection>>,
    /// Non-synthetic functions in the file-local declaration inventory.
    pub functions: Vec<CodeUnit>,
}

pub(crate) struct ScoredUnit {
    pub unit: CodeUnit,
    /// `None` when the scorer produced no score for this declared function.
    pub score: Option<u32>,
    pub issue: Option<ComplexitySkipReason>,
}

/// Everything that differs between the two tools.
pub(crate) struct ComplexityTool {
    /// "Cyclomatic complexity"
    pub label: &'static str,
    /// Names the metric in "No methods exceeded the ... threshold of N."
    pub none_noun: &'static str,
    pub default_threshold: i32,
    pub score_file: fn(&dyn IAnalyzer, &ProjectFile, &FileInventory) -> Vec<ScoredUnit>,
    pub report_line: fn(&FunctionComplexityRow) -> String,
}

pub(crate) struct AssessedUnit {
    pub unit: CodeUnit,
    pub score: Option<u32>,
    pub is_test: Option<bool>,
    pub ranges: Vec<Range>,
}

/// One assessment owns all file-level completeness evidence for each metric.
pub(crate) struct FileAssessment {
    pub inventory: FileInventory,
    pub scores: Vec<AssessedUnit>,
    pub issues: BTreeSet<ComplexitySkipReason>,
    pub incomplete: Option<SummaryIncompleteReason>,
    pub excluded: usize,
    pub excluded_file: bool,
}

fn advisory_test_region(
    analyzer: &dyn IAnalyzer,
    unit: &CodeUnit,
) -> Result<bool, brokk_bifrost_analysis::analyzer::QueryReadIncomplete> {
    let _advisory = AnalyzerQueryScope::for_advisory_read(analyzer);
    analyzer.in_test_region(unit)
}

pub(crate) fn assess_file(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    score_file: fn(&dyn IAnalyzer, &ProjectFile, &FileInventory) -> Vec<ScoredUnit>,
    include_tests: bool,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> FileAssessment {
    let query = AnalyzerQueryScope::with_optional_cancellation(analyzer, cancellation);
    let rel_path = rel_path_string(file);
    let file_is_test = {
        let _advisory = AnalyzerQueryScope::for_advisory_read(analyzer);
        is_test_like_file(analyzer, file, &rel_path, file.language())
    };
    let mut test_failures = Vec::new();
    if let Err(reason) = &file_is_test
        && !include_tests
    {
        test_failures.push(reason.clone());
    }
    let excluded_file = matches!(file_is_test, Ok(true)) && !include_tests;
    let read_inventory = || {
        let projection = analyzer.summary_file_projection(file);
        FileInventory {
            functions: declared_functions_in_file(analyzer, file, projection.as_deref()),
            projection,
        }
    };
    let inventory = if excluded_file {
        let _classification = AnalyzerQueryScope::capturing_candidate_classification(analyzer);
        read_inventory()
    } else {
        read_inventory()
    };
    let mut result = FileAssessment {
        excluded: if excluded_file {
            inventory.functions.len()
        } else {
            0
        },
        inventory,
        scores: Vec::new(),
        issues: BTreeSet::new(),
        incomplete: None,
        excluded_file,
    };
    if !excluded_file {
        if analyzer.parse_completeness(file) != ParseCompleteness::Complete {
            result.issues.insert(ComplexitySkipReason::NotComputed);
        }
        let source = analyzer.indexed_source(file);
        if source.is_none() {
            result
                .issues
                .insert(ComplexitySkipReason::SourceUnavailable);
        }
        let mut seen = HashSet::new();
        for scored in score_file(analyzer, file, &result.inventory) {
            let ScoredUnit { unit, score, issue } = scored;
            if unit.is_synthetic() || !unit.is_function() || !seen.insert(unit.clone()) {
                continue;
            }
            let is_test = match &file_is_test {
                Ok(true) => Some(true),
                known => match advisory_test_region(analyzer, &unit) {
                    Ok(true) => Some(true),
                    Ok(false) => known.as_ref().ok().map(|_| false),
                    Err(reason) => {
                        if !include_tests {
                            test_failures.push(reason);
                        }
                        None
                    }
                },
            };
            if is_test == Some(true) && !include_tests {
                result.excluded += 1;
                continue;
            }
            let ranges = result
                .inventory
                .projection
                .as_ref()
                .and_then(|projection| projection.ranges.get(&unit))
                .cloned()
                .unwrap_or_else(|| analyzer.ranges(&unit));
            if primary_range(&ranges).is_none_or(|range| {
                source
                    .as_deref()
                    .is_none_or(|source| source.get(range.start_byte..range.end_byte).is_none())
            }) {
                result
                    .issues
                    .insert(ComplexitySkipReason::SourceUnavailable);
            }
            let score = if ranges.len() > 1 {
                // A single identity can represent several physical functions.
                // Neither an aggregate nor a primary-only score is exact.
                result.issues.insert(ComplexitySkipReason::NotComputed);
                None
            } else {
                score
            };
            if let Some(issue) = issue {
                result.issues.insert(issue);
            }
            if score.is_none() && issue.is_none() {
                result.issues.insert(ComplexitySkipReason::NotComputed);
            }
            result.scores.push(AssessedUnit {
                unit,
                score,
                is_test,
                ranges,
            });
        }
        // A missing score for an in-scope declaration makes the file incomplete.
        for unit in result
            .inventory
            .functions
            .iter()
            .filter(|unit| !seen.contains(*unit))
        {
            let is_test = match &file_is_test {
                Ok(true) => Some(true),
                known => match advisory_test_region(analyzer, unit) {
                    Ok(true) => Some(true),
                    Ok(false) => known.as_ref().ok().map(|_| false),
                    Err(reason) => {
                        if !include_tests {
                            test_failures.push(reason);
                        }
                        None
                    }
                },
            };
            if is_test == Some(true) && !include_tests {
                result.excluded += 1;
            } else {
                result.issues.insert(ComplexitySkipReason::NotComputed);
            }
        }
    }
    for reason in test_failures {
        analyzer.record_query_incomplete(reason);
    }
    crate::searchtools::summaries::fold_read_completion(
        &mut result.incomplete,
        &query,
        cancellation,
    );
    if let Some(reason) = stop_reason(cancellation) {
        result.incomplete.get_or_insert(reason);
    }
    if result.incomplete.is_none() {
        result.incomplete = result
            .issues
            .iter()
            .find_map(|issue| issue.incompleteness());
    }
    result
}

fn stop_reason(cancellation: Option<&CancellationToken>) -> Option<SummaryIncompleteReason> {
    let token = cancellation?;
    if !token.is_cancelled() {
        return None;
    }
    Some(if token.is_timed_out() {
        SummaryIncompleteReason::TimeBudget
    } else {
        SummaryIncompleteReason::Cancelled
    })
}

struct Selection {
    files: Vec<ProjectFile>,
    scope: ComplexityScope,
    ambiguous_paths: Vec<AmbiguousPathInput>,
    skipped: BTreeSet<(String, ComplexitySkipReason)>,
    /// Set when any selector selected nothing it could vouch for: the answer
    /// covers fewer files than the caller asked about.
    incomplete: Option<SummaryIncompleteReason>,
    details: Vec<String>,
    details_omitted: bool,
}

/// Drop repeated entries, keeping the first occurrence of each in order.
fn dedup_in_order(list: &mut Vec<String>) {
    let mut seen: HashSet<String> = HashSet::new();
    list.retain(|item| seen.insert(item.clone()));
}

/// What the workspace listing says about the files a request selects.
struct ListedFiles {
    /// Files the analyzer may have indexed: the extension of a listed file
    /// belongs to an active language, or it is an unclaimed extension an
    /// include-claiming language (C++) reads. Over-approximates, so it only
    /// sizes the candidates handed to `retain_analyzed`; it never makes a file
    /// a result or a skipped file.
    may_be_indexed: BTreeSet<ProjectFile>,
    /// Files the project assigns to an active language by extension (and does
    /// not ignore). A file here that the analyzer did not index is reported
    /// `no_analyzer`. An extensionless file no analyzer indexed is not
    /// reported, because the listing cannot tell an unindexed header from a
    /// `Makefile`.
    by_extension: BTreeSet<ProjectFile>,
}

/// Workspace files that `matches` selects, from the workspace listing. The
/// listing, not the analyzed set, is the universe: a glob is well formed
/// whatever it names, so the only way to learn that it selects nothing is to
/// try it against the listing, and a file the listing holds but the analyzer
/// did not index is still selected by the request. A glob that matches no
/// listed file is reported unmatched; a failed listing is incomplete, never
/// "selects nothing".
fn listed_files(
    analyzer: &dyn IAnalyzer,
    languages: &BTreeSet<Language>,
    mut pending_globs: Vec<(String, WorkspacePathSelector)>,
    matches: impl Fn(&str) -> bool,
    scope: &mut ComplexityScope,
    incomplete: &mut Option<SummaryIncompleteReason>,
    cancellation: Option<&CancellationToken>,
) -> ListedFiles {
    let mut listed = ListedFiles {
        may_be_indexed: BTreeSet::new(),
        by_extension: BTreeSet::new(),
    };
    let listing = match analyzer.project().all_files_shared() {
        Ok(listing) => listing,
        Err(error) => {
            analyzer.record_query_failure(StoreError::new(error.to_string()));
            *incomplete = Some(SummaryIncompleteReason::SourceUnavailable);
            return listed;
        }
    };
    for file in listing.iter() {
        if let Some(reason) = stop_reason(cancellation) {
            *incomplete = Some(reason);
            return listed;
        }
        let rel = rel_path_string(file);
        pending_globs.retain(|(_, matcher)| !matcher.matches(&rel));
        if languages_may_analyze(languages, file) && matches(&rel) {
            listed.may_be_indexed.insert(file.clone());
        }
    }
    for (selector, _) in pending_globs {
        scope.unmatched_paths.push(selector);
        *incomplete = Some(SummaryIncompleteReason::SourceUnavailable);
    }
    for language in languages {
        match analyzer
            .project()
            .analyzable_files_from(&listing, *language)
        {
            Ok(analyzable) => listed.by_extension.extend(
                analyzable
                    .into_iter()
                    .filter(|file| matches(&rel_path_string(file))),
            ),
            Err(error) => {
                analyzer.record_query_failure(StoreError::new(error.to_string()));
                *incomplete = Some(SummaryIncompleteReason::SourceUnavailable);
            }
        }
    }
    listed
}

fn select_files(
    analyzer: &dyn IAnalyzer,
    file_paths: &[String],
    include_tests: bool,
    cancellation: Option<&CancellationToken>,
) -> Selection {
    let whole_workspace = file_paths.is_empty();
    if let Some(reason) = stop_reason(cancellation) {
        return Selection {
            files: Vec::new(),
            scope: ComplexityScope {
                whole_workspace,
                ..Default::default()
            },
            ambiguous_paths: Vec::new(),
            skipped: BTreeSet::new(),
            incomplete: Some(reason),
            details: Vec::new(),
            details_omitted: false,
        };
    }
    let resolver = WorkspaceFileResolver::for_analyzer(analyzer);
    let languages = analyzer.languages();
    let mut scope = ComplexityScope {
        whole_workspace,
        ..ComplexityScope::default()
    };
    let mut ambiguous_paths: Vec<AmbiguousPathInput> = Vec::new();
    let mut skipped = BTreeSet::new();
    let mut incomplete = None;
    // Files the caller named, and the glob and directory matchers, which the
    // workspace listing resolves.
    let mut named_files: BTreeSet<ProjectFile> = BTreeSet::new();
    let mut pattern_matchers: Vec<WorkspacePathSelector> = Vec::new();
    let mut pending_globs: Vec<(String, WorkspacePathSelector)> = Vec::new();
    let mut scope_paths: Vec<String> = Vec::new();
    let mut gap_matchers: Vec<WorkspacePathSelector> = Vec::new();
    for raw in file_paths {
        if let Some(reason) = stop_reason(cancellation) {
            incomplete = Some(reason);
            break;
        }
        let selector = raw.trim().to_string();
        let mut note_scope = |path: &str| {
            scope_paths.push(path.to_string());
        };
        // Every variant is handled here on purpose: a new selector kind must
        // decide whether it selects files and whether it is incomplete.
        match resolver.classify_selector(&selector) {
            WorkspacePathSelector::Glob(glob) => {
                note_scope(glob.as_str());
                let matcher = WorkspacePathSelector::Glob(glob);
                pending_globs.push((selector, matcher.clone()));
                gap_matchers.push(matcher.clone());
                pattern_matchers.push(matcher);
            }
            WorkspacePathSelector::Files(paths) => {
                gap_matchers.push(WorkspacePathSelector::Files(paths.clone()));
                for path in &paths {
                    note_scope(path);
                    named_files.insert(ProjectFile::new(analyzer.project().root(), path));
                }
                if paths.len() > 1 && !ambiguous_paths.iter().any(|item| item.input == selector) {
                    ambiguous_paths.push(AmbiguousPathInput {
                        input: selector,
                        matches: paths,
                    });
                }
            }
            WorkspacePathSelector::Directory(prefix) => {
                // The workspace root's prefix is empty; the caller's own
                // spelling is the honest answer for it.
                note_scope(if prefix.is_empty() {
                    &selector
                } else {
                    &prefix
                });
                let matcher = WorkspacePathSelector::Directory(prefix);
                gap_matchers.push(matcher.clone());
                pattern_matchers.push(matcher);
            }
            WorkspacePathSelector::Invalid => {
                scope
                    .invalid_paths
                    .push(format_invalid_path_selector(raw, &selector));
                incomplete = Some(SummaryIncompleteReason::SourceUnavailable);
            }
            WorkspacePathSelector::Unmatched => {
                note_scope(&selector);
                scope.unmatched_paths.push(selector);
                incomplete = Some(SummaryIncompleteReason::SourceUnavailable);
            }
            WorkspacePathSelector::Refused => {
                note_scope(&selector);
                scope.refused_paths.push(selector);
                incomplete = Some(SummaryIncompleteReason::SourceUnavailable);
            }
            WorkspacePathSelector::AnalyzerOwned(class) => {
                note_scope(&selector);
                scope
                    .refused_paths
                    .push(format!("{selector} (analyzer-owned {class} path)"));
                incomplete = Some(SummaryIncompleteReason::SourceUnavailable);
            }
            WorkspacePathSelector::Indeterminate => {
                note_scope(&selector);
                scope.indeterminate_paths.push(selector);
                incomplete = Some(SummaryIncompleteReason::SourceUnavailable);
            }
        }
    }
    dedup_in_order(&mut scope_paths);
    (scope.paths, scope.paths_omitted) =
        bounded_scope_paths(scope_paths.iter().map(String::as_str));

    let mut details = BTreeSet::new();
    let mut details_omitted = false;
    if let Some(reason) = stop_reason(cancellation) {
        incomplete = Some(reason);
    } else {
        for source in scoped_source_gaps(analyzer, |path| {
            (whole_workspace || gap_matchers.iter().any(|matcher| matcher.matches(path)))
                && (include_tests
                    || !test_paths::is_test_like_path(
                        path,
                        ProjectFile::new(analyzer.project().root(), path).language(),
                    ))
        }) {
            details.insert(source.message());
            if details.len() > SCAN_USAGES_SCOPE_PATH_LIMIT {
                details.pop_last();
                details_omitted = true;
            }
        }
        if !details.is_empty() {
            incomplete = Some(SummaryIncompleteReason::SourceUnavailable);
        }
    }
    let (details, _) = bounded_scope_paths(details.iter().map(String::as_str));

    // A live explicit source subset is the universe of this session: a
    // physical file outside it must not be accepted as an empty selection.
    if !whole_workspace
        && brokk_bifrost_analysis::analyzer::session_subset(analyzer).is_some()
        && stop_reason(cancellation).is_none()
    {
        match analyzer.project().all_files_shared() {
            Ok(listing) => {
                let selected: BTreeSet<_> = listing.iter().map(rel_path_string).collect();
                named_files.retain(|file| {
                    let path = rel_path_string(file);
                    if selected.contains(&path) {
                        true
                    } else {
                        scope.unmatched_paths.push(path);
                        incomplete = Some(SummaryIncompleteReason::SourceUnavailable);
                        false
                    }
                });
                for matcher in &pattern_matchers {
                    if let WorkspacePathSelector::Directory(prefix) = matcher
                        && !selected.iter().any(|path| matcher.matches(path))
                    {
                        scope.unmatched_paths.push(prefix.clone());
                        incomplete = Some(SummaryIncompleteReason::SourceUnavailable);
                    }
                }
            }
            Err(error) => {
                analyzer.record_query_failure(StoreError::new(error.to_string()));
                incomplete = Some(SummaryIncompleteReason::SourceUnavailable);
            }
        }
    }

    let files: Vec<ProjectFile> = if let Some(reason) = stop_reason(cancellation) {
        incomplete = Some(reason);
        Vec::new()
    } else if whole_workspace {
        // Every analyzed file, plus a report of the supported-language files
        // the analyzer left out.
        let analyzed = analyzer.get_analyzed_files();
        for file in listed_files(
            analyzer,
            &languages,
            Vec::new(),
            |_| true,
            &mut scope,
            &mut incomplete,
            cancellation,
        )
        .by_extension
        {
            if !analyzed.contains(&file)
                && (include_tests
                    || !test_paths::is_test_like_path(&rel_path_string(&file), file.language()))
            {
                skipped.insert((rel_path_string(&file), ComplexitySkipReason::NoAnalyzer));
            }
        }
        analyzed.into_iter().collect()
    } else {
        // A request with named files, globs and directories asks the analyzer
        // about those candidates only, never about the whole workspace: its
        // cost follows the request (#1738).
        let listed = if pattern_matchers.is_empty() {
            ListedFiles {
                may_be_indexed: BTreeSet::new(),
                by_extension: BTreeSet::new(),
            }
        } else {
            listed_files(
                analyzer,
                &languages,
                pending_globs,
                |rel| pattern_matchers.iter().any(|matcher| matcher.matches(rel)),
                &mut scope,
                &mut incomplete,
                cancellation,
            )
        };
        let all_candidates: Vec<ProjectFile> = named_files
            .iter()
            .chain(&listed.may_be_indexed)
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let indexed: BTreeSet<ProjectFile> = if all_candidates.is_empty() {
            BTreeSet::new()
        } else {
            analyzer
                .retain_analyzed(&all_candidates)
                .into_iter()
                .collect()
        };
        // A directory or glob silently passes over non-code files; a file the
        // caller named is answered.
        for file in named_files.iter().filter(|file| !indexed.contains(*file)) {
            let reason = if languages.contains(&Language::from_path(file.rel_path())) {
                ComplexitySkipReason::NoAnalyzer
            } else {
                ComplexitySkipReason::UnsupportedLanguage
            };
            if reason != ComplexitySkipReason::NoAnalyzer
                || include_tests
                || !test_paths::is_test_like_path(&rel_path_string(file), file.language())
            {
                skipped.insert((rel_path_string(file), reason));
            }
        }
        for file in listed
            .by_extension
            .iter()
            .filter(|file| !indexed.contains(*file))
            .filter(|file| {
                include_tests
                    || !test_paths::is_test_like_path(&rel_path_string(file), file.language())
            })
        {
            skipped.insert((rel_path_string(file), ComplexitySkipReason::NoAnalyzer));
        }
        indexed.into_iter().collect()
    };
    for list in [
        &mut scope.unmatched_paths,
        &mut scope.refused_paths,
        &mut scope.indeterminate_paths,
        &mut scope.invalid_paths,
    ] {
        dedup_in_order(list);
    }
    Selection {
        files,
        scope,
        ambiguous_paths,
        skipped,
        incomplete,
        details,
        details_omitted,
    }
}

/// Run `tool` over the selection in `params`. `Err` is an invalid argument.
pub(crate) fn complexity_report(
    analyzer: &dyn IAnalyzer,
    params: ComplexityParams,
    tool: &ComplexityTool,
    cancellation: Option<&CancellationToken>,
) -> Result<ComplexityResult, String> {
    if params.limit == Some(0) {
        return Err(
            "`limit` must be at least 1; omit `limit` to return every matching function".into(),
        );
    }
    let ambient = if cancellation.is_none() {
        analyzer.active_query_cancellation()
    } else {
        None
    };
    let cancellation = cancellation.or(ambient.as_ref());
    // The analyzer's own refused read (cancellation, time budget, a store
    // failure) is folded into the result by `with_read_completion` first and
    // names the cause. The incompleteness derived here from skipped files and
    // selectors is a consequence, so it only fills in when no read refused;
    // `skipped_files` and `scope` keep every per-file and per-selector detail.
    let mut derived_incomplete = None;
    let mut result = crate::code_quality::with_read_completion(analyzer, || {
        let (result, derived) = build_result(analyzer, params, tool, cancellation);
        derived_incomplete = derived;
        result
    });
    if let Some(reason) = derived_incomplete {
        result.mark_read_incomplete(reason);
    }
    let stopped = stop_reason(cancellation);
    let reason = match (result.incomplete_reason, stopped) {
        (Some(SummaryIncompleteReason::TimeBudget), _)
        | (_, Some(SummaryIncompleteReason::TimeBudget)) => {
            Some(SummaryIncompleteReason::TimeBudget)
        }
        (Some(SummaryIncompleteReason::Cancelled), _)
        | (_, Some(SummaryIncompleteReason::Cancelled)) => Some(SummaryIncompleteReason::Cancelled),
        _ => None,
    };
    if let Some(reason) = reason {
        result.mark_read_incomplete(reason);
        result.incomplete_reason = Some(reason);
        result.functions.clear();
        result.summary = ComplexitySummary::default();
        result.skipped_files.clear();
        result.ambiguous_paths.clear();
        result.incomplete_details.clear();
        result.page = ComplexityPage::default();
        result.report = if reason == SummaryIncompleteReason::TimeBudget {
            "Complexity scan timed out."
        } else {
            "Complexity scan cancelled."
        }
        .into();
        result.truncated = false;
    }
    Ok(result)
}

fn build_result(
    analyzer: &dyn IAnalyzer,
    params: ComplexityParams,
    tool: &ComplexityTool,
    cancellation: Option<&CancellationToken>,
) -> (ComplexityResult, Option<SummaryIncompleteReason>) {
    let threshold = if params.threshold > 0 {
        params.threshold
    } else {
        tool.default_threshold
    };
    let Selection {
        files,
        scope,
        ambiguous_paths,
        mut skipped,
        incomplete: scope_incomplete,
        details,
        details_omitted,
    } = select_files(
        analyzer,
        &params.file_paths,
        params.include_tests,
        cancellation,
    );

    let mut summary = ComplexitySummary::default();
    let mut file_incomplete = None;
    let mut rows: Vec<FunctionComplexityRow> = Vec::new();
    for file in &files {
        if let Some(reason) = stop_reason(cancellation) {
            file_incomplete = Some(reason);
            break;
        }
        let rel_path = rel_path_string(file);
        let assessment = assess_file(
            analyzer,
            file,
            tool.score_file,
            params.include_tests,
            cancellation,
        );
        if matches!(
            assessment.incomplete,
            Some(SummaryIncompleteReason::Cancelled | SummaryIncompleteReason::TimeBudget)
        ) {
            file_incomplete = assessment.incomplete;
            break;
        }
        skipped.extend(
            assessment
                .issues
                .iter()
                .map(|reason| (rel_path.clone(), *reason)),
        );
        file_incomplete = file_incomplete.or(assessment.incomplete);
        summary.test_functions_excluded += assessment.excluded;
        if assessment.excluded_file {
            continue;
        }
        summary.files_analyzed += 1;
        for assessed in assessment.scores {
            let Some(score) = assessed.score else {
                continue;
            };
            summary.functions_analyzed += 1;
            let exceeds_threshold = (score as i32) > threshold;
            summary.functions_over_threshold += usize::from(exceeds_threshold);
            if exceeds_threshold || params.include_all {
                rows.push(function_row(
                    &assessed.unit,
                    &assessed.ranges,
                    &rel_path,
                    score,
                    exceeds_threshold,
                    assessed.is_test,
                ));
            }
        }
    }
    if let Some(reason) = stop_reason(cancellation) {
        file_incomplete = Some(reason);
        rows.clear();
    } else {
        rows.sort_by(FunctionComplexityRow::cmp_rank);
    }
    summary.functions_matching = rows.len();

    let skipped_files: Vec<ComplexitySkippedFile> = skipped
        .into_iter()
        .map(|(path, reason)| ComplexitySkippedFile { path, reason })
        .collect();
    let incompleteness = file_incomplete
        .filter(|reason| {
            matches!(
                reason,
                SummaryIncompleteReason::Cancelled | SummaryIncompleteReason::TimeBudget
            )
        })
        .or_else(|| {
            skipped_files
                .iter()
                .find_map(|skipped| skipped.reason.incompleteness())
        })
        .or(file_incomplete)
        .or(scope_incomplete);

    let total = rows.len();
    let offset = params.offset.min(total);
    let end = params
        .limit
        .map_or(total, |limit| offset.saturating_add(limit).min(total));
    let page = ComplexityPage {
        offset: params.offset,
        returned: end - offset,
        total,
        next_offset: (end < total).then_some(end),
        truncated: end < total,
    };

    let (report, report_truncated) = render_report(
        tool,
        threshold,
        &ambiguous_paths,
        &rows,
        &page,
        // A file with several skip reasons is still one file.
        skipped_files
            .iter()
            .map(|skipped| skipped.path.as_str())
            .collect::<HashSet<_>>()
            .len(),
        (&details, details_omitted),
    );
    let functions = rows.drain(offset..end).collect();
    let result = ComplexityResult {
        report,
        truncated: report_truncated || page.returned < page.total,
        ambiguous_paths,
        complete: true,
        incomplete_reason: None,
        incomplete_details: details,
        functions,
        summary,
        page,
        scope,
        skipped_files,
    };
    (result, incompleteness)
}

fn function_row(
    unit: &CodeUnit,
    ranges: &[Range],
    rel_path: &str,
    score: u32,
    exceeds_threshold: bool,
    is_test: Option<bool>,
) -> FunctionComplexityRow {
    // Declaration lines are one-based; a zero line is a producer's "unknown".
    let range = primary_range(ranges).filter(|range| range.start_line > 0);
    FunctionComplexityRow {
        declaration_id: unit.declaration_id(),
        fqn: unit.fq_name(),
        name: unit.identifier().to_string(),
        path: rel_path.to_string(),
        language: language_for_target(unit).config_label().to_string(),
        kind: unit.kind().display_lowercase().to_string(),
        signature: unit.signature().map(str::to_string),
        start_line: range.map(|range| range.start_line),
        end_line: range.map(|range| range.end_line),
        score,
        exceeds_threshold,
        is_test,
    }
}

/// The legacy Markdown list: flagged functions only, in path and line order.
fn render_report(
    tool: &ComplexityTool,
    threshold: i32,
    ambiguous_paths: &[AmbiguousPathInput],
    rows: &[FunctionComplexityRow],
    page: &ComplexityPage,
    skipped_files: usize,
    details: (&[String], bool),
) -> (String, bool) {
    let (details, details_omitted) = details;
    let mut lines = ReportLines::new();
    lines.line(format!("{} (threshold: {threshold}):", tool.label));
    append_ambiguous_path_notes(&mut lines, ambiguous_paths);
    debug_assert!(lines.len() > 0);
    let mut flagged_rendered = 0usize;
    let mut report_full = false;
    let mut flagged: Vec<&FunctionComplexityRow> =
        rows.iter().filter(|row| row.exceeds_threshold).collect();
    flagged.sort_by(|left, right| left.cmp_source_order(right));
    for row in flagged {
        if flagged_rendered >= MAX_REPORT_LINES.saturating_sub(details.len()) {
            report_full = true;
            break;
        }
        lines.line((tool.report_line)(row));
        flagged_rendered += 1;
    }
    if report_full {
        lines.line(format!(
            "(report truncated after {flagged_rendered} flagged functions)"
        ));
    }
    let mut report = if flagged_rendered > 0 {
        lines.build()
    } else {
        format!(
            "No methods exceeded the {} threshold of {threshold}.",
            tool.none_noun
        )
    };
    if let Some(next_offset) = page.next_offset {
        report.push_str(&format!(
            "\n(rows paged: returned {} of {} matching functions; next_offset {next_offset})",
            page.returned, page.total
        ));
    }
    if skipped_files > 0 {
        report.push_str(&format!(
            "\n({skipped_files} file(s) not fully scored; see skipped_files)"
        ));
    }
    for detail in details {
        report.push_str("\n- ");
        report.push_str(detail);
    }
    if details_omitted {
        report.push_str("\n(additional incomplete details omitted)");
    }
    (report, report_full || details_omitted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::code_quality::{compute_cognitive_complexity, compute_cyclomatic_complexity};
    use crate::searchtools::{UsageGraphParams, usage_graph};
    use brokk_bifrost_analysis::CodeUnitIndex as _;
    use brokk_bifrost_analysis::MultiAnalyzer;
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_analysis::test_support::AnalyzerFixture;
    use brokk_bifrost_analysis::test_support::no_host_jdk_config;
    use brokk_bifrost_core::analyzer::project::{FileSetProject, Project};
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
    use brokk_bifrost_test_macros::hardwon;
    use std::collections::BTreeSet;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    type Run = fn(&dyn IAnalyzer, ComplexityParams) -> Result<ComplexityResult, String>;
    const TOOLS: [(&str, Run); 2] = [
        ("cyclomatic", compute_cyclomatic_complexity),
        ("cognitive", compute_cognitive_complexity),
    ];

    const BRANCHY_RS: &str = "pub fn busy(a: bool, b: bool) -> i32 {\n    if a && b { 1 } else if a { 2 } else { 3 }\n}\n\npub fn flat() -> i32 {\n    1\n}\n";
    /// Indexing is keyed by content, so an unindexed file must not repeat the
    /// bytes of an indexed one.
    const UNINDEXED_RS: &str = "pub fn busy(a: bool, b: bool) -> i32 {\n    if a && b { 1 } else if a { 2 } else { 3 }\n}\n\npub fn flat() -> i32 {\n    1\n}\n// not indexed\n";
    const OVERLOADS_JAVA: &str = "package app;\npublic class Main {\n    void a(int x) {\n        if (x > 0) {}\n    }\n    void a(String s) {\n        if (s == null) {}\n        if (s.isEmpty()) {}\n        while (true) {}\n    }\n}\n";
    const PY: &str = "def py_fn(a):\n    if a:\n        return 1\n    return 2\n";
    const GO: &str =
        "package main\n\nfunc goFn(a int) int {\n\tif a > 0 {\n\t\treturn 1\n\t}\n\treturn 2\n}\n";

    fn multi_language() -> AnalyzerFixture {
        AnalyzerFixture::new(&[
            ("src/lib.rs", BRANCHY_RS),
            ("app/Main.java", OVERLOADS_JAVA),
            ("pkg/mod.py", PY),
            ("cmd/main.go", GO),
        ])
    }

    fn all_rows() -> ComplexityParams {
        ComplexityParams {
            include_all: true,
            include_tests: true,
            ..ComplexityParams::default()
        }
    }

    fn ids(result: &ComplexityResult) -> BTreeSet<String> {
        result
            .functions
            .iter()
            .map(|row| row.declaration_id.as_str().to_string())
            .collect()
    }

    fn run(tool: Run, fixture: &AnalyzerFixture, params: ComplexityParams) -> ComplexityResult {
        tool(fixture.analyzer.analyzer(), params).expect("valid arguments")
    }

    struct IndeterminateSelectorProject {
        inner: FileSetProject,
        indeterminate_path: PathBuf,
    }

    impl Project for IndeterminateSelectorProject {
        fn root(&self) -> &Path {
            self.inner.root()
        }

        fn analyzer_languages(&self) -> BTreeSet<Language> {
            self.inner.analyzer_languages()
        }

        fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
            self.inner.all_files()
        }

        fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
            self.inner.analyzable_files(language)
        }

        fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
            self.inner.file_by_rel_path(rel_path)
        }

        fn ignore_rules_digest(&self) -> io::Result<[u8; 32]> {
            self.inner.ignore_rules_digest()
        }

        fn lookup_literal(&self, rel_path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
            if rel_path == self.indeterminate_path {
                (None, WorkspacePathKind::Indeterminate)
            } else {
                self.inner.lookup_literal(rel_path)
            }
        }
    }

    #[test]
    fn indeterminate_selector_is_reported_incomplete() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().to_path_buf();
        std::fs::create_dir_all(root.join("src")).expect("create source directory");
        std::fs::write(root.join("src/lib.rs"), BRANCHY_RS).expect("write source");
        let selector = PathBuf::from("unknown.rs");
        let project = Arc::new(IndeterminateSelectorProject {
            inner: FileSetProject::from_listing(root, [PathBuf::from("src/lib.rs")], Vec::new()),
            indeterminate_path: selector.clone(),
        });
        assert_eq!(
            project.lookup_literal(&selector).1,
            WorkspacePathKind::Indeterminate
        );
        let analyzer = WorkspaceAnalyzer::build_ephemeral_footgun(project, no_host_jdk_config())
            .expect("build workspace analyzer");

        for (name, tool) in TOOLS {
            let result = tool(
                analyzer.analyzer(),
                ComplexityParams {
                    file_paths: vec![selector.to_string_lossy().into_owned()],
                    ..ComplexityParams::default()
                },
            )
            .expect("valid arguments");
            assert_eq!(result.scope.indeterminate_paths, ["unknown.rs"], "{name}");
            assert!(
                result.scope.unmatched_paths.is_empty(),
                "{name}: {result:?}"
            );
            assert!(!result.complete, "{name}: {result:?}");
            assert_eq!(
                result.incomplete_reason,
                Some(SummaryIncompleteReason::SourceUnavailable),
                "{name}: {result:?}"
            );
            assert!(result.report.contains("Incomplete"), "{name}: {result:?}");
        }
    }

    #[test]
    fn rows_join_one_to_one_with_usage_graph_function_nodes() {
        let fixture = multi_language();
        let graph = usage_graph(
            fixture.analyzer.analyzer(),
            UsageGraphParams {
                include_same_owner: false,
                include_tests: true,
                paths: None,
                depth: 1,
            },
        );
        let node_ids: BTreeSet<String> = graph
            .nodes
            .iter()
            .filter(|node| node.kind == "function")
            .map(|node| node.id.as_str().to_string())
            .collect();
        assert!(node_ids.len() >= 5, "{node_ids:?}");
        for (name, tool) in TOOLS {
            let result = run(tool, &fixture, all_rows());
            assert_eq!(ids(&result), node_ids, "{name}: {result:?}");
        }
    }

    #[test]
    #[hardwon(
        "#20348: cyclomatic complexity gave every same-name overload in a file the summed score of all their bodies"
    )]
    fn cyclomatic_overloads_score_their_own_bodies() {
        let fixture = multi_language();
        let result = run(
            compute_cyclomatic_complexity,
            &fixture,
            ComplexityParams {
                file_paths: vec!["app/Main.java".into()],
                ..all_rows()
            },
        );
        let scores: Vec<u32> = result
            .functions
            .iter()
            .filter(|row| row.name == "a")
            .map(|row| row.score)
            .collect();
        assert_eq!(scores, [4, 2], "{result:?}");
        assert_eq!(ids(&result).len(), result.functions.len());
    }

    #[test]
    fn rows_carry_location_and_follow_the_documented_order() {
        let fixture = multi_language();
        let result = run(compute_cyclomatic_complexity, &fixture, all_rows());
        let busy = result
            .functions
            .iter()
            .find(|row| row.name == "busy")
            .expect("busy");
        assert_eq!(
            (
                busy.path.as_str(),
                busy.language.as_str(),
                busy.kind.as_str()
            ),
            ("src/lib.rs", "rust", "function")
        );
        assert_eq!((busy.start_line, busy.end_line), (Some(1), Some(3)));
        assert_eq!((busy.score, busy.exceeds_threshold), (4, false));
        assert_eq!(busy.is_test, Some(false));
        let mut sorted = result.functions.clone();
        sorted.sort_by(FunctionComplexityRow::cmp_rank);
        assert_eq!(sorted, result.functions);
        assert!(
            result
                .functions
                .windows(2)
                .all(|pair| pair[0].score >= pair[1].score),
            "{result:?}"
        );
    }

    #[test]
    fn threshold_include_all_and_default_fallback() {
        let fixture = AnalyzerFixture::new(&[("src/lib.rs", BRANCHY_RS)]);
        for (name, tool) in TOOLS {
            let flagged = run(
                tool,
                &fixture,
                ComplexityParams {
                    threshold: 1,
                    ..ComplexityParams::default()
                },
            );
            assert_eq!(
                flagged
                    .functions
                    .iter()
                    .map(|row| row.name.as_str())
                    .collect::<Vec<_>>(),
                ["busy"],
                "{name}: {flagged:?}"
            );
            assert!(flagged.functions[0].exceeds_threshold);
            assert_eq!(
                (
                    flagged.summary.functions_analyzed,
                    flagged.summary.functions_over_threshold,
                    flagged.summary.functions_matching
                ),
                (2, 1, 1),
                "{name}"
            );
            assert!(flagged.report.contains("- busy:"), "{}", flagged.report);

            let all = run(
                tool,
                &fixture,
                ComplexityParams {
                    threshold: 1,
                    include_all: true,
                    ..ComplexityParams::default()
                },
            );
            assert_eq!(all.functions.len(), 2, "{name}: {all:?}");
            assert_eq!(all.summary.functions_matching, 2);
            assert_eq!(
                all.functions
                    .iter()
                    .map(|row| row.exceeds_threshold)
                    .collect::<Vec<_>>(),
                [true, false]
            );
            // `report` stays the flagged list even when every row is listed.
            assert_eq!(all.report, flagged.report);

            // A threshold of 0 falls back to the tool default, which these
            // small functions do not exceed.
            let defaulted = run(tool, &fixture, ComplexityParams::default());
            assert!(defaulted.functions.is_empty(), "{name}: {defaulted:?}");
            assert_eq!(defaulted.summary.functions_analyzed, 2);
            assert!(
                defaulted.report.starts_with("No methods exceeded"),
                "{}",
                defaulted.report
            );
        }
    }

    #[test]
    fn tests_are_excluded_from_rows_and_report_unless_requested() {
        let rust = "pub fn prod(a: bool) -> bool {\n    if a { true } else { false }\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn in_region(a: bool) {\n        if a {}\n        if !a {}\n    }\n}\n";
        let go_test = "package main\n\nimport \"testing\"\n\nfunc TestPath(t *testing.T) {\n\tif t == nil {\n\t}\n}\n";
        let fixture = AnalyzerFixture::new(&[
            ("src/lib.rs", rust),
            ("pkg/thing_test.go", go_test),
            (
                "pkg/thing.go",
                "package main\n\nfunc Thing(a int) int {\n\tif a > 0 {\n\t\treturn 1\n\t}\n\treturn 0\n}\n",
            ),
        ]);
        for (name, tool) in TOOLS {
            let base = ComplexityParams {
                threshold: 1,
                include_all: true,
                ..ComplexityParams::default()
            };
            let excluded = run(tool, &fixture, base.clone());
            let names: BTreeSet<&str> = excluded
                .functions
                .iter()
                .map(|row| row.name.as_str())
                .collect();
            assert_eq!(
                names,
                BTreeSet::from(["prod", "Thing"]),
                "{name}: {excluded:?}"
            );
            assert_eq!(excluded.summary.test_functions_excluded, 2, "{name}");
            assert!(
                excluded
                    .functions
                    .iter()
                    .all(|row| row.is_test == Some(false))
            );
            assert!(
                !excluded.report.contains("in_region") && !excluded.report.contains("TestPath")
            );

            let included = run(
                tool,
                &fixture,
                ComplexityParams {
                    include_tests: true,
                    ..base
                },
            );
            let tests: BTreeSet<&str> = included
                .functions
                .iter()
                .filter(|row| row.is_test == Some(true))
                .map(|row| row.name.as_str())
                .collect();
            assert_eq!(
                tests,
                BTreeSet::from(["in_region", "TestPath"]),
                "{name}: {included:?}"
            );
            assert_eq!(included.summary.test_functions_excluded, 0);
        }
    }

    #[test]
    fn selectors_cover_empty_directory_glob_unmatched_and_invalid() {
        let fixture = multi_language();
        let paths = |result: &ComplexityResult| -> BTreeSet<String> {
            result
                .functions
                .iter()
                .map(|row| row.path.clone())
                .collect()
        };
        let whole = run(compute_cyclomatic_complexity, &fixture, all_rows());
        assert!(whole.scope.whole_workspace);
        assert_eq!(paths(&whole).len(), 4, "{whole:?}");

        let select = |selectors: &[&str]| {
            run(
                compute_cyclomatic_complexity,
                &fixture,
                ComplexityParams {
                    file_paths: selectors.iter().map(|path| path.to_string()).collect(),
                    ..all_rows()
                },
            )
        };
        let directory = select(&["pkg"]);
        assert_eq!(
            paths(&directory),
            BTreeSet::from(["pkg/mod.py".to_string()])
        );
        assert!(!directory.scope.whole_workspace);
        let glob = select(&["**/*.go", "src/lib.rs"]);
        assert_eq!(
            paths(&glob),
            BTreeSet::from(["cmd/main.go".to_string(), "src/lib.rs".to_string()])
        );

        let bad = select(&["nope/", "[", "   "]);
        assert!(bad.functions.is_empty(), "{bad:?}");
        assert!(
            !bad.scope.whole_workspace,
            "selectors never widen to the workspace"
        );
        assert_eq!(bad.scope.unmatched_paths, ["nope/"], "{bad:?}");
        assert_eq!(bad.scope.invalid_paths.len(), 2, "{bad:?}");
        assert!(!bad.complete, "{bad:?}");
        assert_eq!(
            bad.incomplete_reason,
            Some(SummaryIncompleteReason::SourceUnavailable),
            "{bad:?}"
        );
    }

    #[test]
    fn selectors_that_select_nothing_mark_the_result_incomplete() {
        let fixture = multi_language();
        for (name, tool) in TOOLS {
            let select = |selectors: &[&str]| {
                run(
                    tool,
                    &fixture,
                    ComplexityParams {
                        file_paths: selectors.iter().map(|path| path.to_string()).collect(),
                        ..all_rows()
                    },
                )
            };
            let assert_incomplete = |label: &str, result: &ComplexityResult| {
                assert!(!result.complete, "{name} {label}: {result:?}");
                assert_eq!(
                    result.incomplete_reason,
                    Some(SummaryIncompleteReason::SourceUnavailable),
                    "{name} {label}: {result:?}"
                );
                assert!(
                    result.report.contains("Incomplete"),
                    "{name} {label}: {}",
                    result.report
                );
            };

            for invalid in [&[""][..], &["["][..]] {
                let result = select(invalid);
                assert_incomplete("invalid-only", &result);
                assert_eq!(result.scope.invalid_paths.len(), 1, "{name}: {result:?}");
                assert!(result.functions.is_empty(), "{name}: {result:?}");
            }

            // The valid selector is still answered.
            let mixed = select(&["pkg", "["]);
            assert_incomplete("mixed", &mixed);
            assert_eq!(mixed.scope.invalid_paths, ["["], "{name}: {mixed:?}");
            assert_eq!(mixed.functions.len(), 1, "{name}: {mixed:?}");
            assert_eq!(mixed.functions[0].path, "pkg/mod.py", "{name}");

            let unmatched = select(&["missing.rs"]);
            assert_incomplete("unmatched", &unmatched);
            assert_eq!(unmatched.scope.unmatched_paths, ["missing.rs"], "{name}");

            let glob = select(&["**/*.nothing"]);
            assert_incomplete("unmatched glob", &glob);
            assert_eq!(glob.scope.unmatched_paths, ["**/*.nothing"], "{name}");

            // Namespace ownership does not depend on the path existing.
            let owned = select(&[".git/config"]);
            assert_incomplete("analyzer-owned", &owned);
            assert_eq!(owned.scope.refused_paths.len(), 1, "{name}: {owned:?}");
            assert!(
                owned.scope.refused_paths[0].starts_with(".git/config (analyzer-owned "),
                "{name}: {owned:?}"
            );
            assert!(owned.scope.unmatched_paths.is_empty(), "{name}: {owned:?}");

            // A satisfied selector next to a repeated bad one stays one entry.
            let repeated = select(&["pkg", "nope/", "nope/"]);
            assert_eq!(repeated.scope.unmatched_paths, ["nope/"], "{name}");
            assert_eq!(repeated.functions.len(), 1, "{name}: {repeated:?}");
        }
    }

    #[test]
    fn explicitly_named_unsupported_file_is_skipped_without_incompleteness() {
        let fixture = AnalyzerFixture::new(&[("src/lib.rs", BRANCHY_RS), ("README.md", "# hi\n")]);
        let result = run(
            compute_cyclomatic_complexity,
            &fixture,
            ComplexityParams {
                file_paths: vec!["README.md".into(), "src/lib.rs".into()],
                ..all_rows()
            },
        );
        assert_eq!(
            result.skipped_files,
            [ComplexitySkippedFile {
                path: "README.md".into(),
                reason: ComplexitySkipReason::UnsupportedLanguage
            }]
        );
        assert!(result.complete, "{result:?}");
        assert_eq!(result.functions.len(), 2);
        // Whole-workspace discovery never reports non-code files.
        let whole = run(compute_cyclomatic_complexity, &fixture, all_rows());
        assert!(whole.skipped_files.is_empty(), "{whole:?}");
    }

    #[test]
    fn explicitly_named_unindexed_supported_file_is_reported_incomplete() {
        use brokk_bifrost_rust_analysis::analyzer::rust::RustAnalyzer;

        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"unindexed\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", BRANCHY_RS)
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        // Write a supported-language source file after analyzer construction so
        // it exists in the workspace without being present in the index.
        std::fs::write(fixture.root().join("src/unindexed.rs"), UNINDEXED_RS)
            .expect("write unindexed source");

        // Naming the file, or selecting it by glob, directory or the whole
        // workspace, reports it the same way.
        for (name, tool) in TOOLS {
            for file_paths in [
                vec!["src/unindexed.rs"],
                vec!["src/unindexed.*"],
                vec!["src/"],
                Vec::new(),
            ] {
                let result = tool(
                    &analyzer,
                    ComplexityParams {
                        file_paths: file_paths.iter().map(|path| path.to_string()).collect(),
                        ..all_rows()
                    },
                )
                .expect("valid arguments");
                assert_eq!(
                    result.skipped_files,
                    [ComplexitySkippedFile {
                        path: "src/unindexed.rs".into(),
                        reason: ComplexitySkipReason::NoAnalyzer,
                    }],
                    "{name} {file_paths:?}: {result:?}"
                );
                assert!(!result.complete, "{name} {file_paths:?}: {result:?}");
                assert_eq!(
                    result.incomplete_reason,
                    Some(SummaryIncompleteReason::StructureUnavailable),
                    "{name} {file_paths:?}"
                );
                assert!(
                    result.report.contains("Incomplete"),
                    "{name} {file_paths:?}: {}",
                    result.report
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "#20348: complexity tools analyzed only the first 200 requested files and still reported complete"
    )]
    fn more_than_two_hundred_files_are_all_analyzed() {
        let source = "def f(a):\n    if a:\n        if a:\n            return 1\n    return 2\n";
        let files: Vec<(String, &str)> = (0..250)
            .map(|index| (format!("pkg/m{index:03}.py"), source))
            .collect();
        let borrowed: Vec<(&str, &str)> = files
            .iter()
            .map(|(path, text)| (path.as_str(), *text))
            .collect();
        let fixture = AnalyzerFixture::new(&borrowed);
        for (name, tool) in TOOLS {
            for file_paths in [
                Vec::new(),
                files.iter().map(|(path, _)| path.clone()).collect(),
            ] {
                let result = run(
                    tool,
                    &fixture,
                    ComplexityParams {
                        file_paths,
                        threshold: 1,
                        ..ComplexityParams::default()
                    },
                );
                assert_eq!(result.summary.files_analyzed, 250, "{name}");
                assert_eq!(result.summary.functions_matching, 250, "{name}");
                assert_eq!(result.functions.len(), 250, "{name}");
                assert!(!result.page.truncated && result.complete);
            }
        }
    }

    #[test]
    fn paging_is_stable_and_consistent_with_the_summary() {
        let fixture = multi_language();
        let full = run(compute_cyclomatic_complexity, &fixture, all_rows());
        let total = full.functions.len();
        assert_eq!(full.page.total, total);
        assert_eq!(full.page.total, full.summary.functions_matching);
        assert!(!full.page.truncated && full.page.next_offset.is_none());

        let mut collected = Vec::new();
        let mut offset = 0;
        loop {
            let page = run(
                compute_cyclomatic_complexity,
                &fixture,
                ComplexityParams {
                    limit: Some(2),
                    offset,
                    ..all_rows()
                },
            );
            assert_eq!(page.page.total, page.summary.functions_matching);
            assert_eq!(page.page.truncated, page.page.next_offset.is_some());
            assert_eq!(page.page.returned, page.functions.len());
            // `functions` omits rows whenever it is not the whole result,
            // including the last page of a non-zero `offset`.
            assert_eq!(page.truncated, page.page.returned < page.page.total);
            if page.page.next_offset.is_none() && offset > 0 {
                assert!(page.truncated && !page.page.truncated, "{page:?}");
            }
            collected.extend(page.functions.clone());
            match page.page.next_offset {
                Some(next) => {
                    assert_eq!(next, offset + page.functions.len());
                    assert!(page.report.contains(&format!("next_offset {next}")));
                    offset = next;
                }
                None => break,
            }
        }
        assert_eq!(collected, full.functions);

        let beyond = run(
            compute_cyclomatic_complexity,
            &fixture,
            ComplexityParams {
                limit: Some(2),
                offset: total + 5,
                ..all_rows()
            },
        );
        assert!(beyond.functions.is_empty());
        assert_eq!(
            (
                beyond.page.returned,
                beyond.page.total,
                beyond.page.next_offset
            ),
            (0, total, None)
        );
        assert!(!beyond.page.truncated);
        assert!(total > 0 && beyond.truncated, "{beyond:?}");
    }

    #[test]
    fn zero_limit_is_an_invalid_argument() {
        let fixture = AnalyzerFixture::new(&[("src/lib.rs", BRANCHY_RS)]);
        for (name, tool) in TOOLS {
            let error = tool(
                fixture.analyzer.analyzer(),
                ComplexityParams {
                    limit: Some(0),
                    ..all_rows()
                },
            )
            .expect_err(name);
            assert!(error.contains("`limit` must be at least 1"), "{error}");
        }
    }

    #[test]
    fn an_oversized_function_body_has_no_row_and_is_reported_incomplete() {
        // Short lines: a single megabyte-long line is refused at admission,
        // which would test indexing limits rather than the scan limit.
        let padding = format!("{}\n", " ".repeat(9_999))
            .repeat(crate::code_quality::MAX_SOURCE_BYTES / 10_000 + 1);
        let source =
            format!("class Huge {{ int huge() {{ if (true) {{}}\n{padding}return 0; }} }}\n");
        let fixture =
            AnalyzerFixture::new(&[("Huge.java", source.as_str()), ("src/ok.rs", BRANCHY_RS)]);
        let result = run(compute_cyclomatic_complexity, &fixture, all_rows());
        // The scan limit scores the body 1, which is not a faithful score:
        // no row and no analyzed function, only the skipped file.
        assert!(
            result.functions.iter().all(|row| row.name != "huge"),
            "{result:?}"
        );
        assert_eq!(result.summary.functions_analyzed, 2, "{result:?}");
        assert_eq!(
            result.skipped_files,
            [ComplexitySkippedFile {
                path: "Huge.java".into(),
                reason: ComplexitySkipReason::OversizedSource
            }]
        );
        assert!(!result.complete, "{result:?}");
        assert_eq!(
            result.incomplete_reason,
            Some(SummaryIncompleteReason::SourceUnavailable)
        );
        assert!(result.report.contains("Incomplete"), "{}", result.report);
    }

    #[test]
    fn a_function_whose_source_is_unavailable_has_no_row_and_is_reported_incomplete() {
        let fixture = AnalyzerFixture::new(&[("app/Main.java", OVERLOADS_JAVA)]);
        let WorkspaceAnalyzer::Multi(multi) = &fixture.analyzer else {
            panic!("a Java workspace builds a multi analyzer");
        };
        let wrapped = NoProjection {
            inner: (**multi).clone(),
            omit_cognitive: None,
            hide_source: true,
            analyzed_set_calls: Arc::default(),
            cancel_on_second_read: None,
        };
        // Neither a projection nor an indexed source: the grouped `get_source`
        // text of same-name overloads is not a fallback.
        let result = compute_cyclomatic_complexity(&wrapped, all_rows()).expect("valid arguments");
        assert!(result.functions.is_empty(), "{result:?}");
        assert_eq!(result.summary.functions_analyzed, 0, "{result:?}");
        assert!(!result.complete, "{result:?}");
        assert_eq!(
            result.skipped_files,
            [ComplexitySkippedFile {
                path: "app/Main.java".into(),
                reason: ComplexitySkipReason::SourceUnavailable,
            }]
        );
    }

    #[test]
    fn one_file_with_two_skip_reasons_is_counted_once_in_the_report() {
        // A scorer that finds one function oversized and another unreadable.
        fn two_issues(
            _: &dyn IAnalyzer,
            _: &ProjectFile,
            inventory: &FileInventory,
        ) -> Vec<ScoredUnit> {
            inventory
                .functions
                .iter()
                .enumerate()
                .map(|(index, unit)| ScoredUnit {
                    unit: unit.clone(),
                    score: None,
                    issue: Some(if index == 0 {
                        ComplexitySkipReason::OversizedSource
                    } else {
                        ComplexitySkipReason::SourceUnavailable
                    }),
                })
                .collect()
        }
        let tool = ComplexityTool {
            label: "Cyclomatic complexity",
            none_noun: "complexity",
            default_threshold: 10,
            score_file: two_issues,
            report_line: |row| format!("- {}: {}", row.fqn, row.score),
        };
        let fixture = AnalyzerFixture::new(&[("src/lib.rs", BRANCHY_RS)]);
        crate::engine_tests::prepare_rust_resolution(&fixture.analyzer);
        let result = complexity_report(fixture.analyzer.analyzer(), all_rows(), &tool, None)
            .expect("valid arguments");
        assert_eq!(
            result.skipped_files,
            [
                ComplexitySkippedFile {
                    path: "src/lib.rs".into(),
                    reason: ComplexitySkipReason::SourceUnavailable,
                },
                ComplexitySkippedFile {
                    path: "src/lib.rs".into(),
                    reason: ComplexitySkipReason::OversizedSource,
                },
            ]
        );
        assert!(
            result
                .report
                .contains("(1 file(s) not fully scored; see skipped_files)"),
            "{}",
            result.report
        );
    }

    #[test]
    fn the_wire_form_always_carries_complete_and_omits_empty_extras() {
        let fixture = AnalyzerFixture::new(&[("src/lib.rs", BRANCHY_RS)]);
        let value = serde_json::to_value(run(compute_cognitive_complexity, &fixture, all_rows()))
            .expect("serialize");
        let object = value.as_object().expect("object");
        assert_eq!(object["complete"], true);
        for absent in ["incomplete_reason", "skipped_files", "ambiguous_paths"] {
            assert!(!object.contains_key(absent), "{absent}: {value}");
        }
        assert!(!object["scope"].as_object().unwrap().contains_key("paths"));
        let row = &object["functions"][0];
        assert!(
            row["start_line"].is_u64() && row["is_test"].is_boolean(),
            "{row}"
        );
        assert!(
            row["declaration_id"]
                .as_str()
                .unwrap()
                .starts_with("decl:v1:")
        );
    }

    #[test]
    fn unreadable_test_classification_keeps_the_function_and_reports_incomplete() {
        use brokk_bifrost_rust_analysis::analyzer::rust::RustAnalyzer;

        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"classification\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file(
                "src/lib.rs",
                "mod part;\npub fn production(a: bool) -> bool {\n    if a { true } else { false }\n}\n",
            )
            .file("src/part.rs", "pub fn helper() {}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::engine_tests::ensure_test_analyzer_resolution(&analyzer);
        let part = fixture.file("src/part.rs");
        let oid = analyzer
            .live_path_snapshot()
            .oid_for_path(&part)
            .expect("live file identity");
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .mark_parsed_blob_incomplete_for_test(
            &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
        );
        // Precondition: the route the classification reads really is unavailable.
        assert!(
            analyzer
                .file_is_test_only(&fixture.file("src/lib.rs"))
                .is_err()
        );

        for tool in [compute_cyclomatic_complexity, compute_cognitive_complexity] {
            let excluding = tool(&analyzer, all_rows_excluding_tests()).expect("valid arguments");
            let production = excluding
                .functions
                .iter()
                .find(|row| row.name == "production")
                .unwrap_or_else(|| panic!("an unclassified function is kept: {excluding:?}"));
            assert_eq!(production.is_test, None);
            assert!(!excluding.complete, "{excluding:?}");
            assert!(excluding.incomplete_reason.is_some(), "{excluding:?}");
        }
    }

    #[test]
    fn many_ambiguity_notes_do_not_hide_flagged_findings() {
        let tool = ComplexityTool {
            label: "Cyclomatic complexity",
            none_noun: "complexity",
            default_threshold: 10,
            score_file: |_, _, _| Vec::new(),
            report_line: |row| format!("- {}: {} (in {})", row.fqn, row.score, row.path),
        };
        let ambiguous: Vec<AmbiguousPathInput> = (0..=MAX_REPORT_LINES + 5)
            .map(|index| AmbiguousPathInput {
                input: format!("dup_{index}.rs"),
                matches: vec![format!("a/dup_{index}.rs"), format!("b/dup_{index}.rs")],
            })
            .collect();
        let flagged_row = FunctionComplexityRow {
            declaration_id: serde_json::from_str("\"decl:v1:test\"")
                .expect("deserialize declaration id"),
            fqn: "pkg.busy".to_string(),
            name: "busy".to_string(),
            path: "src/lib.rs".to_string(),
            language: "rust".to_string(),
            kind: "function".to_string(),
            signature: None,
            start_line: Some(1),
            end_line: Some(5),
            score: 12,
            exceeds_threshold: true,
            is_test: Some(false),
        };
        let page = ComplexityPage {
            offset: 0,
            returned: 1,
            total: 1,
            next_offset: None,
            truncated: false,
        };
        let (report, report_full) =
            render_report(&tool, 2, &ambiguous, &[flagged_row], &page, 0, (&[], false));
        assert!(
            !report_full,
            "ambiguity notes must not consume finding budget"
        );
        assert!(
            report.contains("- pkg.busy: 12 (in src/lib.rs)"),
            "flagged finding must still render after >500 ambiguity notes: {report}"
        );
        assert!(!report.contains("No methods exceeded"), "{report}");

        // End-to-end: repeated ambiguous basename selectors are deduplicated and
        // still render flagged findings.
        let fixture = AnalyzerFixture::new(&[("a/dup.rs", BRANCHY_RS), ("b/dup.rs", BRANCHY_RS)]);
        let repeated = vec!["dup.rs".to_string(); MAX_REPORT_LINES + 5];
        let result = run(
            compute_cyclomatic_complexity,
            &fixture,
            ComplexityParams {
                file_paths: repeated,
                threshold: 2,
                ..ComplexityParams::default()
            },
        );
        assert_eq!(result.ambiguous_paths.len(), 1, "{result:?}");
        assert_eq!(result.functions.len(), 2, "{result:?}");
        assert!(result.report.contains("a/dup.rs"), "{}", result.report);
        assert!(result.report.contains("b/dup.rs"), "{}", result.report);
        assert!(
            !result.report.contains("No methods exceeded"),
            "{}",
            result.report
        );
    }

    fn placed_mount_fixture() -> AnalyzerFixture {
        AnalyzerFixture::new(&[
            (
                "Cargo.toml",
                "[package]\nname = \"mounts\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            ),
            (
                "src/lib.rs",
                "#[path = \"shared.rs\"]\nmod api;\n#[path = \"shared.rs\"]\nmod alt;\n",
            ),
            (
                "src/shared.rs",
                "pub fn gate(a: bool, b: bool) -> u32 {\n    if a && b { 1 } else { 0 }\n}\n",
            ),
        ])
    }

    #[test]
    #[hardwon(
        "#20348: Rust cognitive complexity returned physical unplaced declaration IDs for #[path] modules"
    )]
    fn placed_rust_modules_report_the_usage_graph_declaration_ids() {
        let fixture = placed_mount_fixture();
        let graph = usage_graph(
            fixture.analyzer.analyzer(),
            UsageGraphParams {
                include_same_owner: false,
                include_tests: true,
                paths: None,
                depth: 1,
            },
        );
        let node_ids: BTreeSet<String> = graph
            .nodes
            .iter()
            .filter(|node| node.kind == "function")
            .map(|node| node.id.as_str().to_string())
            .collect();
        // One physical function, mounted twice: two placed identities.
        assert_eq!(node_ids.len(), 2, "{node_ids:?}");
        for (name, tool) in TOOLS {
            let result = run(tool, &fixture, all_rows());
            assert!(result.complete, "{name}: {result:?}");
            assert!(result.skipped_files.is_empty(), "{name}: {result:?}");
            assert_eq!(result.functions.len(), 2, "{name}: {result:?}");
            assert_eq!(ids(&result), node_ids, "{name}: {result:?}");
        }
    }

    /// An analyzer without summary projections, so the cyclomatic scorer takes
    /// its analyzer fallback.
    struct NoProjection {
        inner: MultiAnalyzer,
        /// A function name the cognitive scorer leaves out of its answer.
        omit_cognitive: Option<&'static str>,
        /// The file's indexed source is withheld.
        hide_source: bool,
        /// How often the whole analyzed set was asked for.
        analyzed_set_calls: Arc<std::sync::atomic::AtomicUsize>,
        cancel_on_second_read:
            Option<(CancellationToken, Arc<std::sync::atomic::AtomicUsize>, bool)>,
    }

    impl brokk_bifrost_analysis::analyzer::CodeUnitIndex for NoProjection {
        fn project(&self) -> &dyn Project {
            self.inner.project()
        }
        fn languages(&self) -> BTreeSet<Language> {
            self.inner.languages()
        }
        fn get_analyzed_files(&self) -> BTreeSet<ProjectFile> {
            self.analyzed_set_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.get_analyzed_files()
        }
        fn retain_analyzed(&self, candidates: &[ProjectFile]) -> Vec<ProjectFile> {
            self.inner.retain_analyzed(candidates)
        }
        fn declarations(&self, file: &ProjectFile) -> BTreeSet<CodeUnit> {
            if let Some((token, reads, timeout)) = &self.cancel_on_second_read
                && reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1
            {
                if *timeout {
                    let deadline = token.clone().with_timeout(std::time::Duration::ZERO);
                    assert!(deadline.is_cancelled());
                } else {
                    token.cancel();
                }
            }
            self.inner.declarations(file)
        }
        fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
            self.inner.all_declarations()
        }
        fn known_refused_sources(
            &self,
        ) -> Vec<(
            Language,
            brokk_bifrost_core::analyzer::query_batch::KnownNonIndexedFile,
        )> {
            self.inner.known_refused_sources()
        }
        fn definitions(&self, fq_name: &str) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
            self.inner.definitions(fq_name)
        }
        fn search_definitions(&self, pattern: &str, case_sensitive: bool) -> BTreeSet<CodeUnit> {
            self.inner.search_definitions(pattern, case_sensitive)
        }
        fn enclosing_code_unit(
            &self,
            file: &ProjectFile,
            range: &brokk_bifrost_core::analyzer::model::Range,
        ) -> Option<CodeUnit> {
            self.inner.enclosing_code_unit(file, range)
        }
        fn enclosing_code_unit_for_lines(
            &self,
            file: &ProjectFile,
            start_line: usize,
            end_line: usize,
        ) -> Option<CodeUnit> {
            self.inner
                .enclosing_code_unit_for_lines(file, start_line, end_line)
        }
        fn get_skeleton(&self, code_unit: &CodeUnit) -> Option<String> {
            self.inner.get_skeleton(code_unit)
        }
        fn get_skeleton_header(&self, code_unit: &CodeUnit) -> Option<String> {
            self.inner.get_skeleton_header(code_unit)
        }
        fn get_sources(&self, code_unit: &CodeUnit, include_comments: bool) -> BTreeSet<String> {
            self.inner.get_sources(code_unit, include_comments)
        }
        fn top_level_declarations(&self, file: &ProjectFile) -> Vec<CodeUnit> {
            self.inner.top_level_declarations(file)
        }
        fn direct_children(&self, code_unit: &CodeUnit) -> Vec<CodeUnit> {
            self.inner.direct_children(code_unit)
        }
        fn ranges(&self, code_unit: &CodeUnit) -> Vec<brokk_bifrost_core::analyzer::model::Range> {
            self.inner.ranges(code_unit)
        }
        fn indexed_source(&self, file: &ProjectFile) -> Option<String> {
            if self.hide_source {
                return None;
            }
            self.inner.indexed_source(file)
        }
        // `summary_file_projection` keeps its default: `None`.
    }

    impl IAnalyzer for NoProjection {
        brokk_bifrost_analysis::forward_query_read_ledger!();

        fn workspace_listing_omissions(
            &self,
        ) -> brokk_bifrost_analysis::analyzer::WorkspaceListingOmissions {
            self.inner.workspace_listing_omissions()
        }

        fn update_with_listing(
            &self,
            changed_files: &BTreeSet<ProjectFile>,
            listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
        ) -> Self {
            Self {
                inner: self.inner.update_with_listing(changed_files, listing),
                omit_cognitive: self.omit_cognitive,
                hide_source: self.hide_source,
                analyzed_set_calls: Arc::clone(&self.analyzed_set_calls),
                cancel_on_second_read: self.cancel_on_second_read.clone(),
            }
        }
        fn update_all(&self) -> Self {
            Self {
                inner: self.inner.update_all(),
                omit_cognitive: self.omit_cognitive,
                hide_source: self.hide_source,
                analyzed_set_calls: Arc::clone(&self.analyzed_set_calls),
                cancel_on_second_read: self.cancel_on_second_read.clone(),
            }
        }
        fn is_access_expression(&self, file: &ProjectFile, start: usize, end: usize) -> bool {
            self.inner.is_access_expression(file, start, end)
        }
        fn compute_cognitive_complexities(&self, file: &ProjectFile) -> Vec<(CodeUnit, u32)> {
            let mut scores = self.inner.compute_cognitive_complexities(file);
            scores.retain(|(unit, _)| Some(unit.identifier()) != self.omit_cognitive);
            scores
        }
        fn find_nearest_declaration(
            &self,
            file: &ProjectFile,
            start: usize,
            end: usize,
            ident: &str,
        ) -> Option<brokk_bifrost_analysis::analyzer::DeclarationInfo> {
            self.inner.find_nearest_declaration(file, start, end, ident)
        }
        fn in_test_region(
            &self,
            code_unit: &CodeUnit,
        ) -> Result<bool, brokk_bifrost_analysis::analyzer::QueryReadIncomplete> {
            self.inner.in_test_region(code_unit)
        }
        fn file_is_test_only(
            &self,
            file: &ProjectFile,
        ) -> Result<bool, brokk_bifrost_analysis::analyzer::QueryReadIncomplete> {
            self.inner.file_is_test_only(file)
        }
    }

    struct GapAnalyzer {
        inner: MultiAnalyzer,
        refused_test: bool,
        unpublished: bool,
        projection_failure: Option<Arc<std::sync::atomic::AtomicBool>>,
    }

    impl brokk_bifrost_analysis::analyzer::CodeUnitIndex for GapAnalyzer {
        fn project(&self) -> &dyn Project {
            self.inner.project()
        }
        fn languages(&self) -> BTreeSet<Language> {
            self.inner.languages()
        }
        fn get_analyzed_files(&self) -> BTreeSet<ProjectFile> {
            self.inner.get_analyzed_files()
        }
        fn retain_analyzed(&self, candidates: &[ProjectFile]) -> Vec<ProjectFile> {
            self.inner.retain_analyzed(candidates)
        }
        fn declarations(&self, file: &ProjectFile) -> BTreeSet<CodeUnit> {
            self.inner.declarations(file)
        }
        fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
            self.inner.all_declarations()
        }
        fn known_refused_sources(
            &self,
        ) -> Vec<(
            Language,
            brokk_bifrost_core::analyzer::query_batch::KnownNonIndexedFile,
        )> {
            use brokk_bifrost_core::analyzer::query_batch::{
                KnownNonIndexedFile, SourceAdmissionRefusalCode,
            };
            if self.refused_test {
                vec![(
                    Language::Go,
                    KnownNonIndexedFile::source_admission_refused(
                        "handler_test.go".into(),
                        git2::Oid::zero(),
                        SourceAdmissionRefusalCode::Budget,
                    ),
                )]
            } else {
                self.inner.known_refused_sources()
            }
        }
        fn definitions(&self, fq_name: &str) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
            self.inner.definitions(fq_name)
        }
        fn search_definitions(&self, pattern: &str, case_sensitive: bool) -> BTreeSet<CodeUnit> {
            self.inner.search_definitions(pattern, case_sensitive)
        }
        fn enclosing_code_unit(
            &self,
            file: &ProjectFile,
            range: &brokk_bifrost_core::analyzer::model::Range,
        ) -> Option<CodeUnit> {
            self.inner.enclosing_code_unit(file, range)
        }
        fn enclosing_code_unit_for_lines(
            &self,
            file: &ProjectFile,
            start_line: usize,
            end_line: usize,
        ) -> Option<CodeUnit> {
            self.inner
                .enclosing_code_unit_for_lines(file, start_line, end_line)
        }
        fn get_skeleton(&self, code_unit: &CodeUnit) -> Option<String> {
            self.inner.get_skeleton(code_unit)
        }
        fn get_skeleton_header(&self, code_unit: &CodeUnit) -> Option<String> {
            self.inner.get_skeleton_header(code_unit)
        }
        fn get_sources(&self, code_unit: &CodeUnit, include_comments: bool) -> BTreeSet<String> {
            self.inner.get_sources(code_unit, include_comments)
        }
        fn top_level_declarations(&self, file: &ProjectFile) -> Vec<CodeUnit> {
            self.inner.top_level_declarations(file)
        }
        fn direct_children(&self, code_unit: &CodeUnit) -> Vec<CodeUnit> {
            self.inner.direct_children(code_unit)
        }
        fn ranges(&self, code_unit: &CodeUnit) -> Vec<brokk_bifrost_core::analyzer::model::Range> {
            self.inner.ranges(code_unit)
        }
        fn indexed_source(&self, file: &ProjectFile) -> Option<String> {
            self.inner.indexed_source(file)
        }
        fn summary_file_projection(
            &self,
            _file: &ProjectFile,
        ) -> Option<Arc<SummaryFileProjection>> {
            if let Some(observed) = &self.projection_failure {
                observed.store(true, std::sync::atomic::Ordering::SeqCst);
                self.record_query_failure(StoreError::new("injected excluded inventory failure"));
            }
            None
        }
    }

    impl IAnalyzer for GapAnalyzer {
        fn workspace_listing_omissions(
            &self,
        ) -> brokk_bifrost_analysis::analyzer::WorkspaceListingOmissions {
            self.inner.workspace_listing_omissions()
        }
        fn source_publication_incomplete_languages(&self) -> Vec<Language> {
            if self.unpublished {
                vec![Language::Go]
            } else {
                Vec::new()
            }
        }
        fn is_access_expression(&self, _file: &ProjectFile, _start: usize, _end: usize) -> bool {
            false
        }
        fn update_with_listing(
            &self,
            _changed: &BTreeSet<ProjectFile>,
            _listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
        ) -> Self {
            unimplemented!()
        }
        fn update_all(&self) -> Self {
            unimplemented!()
        }
        fn find_nearest_declaration(
            &self,
            _file: &ProjectFile,
            _start: usize,
            _end: usize,
            _ident: &str,
        ) -> Option<brokk_bifrost_analysis::analyzer::DeclarationInfo> {
            None
        }
        fn compute_cognitive_complexities(&self, file: &ProjectFile) -> Vec<(CodeUnit, u32)> {
            self.inner.compute_cognitive_complexities(file)
        }
        fn in_test_region(
            &self,
            unit: &CodeUnit,
        ) -> Result<bool, brokk_bifrost_analysis::analyzer::QueryReadIncomplete> {
            self.inner.in_test_region(unit)
        }
        fn file_is_test_only(
            &self,
            file: &ProjectFile,
        ) -> Result<bool, brokk_bifrost_analysis::analyzer::QueryReadIncomplete> {
            self.inner.file_is_test_only(file)
        }
    }

    #[test]
    #[hardwon("#21944: excluded test inventory reads suppressed operational failures")]
    fn excluded_test_inventory_propagates_store_failure() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let fixture =
            AnalyzerFixture::new(&[("handler_test.go", "package main\nfunc TestHandler() {}\n")]);
        let WorkspaceAnalyzer::Multi(multi) = &fixture.analyzer else {
            panic!("expected multi analyzer")
        };
        for (name, tool) in TOOLS {
            let observed = Arc::new(AtomicBool::new(false));
            let wrapped = GapAnalyzer {
                inner: (**multi).clone(),
                refused_test: false,
                unpublished: false,
                projection_failure: Some(Arc::clone(&observed)),
            };
            let result = tool(
                &wrapped,
                ComplexityParams {
                    file_paths: vec!["handler_test.go".into()],
                    include_tests: false,
                    ..all_rows()
                },
            )
            .unwrap();
            assert!(
                observed.load(Ordering::SeqCst),
                "{name}: inventory read ran"
            );
            assert!(!result.complete, "{name}: {result:?}");
        }
    }

    #[test]
    #[hardwon(
        "#20348: excluded test-file admission refusals must not make production complexity incomplete"
    )]
    fn complexity_rows_refused_test_file_and_language_wide_gap() {
        let fixture = AnalyzerFixture::new(&[("main.go", "package main\nfunc work() {}\n")]);
        let WorkspaceAnalyzer::Multi(multi) = &fixture.analyzer else {
            panic!("expected multi analyzer")
        };
        for (name, tool) in TOOLS {
            for include_tests in [false, true] {
                let wrapped = GapAnalyzer {
                    inner: (**multi).clone(),
                    refused_test: true,
                    unpublished: false,
                    projection_failure: None,
                };
                let result = tool(
                    &wrapped,
                    ComplexityParams {
                        include_tests,
                        ..all_rows()
                    },
                )
                .unwrap();
                assert_eq!(result.complete, !include_tests, "{name}: {result:?}");
                assert_eq!(result.summary.files_analyzed, 1, "{name}: {result:?}");
            }
            let wrapped = GapAnalyzer {
                inner: (**multi).clone(),
                refused_test: false,
                unpublished: true,
                projection_failure: None,
            };
            let result = tool(
                &wrapped,
                ComplexityParams {
                    include_tests: false,
                    ..all_rows()
                },
            )
            .unwrap();
            assert!(!result.complete, "{name}: {result:?}");
            assert!(
                result
                    .incomplete_details
                    .iter()
                    .any(|s| s.contains("inventory is incomplete")),
                "{result:?}"
            );
        }
    }

    #[test]
    fn explicit_file_selectors_do_not_scan_all_analyzed_files() {
        let fixture = AnalyzerFixture::new(&[("src/lib.rs", BRANCHY_RS), ("notes.txt", "notes\n")]);
        crate::engine_tests::prepare_rust_resolution(&fixture.analyzer);
        let WorkspaceAnalyzer::Multi(multi) = &fixture.analyzer else {
            panic!("a Rust workspace builds a multi analyzer");
        };
        // A supported-language file the analyzer never indexed.
        std::fs::write(
            fixture
                .analyzer
                .analyzer()
                .project()
                .root()
                .join("src/unindexed.rs"),
            UNINDEXED_RS,
        )
        .expect("write unindexed source");
        let wrapped = NoProjection {
            inner: (**multi).clone(),
            omit_cognitive: None,
            hide_source: false,
            analyzed_set_calls: Arc::default(),
            cancel_on_second_read: None,
        };
        for (name, tool) in TOOLS {
            let result = tool(
                &wrapped,
                ComplexityParams {
                    file_paths: vec![
                        "src/lib.rs".into(),
                        "notes.txt".into(),
                        "src/unindexed.rs".into(),
                    ],
                    ..all_rows()
                },
            )
            .expect("valid arguments");
            assert_eq!(
                wrapped
                    .analyzed_set_calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                0,
                "{name}: an explicit file list must not enumerate the analyzed set"
            );
            assert_eq!(result.functions.len(), 2, "{name}: {result:?}");
            assert_eq!(
                result.skipped_files,
                [
                    ComplexitySkippedFile {
                        path: "notes.txt".into(),
                        reason: ComplexitySkipReason::UnsupportedLanguage,
                    },
                    ComplexitySkippedFile {
                        path: "src/unindexed.rs".into(),
                        reason: ComplexitySkipReason::NoAnalyzer,
                    },
                ],
                "{name}: {result:?}"
            );
            assert!(!result.complete, "{name}: {result:?}");
        }
    }

    #[test]
    fn an_indexed_extensionless_header_is_selected_alike_by_directory_glob_and_workspace() {
        let fixture = AnalyzerFixture::new(&[
            (
                "src/main.cpp",
                "#include \"../include/my_header\"\nint main() { return helper(1); }\n",
            ),
            (
                "include/my_header",
                "inline int helper(int a) {\n    if (a > 0) { return 1; }\n    return 0;\n}\n",
            ),
            ("include/Makefile", "all:\n\ttrue\n"),
        ]);
        for (name, tool) in TOOLS {
            let rows = |file_paths: &[&str]| {
                let result = run(
                    tool,
                    &fixture,
                    ComplexityParams {
                        file_paths: file_paths.iter().map(|path| path.to_string()).collect(),
                        ..all_rows()
                    },
                );
                assert!(result.complete, "{name} {file_paths:?}: {result:?}");
                // The listing cannot tell an unindexed header from a Makefile,
                // so an extensionless file is never reported as skipped.
                assert!(
                    result.skipped_files.is_empty(),
                    "{name} {file_paths:?}: {result:?}"
                );
                result
                    .functions
                    .iter()
                    .map(|row| (row.path.clone(), row.fqn.clone(), row.score))
                    .collect::<Vec<_>>()
            };
            let whole = rows(&[]);
            let in_include: Vec<_> = whole
                .iter()
                .filter(|(path, _, _)| path.starts_with("include/"))
                .cloned()
                .collect();
            assert_eq!(
                in_include
                    .iter()
                    .map(|(_, fqn, _)| fqn.as_str())
                    .collect::<Vec<_>>(),
                ["helper"],
                "{name}: {whole:?}"
            );
            assert_eq!(rows(&["."]), whole, "{name}");
            for selector in [&["include/"][..], &["include/*"][..]] {
                assert_eq!(rows(selector), in_include, "{name} {selector:?}");
            }
        }
    }

    #[test]
    fn a_refused_read_names_the_cause_not_the_derived_incompleteness() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_core::cancellation::CancellationToken;

        let fixture = AnalyzerFixture::new(&[("src/lib.rs", BRANCHY_RS)]);
        let analyzer = fixture.analyzer.analyzer();
        for (name, tool) in TOOLS {
            let cancelled = CancellationToken::new();
            cancelled.cancel();
            let timed_out = CancellationToken::new().with_deadline(std::time::Instant::now());
            for (label, token, expected) in [
                ("cancelled", cancelled, SummaryIncompleteReason::Cancelled),
                ("timed out", timed_out, SummaryIncompleteReason::TimeBudget),
            ] {
                let _scope = AnalyzerQueryScope::with_cancellation(analyzer, &token);
                let result = tool(analyzer, all_rows()).expect("valid arguments");
                assert!(!result.complete, "{name} {label}: {result:?}");
                assert_eq!(
                    result.incomplete_reason,
                    Some(expected),
                    "{name} {label}: {result:?}"
                );
            }
        }
    }

    const MOUNT_CARGO: &str =
        "[package]\nname = \"mounts\"\nversion = \"0.1.0\"\nedition = \"2024\"\n";
    const MOUNT_TYPES: &str =
        "pub struct Widget;\npub fn make(a: bool) -> i32 {\n    if a { 1 } else { 2 }\n}\n";
    const MOUNT_IMPL: &str = "use crate::types::Widget;\nimpl Widget {\n    pub fn run(&self, a: bool, b: bool) -> i32 {\n        if a && b { 1 } else { 0 }\n    }\n}\n";

    fn rows_of(result: &ComplexityResult) -> Vec<(String, String, u32)> {
        result
            .functions
            .iter()
            .map(|row| (row.fqn.clone(), row.path.clone(), row.score))
            .collect()
    }

    #[test]
    #[hardwon(
        "#20348: per-file complexity walked the declaration hierarchy, which crosses files for an impl block and misses its method in the impl's own file"
    )]
    fn an_impl_method_is_reported_once_under_its_own_file_when_the_owner_is_declared_elsewhere() {
        // `#[path]` names that differ from the module's file name keep the
        // summary projection from being served, so this is the analyzer
        // fallback.
        let fixture = AnalyzerFixture::new(&[
            ("Cargo.toml", MOUNT_CARGO),
            (
                "src/lib.rs",
                "#[path = \"types_file.rs\"]\nmod types;\n#[path = \"impl_file.rs\"]\nmod imp;\n",
            ),
            ("src/types_file.rs", MOUNT_TYPES),
            ("src/impl_file.rs", MOUNT_IMPL),
        ]);
        let token = CancellationToken::default();
        assert!(matches!(
            fixture
                .analyzer
                .ensure_resolution_for_languages(&[Language::Rust], &token, &token)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        let analyzer = fixture.analyzer.analyzer();
        for path in ["src/types_file.rs", "src/impl_file.rs"] {
            let file = ProjectFile::new(analyzer.project().root(), path);
            assert!(
                analyzer.summary_file_projection(&file).is_none(),
                "{path}: the fixture must exercise the projection-less fallback"
            );
        }
        let select = |tool: Run, paths: &[&str]| {
            run(
                tool,
                &fixture,
                ComplexityParams {
                    file_paths: paths.iter().map(|path| path.to_string()).collect(),
                    ..all_rows()
                },
            )
        };
        let make = |score| {
            (
                "mounts.types.make".to_string(),
                "src/types_file.rs".to_string(),
                score,
            )
        };
        let method = |score| {
            (
                "mounts.types.Widget.run".to_string(),
                "src/impl_file.rs".to_string(),
                score,
            )
        };

        // File A: its own function, none of B's method.
        let a = select(compute_cyclomatic_complexity, &["src/types_file.rs"]);
        assert!(a.complete, "{a:?}");
        assert_eq!(rows_of(&a), [make(2)], "{a:?}");
        let a = select(compute_cognitive_complexity, &["src/types_file.rs"]);
        assert!(a.complete, "{a:?}");
        assert_eq!(rows_of(&a), [make(1)], "{a:?}");

        // File B: its own method, none of A's function.
        let b = select(compute_cyclomatic_complexity, &["src/impl_file.rs"]);
        assert!(b.complete, "{b:?}");
        assert_eq!(rows_of(&b), [method(3)], "{b:?}");
        // #20573 scores cognitive complexity from same-file declarations.
        let b = select(compute_cognitive_complexity, &["src/impl_file.rs"]);
        assert!(b.complete, "{b:?}");
        assert_eq!(rows_of(&b), [method(2)], "{b:?}");

        // The whole workspace reports each function once, under its file.
        let whole = select(compute_cyclomatic_complexity, &[]);
        assert!(whole.complete, "{whole:?}");
        let mut rows = rows_of(&whole);
        rows.sort();
        assert_eq!(rows, [method(3), make(2)], "{whole:?}");
    }

    #[test]
    fn canonical_mounts_serve_the_projection_and_agree_with_the_fallback() {
        let fixture = AnalyzerFixture::new(&[
            ("Cargo.toml", MOUNT_CARGO),
            ("src/lib.rs", "mod types;\nmod imp;\n"),
            ("src/types.rs", MOUNT_TYPES),
            ("src/imp.rs", MOUNT_IMPL),
        ]);
        crate::engine_tests::prepare_rust_resolution(&fixture.analyzer);
        let analyzer = fixture.analyzer.analyzer();
        for path in ["src/types.rs", "src/imp.rs"] {
            let file = ProjectFile::new(analyzer.project().root(), path);
            assert!(
                analyzer.summary_file_projection(&file).is_some(),
                "{path}: the fixture must exercise the projection path"
            );
        }
        let rows = |tool: Run, path: &str| {
            let result = run(
                tool,
                &fixture,
                ComplexityParams {
                    file_paths: vec![path.to_string()],
                    ..all_rows()
                },
            );
            (result.complete, rows_of(&result))
        };
        assert_eq!(
            rows(compute_cyclomatic_complexity, "src/types.rs"),
            (
                true,
                vec![("mounts.types.make".into(), "src/types.rs".into(), 2)]
            )
        );
        assert_eq!(
            rows(compute_cyclomatic_complexity, "src/imp.rs"),
            (
                true,
                vec![("mounts.types.Widget.run".into(), "src/imp.rs".into(), 3)]
            )
        );
        assert_eq!(
            rows(compute_cognitive_complexity, "src/types.rs"),
            (
                true,
                vec![("mounts.types.make".into(), "src/types.rs".into(), 1)]
            )
        );
        // #20573 also scores the cross-file impl in the projection path.
        assert_eq!(
            rows(compute_cognitive_complexity, "src/imp.rs"),
            (
                true,
                vec![("mounts.types.Widget.run".into(), "src/imp.rs".into(), 2)]
            )
        );
    }

    #[test]
    fn an_unscored_test_function_is_excluded_before_it_is_reported_not_computed() {
        let rust = "pub fn prod(a: bool) -> bool {\n    if a { true } else { false }\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn in_region(a: bool) {\n        if a {}\n    }\n}\n";
        let fixture = AnalyzerFixture::new(&[("src/lib.rs", rust)]);
        crate::engine_tests::prepare_rust_resolution(&fixture.analyzer);
        let WorkspaceAnalyzer::Multi(multi) = &fixture.analyzer else {
            panic!("a Rust workspace builds a multi analyzer");
        };
        let wrapped = NoProjection {
            inner: (**multi).clone(),
            omit_cognitive: Some("in_region"),
            hide_source: false,
            analyzed_set_calls: Arc::default(),
            cancel_on_second_read: None,
        };

        let excluded = compute_cognitive_complexity(&wrapped, all_rows_excluding_tests())
            .expect("valid arguments");
        assert!(excluded.complete, "{excluded:?}");
        assert!(excluded.skipped_files.is_empty(), "{excluded:?}");
        assert_eq!(excluded.summary.test_functions_excluded, 1, "{excluded:?}");
        assert_eq!(excluded.summary.functions_analyzed, 1, "{excluded:?}");

        // Asked for, the unscored test is not computed: no row, not a zero.
        let included = compute_cognitive_complexity(&wrapped, all_rows()).expect("valid arguments");
        assert!(!included.complete, "{included:?}");
        assert_eq!(
            included.incomplete_reason,
            Some(SummaryIncompleteReason::StructureUnavailable)
        );
        assert_eq!(
            included.skipped_files,
            [ComplexitySkippedFile {
                path: "src/lib.rs".into(),
                reason: ComplexitySkipReason::NotComputed,
            }]
        );
        assert_eq!(included.summary.functions_analyzed, 1, "{included:?}");
        assert_eq!(included.functions.len(), 1, "{included:?}");
        assert_eq!(included.functions[0].name, "prod", "{included:?}");
    }

    #[test]
    #[hardwon(
        "#20348: the analyzer fallback of cyclomatic scoring gave same-name overloads one grouped source"
    )]
    fn overloads_keep_their_own_scores_without_summary_projections() {
        let fixture = AnalyzerFixture::new(&[("app/Main.java", OVERLOADS_JAVA)]);
        let WorkspaceAnalyzer::Multi(multi) = &fixture.analyzer else {
            panic!("a Java workspace builds a multi analyzer");
        };
        let wrapped = NoProjection {
            inner: (**multi).clone(),
            omit_cognitive: None,
            hide_source: false,
            analyzed_set_calls: Arc::default(),
            cancel_on_second_read: None,
        };
        let file = ProjectFile::new(wrapped.project().root(), "app/Main.java");
        assert!(wrapped.summary_file_projection(&file).is_none());
        assert!(wrapped.indexed_source(&file).is_some());
        let result = compute_cyclomatic_complexity(&wrapped, all_rows()).expect("valid arguments");
        let scores: Vec<u32> = result
            .functions
            .iter()
            .filter(|row| row.name == "a")
            .map(|row| row.score)
            .collect();
        assert_eq!(scores, [4, 2], "{result:?}");
        assert!(result.complete, "{result:?}");
    }

    #[cfg(unix)]
    #[test]
    fn selector_resolving_outside_the_workspace_is_reported_incomplete() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().join("workspace");
        std::fs::create_dir_all(root.join("src")).expect("source directory");
        std::fs::write(root.join("src/lib.rs"), BRANCHY_RS).expect("write source");
        std::fs::write(temp.path().join("outside.rs"), BRANCHY_RS).expect("write outside source");
        let project: Arc<dyn Project> = Arc::new(
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(root.clone()).unwrap(),
        );
        let analyzer = WorkspaceAnalyzer::build_ephemeral_footgun(project, no_host_jdk_config())
            .expect("build workspace analyzer");
        std::os::unix::fs::symlink("../../outside.rs", root.join("src/escape.rs"))
            .expect("create escaping symlink");

        for (name, tool) in TOOLS {
            let result = tool(
                analyzer.analyzer(),
                ComplexityParams {
                    file_paths: vec!["src/escape.rs".into()],
                    ..all_rows()
                },
            )
            .expect("valid arguments");
            assert_eq!(
                result.scope.refused_paths,
                ["src/escape.rs"],
                "{name}: {result:?}"
            );
            assert!(
                result.scope.unmatched_paths.is_empty(),
                "{name}: {result:?}"
            );
            assert!(result.functions.is_empty(), "{name}: {result:?}");
            assert!(!result.complete, "{name}: {result:?}");
            assert_eq!(
                result.incomplete_reason,
                Some(SummaryIncompleteReason::SourceUnavailable),
                "{name}: {result:?}"
            );
            assert!(result.report.contains("Incomplete"), "{name}: {result:?}");
        }
    }

    #[test]
    fn a_glob_selector_is_not_also_reported_as_an_ambiguous_basename() {
        let fixture = AnalyzerFixture::new(&[
            ("i.ts", "export function one(a: boolean) { if (a) {} }\n"),
            ("d.ts", "export function two(a: boolean) { if (a) {} }\n"),
            ("a/[id].ts", "export function three() {}\n"),
            ("b/[id].ts", "export function four() {}\n"),
        ]);
        for (name, tool) in TOOLS {
            let result = run(
                tool,
                &fixture,
                ComplexityParams {
                    file_paths: vec!["[id].ts".into()],
                    ..all_rows()
                },
            );
            // The selector is a glob matching `i.ts` and `d.ts`; it does not
            // also name the two `[id].ts` files.
            let paths: BTreeSet<&str> = result
                .functions
                .iter()
                .map(|row| row.path.as_str())
                .collect();
            assert_eq!(
                paths,
                BTreeSet::from(["i.ts", "d.ts"]),
                "{name}: {result:?}"
            );
            assert!(result.ambiguous_paths.is_empty(), "{name}: {result:?}");
        }
    }

    fn all_rows_excluding_tests() -> ComplexityParams {
        ComplexityParams {
            include_all: true,
            ..ComplexityParams::default()
        }
    }
    #[test]
    #[hardwon("#20348: recovered C++ parses must not report complete complexity")]
    fn partial_cpp_parse_marks_both_complexity_reports_incomplete_after_test_exclusion() {
        let source = format!(
            "{}\nint run(int x) {{ if (x) return 1; return 0; }}\n",
            "{".repeat(32)
        );
        let fixture =
            AnalyzerFixture::new(&[("src/main.cpp", &source), ("tests/main_test.cpp", &source)]);
        let analyzer = fixture.analyzer.analyzer();
        for path in ["src/main.cpp", "tests/main_test.cpp"] {
            assert_eq!(
                analyzer.parse_completeness(&ProjectFile::new(analyzer.project().root(), path)),
                ParseCompleteness::Partial,
                "{path}"
            );
        }
        for (_, tool) in TOOLS {
            for (path, include_tests, complete) in [
                ("src/main.cpp", false, false),
                ("tests/main_test.cpp", false, true),
                ("tests/main_test.cpp", true, false),
            ] {
                let result = tool(
                    analyzer,
                    ComplexityParams {
                        file_paths: vec![path.into()],
                        include_tests,
                        include_all: true,
                        ..Default::default()
                    },
                )
                .unwrap();
                assert_eq!(result.complete, complete, "{path}: {result:?}");
                if !complete {
                    assert!(!result.skipped_files.is_empty(), "{result:?}");
                }
            }
        }
    }
    #[test]
    #[hardwon("#20348: multiple declaration ranges cannot share one exact complexity score")]
    fn complexity_multi_range_function_is_not_a_scored_row() {
        let fixture = AnalyzerFixture::new(&[(
            "Svc.java",
            "class Svc { void work(int a) { if (a > 0) {} } void work(int a) { if (a > 1) {} if (a > 2) {} } }\n",
        )]);
        let analyzer = fixture.analyzer.analyzer();
        let file = ProjectFile::new(analyzer.project().root(), "Svc.java");
        let projection = analyzer.summary_file_projection(&file).expect("projection");
        assert!(
            projection
                .declarations
                .iter()
                .filter(|u| u.is_function())
                .any(|u| projection.ranges.get(u).is_some_and(|r| r.len() > 1)),
            "fixture must exercise multi-range unit"
        );
        for (name, tool) in TOOLS {
            let result = run(tool, &fixture, all_rows());
            assert!(!result.complete, "{name}: {result:?}");
            assert!(
                result.functions.iter().all(|f| f.name != "work"),
                "{name}: {result:?}"
            );
            assert!(
                result
                    .skipped_files
                    .iter()
                    .any(|f| f.reason == ComplexitySkipReason::NotComputed),
                "{name}: {result:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#20348: unindexed excluded test files must not make production complexity incomplete"
    )]
    fn complexity_unindexed_test_file_is_excluded_before_completeness() {
        let fixture = AnalyzerFixture::new(&[("src/lib.rs", "pub fn healthy() { if true {} }\n")]);
        let root = fixture.analyzer.analyzer().project().root();
        std::fs::create_dir_all(root.join("tests")).unwrap();
        std::fs::write(root.join("tests/broken_test.rs"), "fn broken() {}\n").unwrap();
        for (name, tool) in TOOLS {
            for paths in [
                vec![],
                vec!["tests/".into()],
                vec!["tests/broken_test.rs".into()],
            ] {
                let run_with = |include_tests| {
                    run(
                        tool,
                        &fixture,
                        ComplexityParams {
                            file_paths: paths.clone(),
                            include_tests,
                            include_all: true,
                            ..Default::default()
                        },
                    )
                };
                let excluded = run_with(false);
                assert!(excluded.complete, "{name} {paths:?}: {excluded:?}");
                assert_eq!(excluded.summary.test_functions_excluded, 0, "{excluded:?}");
                let included = run_with(true);
                assert!(!included.complete, "{name} {paths:?}: {included:?}");
                assert!(
                    included
                        .skipped_files
                        .iter()
                        .any(|f| f.reason == ComplexitySkipReason::NoAnalyzer),
                    "{included:?}"
                );
            }
        }
    }
    #[cfg(unix)]
    #[test]
    #[hardwon("#20348: directory symlink omissions were silently reported as complete")]
    fn complexity_rows_symlink_directory_uses_shared_source_gap() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::write(root.join("src/main.rs"), "pub fn run() {}\n").unwrap();
        std::os::unix::fs::symlink("src", root.join("alias")).unwrap();
        std::os::unix::fs::symlink("src", root.join("tests")).unwrap();
        let project: Arc<dyn Project> = Arc::new(
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(root.to_path_buf())
                .unwrap(),
        );
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, no_host_jdk_config()).unwrap();
        for (name, tool) in TOOLS {
            for paths in [
                vec!["alias/".into()],
                vec![],
                vec!["**/*.rs".into()],
                vec!["src/".into()],
            ] {
                let result = tool(
                    workspace.analyzer(),
                    ComplexityParams {
                        file_paths: paths.clone(),
                        include_all: true,
                        ..Default::default()
                    },
                )
                .unwrap();
                assert!(!result.complete, "{name} {paths:?}: {result:?}");
                assert!(
                    result
                        .incomplete_details
                        .iter()
                        .any(|detail| detail.contains("workspace listing omitted")
                            && detail.contains("tests/main.rs")),
                    "{name} {paths:?}: {result:?}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#20348: a real path outside a source subset cannot produce a complete empty answer")]
    fn complexity_rows_paths_outside_session_subset_are_incomplete() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir_all(root.join("inside")).unwrap();
        std::fs::create_dir_all(root.join("outside")).unwrap();
        std::fs::write(root.join("inside/a.rs"), "pub fn a() {}\n").unwrap();
        std::fs::write(root.join("outside/b.rs"), "pub fn b() {}\n").unwrap();
        let project: Arc<dyn Project> = Arc::new(
            FileSetProject::new(root.to_path_buf(), [PathBuf::from("inside/a.rs")])
                .with_live_sources_subset(),
        );
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, no_host_jdk_config()).unwrap();
        assert!(brokk_bifrost_analysis::analyzer::session_subset(workspace.analyzer()).is_some());
        for (name, tool) in TOOLS {
            for path in ["outside/b.rs", "outside/", "outside/*.rs"] {
                let result = tool(
                    workspace.analyzer(),
                    ComplexityParams {
                        file_paths: vec![path.into()],
                        include_all: true,
                        ..Default::default()
                    },
                )
                .unwrap();
                assert!(!result.complete, "{name} {path}: {result:?}");
                assert!(
                    !result.scope.unmatched_paths.is_empty()
                        || !result.scope.refused_paths.is_empty(),
                    "{name} {path}: {result:?}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#20348: cancellation must stop a warm multi-file complexity scan")]
    fn complexity_rows_cancellation_stops_before_scoring() {
        let fixture = AnalyzerFixture::new(&[
            ("a.rs", "pub fn a() {}\n"),
            ("b.rs", "pub fn b() {}\n"),
            ("c.rs", "pub fn c() {}\n"),
        ]);
        let analyzer = fixture.analyzer.analyzer();
        for (name, tool) in TOOLS {
            let control = tool(analyzer, all_rows()).unwrap();
            assert_eq!(control.summary.files_analyzed, 3, "{name}: {control:?}");
        }
        for tool in [
            crate::code_quality::compute_cyclomatic_complexity_with_cancellation,
            crate::code_quality::compute_cognitive_complexity_with_cancellation,
        ] {
            for file_paths in [vec![], vec!["a.rs".into(), "b.rs".into()]] {
                let token = CancellationToken::new();
                token.cancel();
                let result = tool(
                    analyzer,
                    ComplexityParams {
                        file_paths,
                        ..all_rows()
                    },
                    Some(&token),
                )
                .unwrap();
                assert!(!result.complete, "{result:?}");
                assert_eq!(
                    result.incomplete_reason,
                    Some(SummaryIncompleteReason::Cancelled)
                );
                assert_eq!(result.summary.files_analyzed, 0, "{result:?}");
                assert!(result.functions.is_empty(), "{result:?}");
            }
        }
    }
    #[test]
    #[hardwon("#20348: mid-scan cancellation must discard partial results")]
    fn complexity_rows_cancellation_stops_mid_scan() {
        let fixture = AnalyzerFixture::new(&[
            ("a.rs", "pub fn a() {}\n"),
            ("b.rs", "pub fn b() {}\n"),
            ("c.rs", "pub fn c() {}\n"),
        ]);
        let WorkspaceAnalyzer::Multi(multi) = &fixture.analyzer else {
            panic!("expected multi analyzer");
        };
        for tool in [
            crate::code_quality::compute_cyclomatic_complexity_with_cancellation,
            crate::code_quality::compute_cognitive_complexity_with_cancellation,
        ] {
            let token = CancellationToken::new();
            let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let wrapped = NoProjection {
                inner: (**multi).clone(),
                omit_cognitive: None,
                hide_source: false,
                analyzed_set_calls: Arc::default(),
                cancel_on_second_read: Some((token.clone(), reads.clone(), false)),
            };
            let result = tool(&wrapped, all_rows(), Some(&token)).unwrap();
            assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 2);
            assert!(!result.complete);
            assert_eq!(
                result.incomplete_reason,
                Some(SummaryIncompleteReason::Cancelled)
            );
            assert!(result.functions.is_empty());
            assert_eq!(result.summary, ComplexitySummary::default());
            assert!(result.report.contains("cancelled"));
            assert!(!result.report.contains("No methods exceeded"));
        }
    }
    #[test]
    #[hardwon("#20348: expired deadlines must remain time budgets in complexity reports")]
    fn complexity_rows_deadline_preserves_time_budget() {
        let fixture = AnalyzerFixture::new(&[
            ("a.rs", "pub fn a() {}\n"),
            ("b.rs", "pub fn b() {}\n"),
            ("c.rs", "pub fn c() {}\n"),
        ]);
        let WorkspaceAnalyzer::Multi(multi) = &fixture.analyzer else {
            panic!("expected multi analyzer");
        };
        for tool in [
            crate::code_quality::compute_cyclomatic_complexity_with_cancellation,
            crate::code_quality::compute_cognitive_complexity_with_cancellation,
        ] {
            for mid_scan in [false, true] {
                let token = if mid_scan {
                    CancellationToken::new()
                } else {
                    CancellationToken::new().with_timeout(std::time::Duration::ZERO)
                };
                let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let wrapped = NoProjection {
                    inner: (**multi).clone(),
                    omit_cognitive: None,
                    hide_source: false,
                    analyzed_set_calls: Arc::default(),
                    cancel_on_second_read: mid_scan.then(|| (token.clone(), reads.clone(), true)),
                };
                let result = tool(
                    &wrapped,
                    ComplexityParams {
                        offset: 7,
                        ..all_rows()
                    },
                    Some(&token),
                )
                .unwrap();
                assert_eq!(
                    reads.load(std::sync::atomic::Ordering::SeqCst),
                    if mid_scan { 2 } else { 0 }
                );
                assert!(!result.complete, "{result:?}");
                assert_eq!(
                    result.incomplete_reason,
                    Some(SummaryIncompleteReason::TimeBudget)
                );
                assert!(result.functions.is_empty());
                assert_eq!(result.summary, ComplexitySummary::default());
                assert_eq!(result.page, ComplexityPage::default());
                assert!(
                    result.skipped_files.is_empty()
                        && result.ambiguous_paths.is_empty()
                        && result.incomplete_details.is_empty()
                );
                assert!(!result.truncated);
                assert!(result.report.contains("timed out"));
                assert!(
                    !result.report.contains("cancelled")
                        && !result.report.contains("No methods exceeded")
                );
            }
        }
    }
    #[test]
    #[hardwon("#20348: legacy complexity wrappers must honor ambient cancellation and deadlines")]
    fn complexity_rows_legacy_wrappers_honor_ambient_stops() {
        let fixture = AnalyzerFixture::new(&[("a.rs", "pub fn a() {}\n")]);
        let analyzer = fixture.analyzer.analyzer();
        for tool in [compute_cyclomatic_complexity, compute_cognitive_complexity] {
            for timed_out in [false, true] {
                let token = if timed_out {
                    CancellationToken::new().with_timeout(std::time::Duration::ZERO)
                } else {
                    let token = CancellationToken::new();
                    token.cancel();
                    token
                };
                let _scope = AnalyzerQueryScope::with_cancellation(analyzer, &token);
                let result = tool(analyzer, all_rows()).unwrap();
                assert!(!result.complete, "{result:?}");
                assert_eq!(
                    result.incomplete_reason,
                    Some(if timed_out {
                        SummaryIncompleteReason::TimeBudget
                    } else {
                        SummaryIncompleteReason::Cancelled
                    })
                );
                assert!(result.functions.is_empty());
                assert_eq!(result.summary, ComplexitySummary::default());
            }
        }
    }
}
