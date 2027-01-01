use crate::searchtools::selectors::*;
use std::sync::Mutex;

use crate::result_incomplete::ResolutionPrepStop;

use crate::searchtools::*;

use brokk_bifrost_core::analyzer::fq_name::segment_interner;

use brokk_bifrost_analysis::analyzer::languages::LanguageGraphBackend;

use brokk_bifrost_analysis::analyzer::lexical_definitions::LexicalBindingResolution;

use brokk_bifrost_analysis::analyzer::lexical_definitions::LexicalDefinition;

use brokk_bifrost_analysis::analyzer::lexical_definitions::c_label_usage_ranges;

use brokk_bifrost_analysis::analyzer::lexical_definitions::resolve_lexical_binding;
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_analysis::analyzer::resolution::batch::ResolutionBatchMetrics;
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_analysis::analyzer::resolution::fact_reference_edges::FactReferenceEdgeCatalog;
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_analysis::analyzer::resolution::fact_resolution::SelectedFactResolutionSnapshot;
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_analysis::analyzer::resolution::fact_source::FactResolutionSource;
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_store::analyzer::store::Result as StoreResult;

use brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path_fq;

use brokk_bifrost_analysis::analyzer::symbol_lookup::resolve_codeunit_fuzzy_bounded_with;
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_analysis::analyzer::usages::workspace_graph::canonical_workspace_graph::build_selected_workspace_usage_graph_projection;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::canonical_workspace_graph::SelectedWorkspaceUsageGraphProjection;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::canonical_workspace_graph::SelectedWorkspaceUsageGraphProjectionOutcome;

use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_analysis::analyzer::resolution::reference_vocabulary::{
    EdgeSite, WithheldCallee, WithheldReference, WithheldReferenceReason,
};
use brokk_bifrost_core::analyzer::model::DeclarationId;
use brokk_bifrost_core::analyzer::usages::model::UsageProof;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

use brokk_bifrost_core::analyzer::BoundedDefinitionLookup;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::cancellation::CancellationToken;

fn is_zero(value: &usize) -> bool {
    *value == 0
}

fn default_usage_graph_depth() -> usize {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanUsagesByReferenceParams {
    pub symbols: Vec<String>,
    #[serde(default)]
    pub include_tests: bool,
    #[serde(default)]
    pub paths: Option<Vec<String>>,
    /// List the same-owner usage sites (self/this receiver and own-type static
    /// calls) that are otherwise only counted, not shown. Default false: these
    /// sites are excluded from external usage counts but reported as
    /// `same_owner_sites`. See #1014 facet B.
    #[serde(default)]
    pub include_same_owner: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanUsagesByLocationParams {
    pub targets: Vec<ScanUsagesTarget>,
    #[serde(default)]
    pub include_tests: bool,
    #[serde(default)]
    pub paths: Option<Vec<String>>,
    /// See [`ScanUsagesByReferenceParams::include_same_owner`].
    #[serde(default)]
    pub include_same_owner: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanUsagesTarget {
    pub path: String,
    pub line: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
    /// Optional exact declaration selector used to disambiguate overlapping
    /// declaration ranges at this location. The selector must name a declaration
    /// in `path` that contains the requested location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
}

/// Parameters for [`usage_graph`].
///
/// These fields mirror the scope controls on the scan-usage APIs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageGraphParams {
    /// Include proven same-owner calls between distinct declarations in native graphs.
    #[serde(default)]
    pub include_same_owner: bool,
    /// Include references that live in detected test files.
    #[serde(default)]
    pub include_tests: bool,
    /// Optional project-relative file paths or globs whose declarations are the
    /// graph roots. `None` makes every workspace declaration a root.
    #[serde(default)]
    pub paths: Option<Vec<String>>,
    /// Maximum number of outbound caller-to-callee hops to expand from the roots.
    #[serde(default = "default_usage_graph_depth")]
    pub depth: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanUsagesResult {
    #[serde(skip)]
    pub(crate) surface: ScanUsagesSurface,
    pub scope: ScanUsagesScope,
    pub summary: ScanUsagesSummary,
    pub results: Vec<ScanUsagesEntry>,
}

/// A scan reports itself complete when no entry is incomplete (`summary.partial`
/// is derived from the entries). A gap that cannot be attributed to one symbol
/// marks every entry, withdrawing each absence claim.
impl crate::searchtools::summaries::ReadCompleted for ScanUsagesResult {
    fn reports_complete(&self) -> bool {
        self.results
            .iter()
            .all(|entry| entry.completion.is_complete())
    }

    fn mark_read_incomplete(
        &mut self,
        reason: crate::searchtools::summaries::SummaryIncompleteReason,
    ) {
        let incomplete = crate::result_incomplete::ToolResultIncomplete::from(reason);
        for entry in &mut self.results {
            fold_scan_usages_entry_read_gap(entry, &incomplete);
        }
        // Withdrawn absence claims change the status counts, not only
        // `partial`: the summary is recounted from the folded entries.
        self.summary = build_scan_usages_summary(&self.results);
        self.summary.partial = true;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanUsagesSurface {
    Reference,
    Location,
}

impl ScanUsagesSurface {
    pub(crate) fn tool_name(self) -> &'static str {
        match self {
            Self::Reference => "scan_usages_by_reference",
            Self::Location => "scan_usages_by_location",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanUsagesScope {
    pub include_tests: bool,
    /// Whether the *request* named paths. This stays request-level: it also
    /// gates whether the semantic-model overlay contributes authored
    /// references, so it is not a statement about the session's file set. A
    /// scoped session that names no paths still answers `true` here and names
    /// its file set in `session_subset` instead (#2770).
    pub whole_workspace: bool,
    /// Present only when this session covers an explicitly named subset of the
    /// workspace, in which case this answer is relative to that many files.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_subset: Option<SubsetCoverage>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub paths: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paths_omitted: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ignored_paths: Option<usize>,
    /// Requested `paths` selectors that name no workspace file and no
    /// workspace directory, spelled as the caller wrote them. A selector that
    /// selects nothing cannot support an absence claim, so every entry of a
    /// response carrying this list is reported incomplete (#3092). Bounded
    /// like `paths`.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub unmatched_paths: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unmatched_paths_omitted: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanUsagesSummary {
    pub requested: usize,
    pub resolved: usize,
    pub total_hits: usize,
    pub partial: bool,
    pub found: usize,
    pub verified_absent: usize,
    pub no_external_usages: usize,
    pub unverified_absent: usize,
    pub not_found: usize,
    pub ambiguous: usize,
    pub failure: usize,
    pub too_many_callsites: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum ScanUsagesInput {
    Symbol(String),
    Target(ScanUsagesTarget),
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanUsagesInputKind {
    Symbol,
    Target,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanUsagesStatus {
    Found,
    VerifiedAbsent,
    /// Resolved with zero external usage sites, but one or more same-owner
    /// (self/this receiver or own-type static) sites exist within the declaring
    /// container. Distinct from `verified_absent` so the caller never reads a
    /// confident "no callers" claim when internal callers exist (#1014 facet B).
    NoExternalUsages,
    UnverifiedAbsent,
    NotFound,
    Ambiguous,
    Failure,
    TooManyCallsites,
}

impl ScanUsagesStatus {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Found => "found",
            Self::VerifiedAbsent => "verified_absent",
            Self::NoExternalUsages => "no_external_usages",
            Self::UnverifiedAbsent => "unverified_absent",
            Self::NotFound => "not_found",
            Self::Ambiguous => "ambiguous",
            Self::Failure => "failure",
            Self::TooManyCallsites => "too_many_callsites",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanUsagesAbsenceCaveat {
    UnprovenMatches,
    CandidateFilesTruncated,
    ReferenceOnlySiblings,
    ScanIncomplete,
}

impl ScanUsagesAbsenceCaveat {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::UnprovenMatches => "unproven_matches",
            Self::CandidateFilesTruncated => "candidate_files_truncated",
            Self::ReferenceOnlySiblings => "reference_only_siblings",
            Self::ScanIncomplete => "scan_incomplete",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanUsagesIncompleteReason {
    Cancelled,
    TimeBudget,
    CandidateFiles,
    SourceBytes,
    /// An admitted source file or its syntax could not be loaded.
    SourceUnavailable,
    /// Structured resolution could not enumerate every semantic reference.
    SemanticAnalysis,
    Callsites,
    ResponseBudget,
    /// The selector matched more declarations than the tool will resolve, so
    /// no candidate list was produced. See [`TooManyResolutionCandidates`].
    ResolutionCandidates,
    /// One or more `paths` selectors selected no file the scan could search, so
    /// the answer covers less of the workspace than the request named and
    /// cannot prove absence there (#3092).
    UnmatchedPaths,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanUsagesEntry {
    pub input: ScanUsagesInput,
    pub input_kind: ScanUsagesInputKind,
    pub status: ScanUsagesStatus,
    #[serde(flatten)]
    pub completion: Completion<ScanUsagesIncompleteReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub short_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_hits: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unproven_hits: Option<usize>,
    /// Count of usage sites within the declaring container (self/this receiver
    /// and own-type static calls) that are excluded from external usage counts.
    /// Omitted when zero. Set `include_same_owner` to list them in
    /// `same_owner_files`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub same_owner_sites: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rendering: Option<UsageRendering>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub files: Vec<UsageFileGroup>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub same_owner_files: Vec<UsageFileGroup>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub unproven_files: Vec<UsageFileGroup>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub model_relations: Vec<
        std::sync::Arc<
            brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelRelation,
        >,
    >,
    #[serde(skip_serializing_if = "is_zero", default)]
    pub model_relations_omitted: usize,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub top_enclosing: Vec<UsageEnclosingCount>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub definition_sites_excluded: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_truncated: Option<usize>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub absence_caveats: Vec<ScanUsagesAbsenceCaveat>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub notes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub candidate_targets: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub candidate_details: Vec<AmbiguousUsageCandidateDetail>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_details_total: Option<usize>,
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub candidate_details_truncated: bool,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub candidates: Vec<AmbiguousUsageCandidate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub too_many_candidates: Option<TooManyResolutionCandidates>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fq_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub definition_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub definition_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_files_sample: Option<ScanUsagesCandidateFilesSample>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_callsites: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum UsageRendering {
    Full,
    Lines,
    Summary,
}

#[derive(Debug, Clone, Serialize)]
pub struct SymbolUsages {
    pub symbol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fq_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub definition_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub definition_line: Option<usize>,
    pub total_hits: usize,
    pub unproven_hits: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub same_owner_sites: Option<usize>,
    pub rendering: UsageRendering,
    /// True when the candidate file set exceeded the analyzer's per-query cap
    /// and an arbitrary subset was scanned. Results are partial when set.
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub candidate_files_truncated: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub reference_only_siblings: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub definition_sites_excluded: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_truncated: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub top_enclosing: Vec<UsageEnclosingCount>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub files: Vec<UsageFileGroup>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub same_owner_files: Vec<UsageFileGroup>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub unproven_files: Vec<UsageFileGroup>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub model_relations: Vec<
        std::sync::Arc<
            brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelRelation,
        >,
    >,
}

#[derive(Debug, Clone, Serialize)]
pub struct UsageFileGroup {
    pub path: String,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub hits: Vec<UsageLocation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hit_count: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UsageLocation {
    pub line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_column: Option<usize>,
    pub enclosing: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    #[serde(skip_serializing_if = "is_full_confidence")]
    pub confidence: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AmbiguousUsageSymbol {
    pub symbol: String,
    pub short_name: String,
    pub candidate_targets: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub candidate_details: Vec<AmbiguousUsageCandidateDetail>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_details_total: Option<usize>,
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub candidate_details_truncated: bool,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub candidates: Vec<AmbiguousUsageCandidate>,
    /// True when the candidate file set exceeded the analyzer's per-query cap
    /// and an arbitrary subset was scanned. Results are partial when set.
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub candidate_files_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub definition_sites_excluded: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub too_many_candidates: Option<TooManyResolutionCandidates>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// The selector matched more declarations than `scan_usages` will resolve.
/// The candidate list was skipped, not truncated, so `candidate_targets` is
/// empty and `total_candidates` is the true count of matched declarations --
/// taken from the deduplicated match set before any per-declaration store
/// read. Mirrors `search_symbols`' `too_many_matches` block (#1839).
#[derive(Debug, Clone, Copy, Serialize)]
pub struct TooManyResolutionCandidates {
    pub total_candidates: usize,
    pub cap: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AmbiguousUsageCandidate {
    pub target: String,
    pub total_hits: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AmbiguousUsageCandidateDetail {
    pub target: String,
    pub path: String,
    pub start_line: usize,
    pub end_line: usize,
    pub scan_usages_by_location_target: ScanUsagesTargetSuggestion,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanUsagesTargetSuggestion {
    pub path: String,
    pub line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UsageEnclosingCount {
    pub enclosing: String,
    pub hits: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct UsageFailureInfo {
    /// Symbol requested by the caller.
    pub symbol: String,
    /// Fully qualified symbol reported by the analyzer failure, when available.
    pub fq_name: String,
    /// Stable machine-readable failure category, when available.
    pub reason_kind: String,
    /// Analyzer-provided reason. This is separate from `not_found` because the symbol
    /// resolved, but usage analysis could not produce a trustworthy answer.
    pub reason: String,
    /// True when the candidate file set exceeded the analyzer's per-query cap
    /// and an arbitrary subset was scanned before the failure was produced.
    pub candidate_files_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_files_sample: Option<ScanUsagesCandidateFilesSample>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanUsagesCandidateFilesSample {
    pub scanned: Vec<String>,
    pub omitted: Vec<String>,
    pub omitted_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct TooManyCallsitesInfo {
    pub symbol: String,
    pub short_name: String,
    pub total_callsites: usize,
    pub limit: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// The detected-test-file exclusion for one request, or `None` when test files
/// should be kept. Both `scan_usages` and `usage_graph` filter at the source
/// (before the regex scan and the call-site cap) rather than dropping test hits
/// after the fact: filtering post-hoc would let test hits eat into the cap and
/// turn production-only queries into `TooManyCallsites` errors.
pub(crate) fn test_file_exclusion(
    analyzer: &dyn IAnalyzer,
    include_tests: bool,
) -> Option<Arc<TestFileExclusion<'_>>> {
    (!include_tests).then(|| Arc::new(TestFileExclusion::new(analyzer)))
}

/// Answers "is this file excluded from a non-test scan?" one file at a time,
/// memoized for the life of the request.
///
/// A file is excluded exactly when its classification is `Test` or
/// `TestSupport`. Both kinds require — and are fully determined by — the
/// `test_like` predicate in `classify_resolved_test_file`: a `Test` file is
/// `test_like && contains_test_code`, a `TestSupport` file is
/// `test_like && !contains_test_code`, and every non-`test_like` file lands in
/// `Production`/`Ambiguous`. So membership is decided by [`is_test_like_file`]
/// alone; the `contains_test_code` signal only splits `Test` from
/// `TestSupport`, and both are excluded. That avoids hydrating a file's
/// `FileState` (a full store read + decode of all declarations) solely to read
/// a boolean that cannot change the verdict.
///
/// The per-file verdict is exactly what it was when this was a pre-built set
/// over `analyzer.analyzed_files()`. What changed is *who* gets classified.
/// Pre-classifying every analyzed file also invokes test-file detection for
/// files the search will never read. Consumers only ever ask about files they
/// are about to read: the scan's
/// candidate files and the usage-graph walk's caller files.
/// Every one of those comes from analyzer-indexed declarations, which is the
/// same population the pre-built set was drawn from.
pub(crate) struct TestFileExclusion<'a> {
    analyzer: &'a dyn IAnalyzer,
    /// `file -> is_test_like`. A scan asks about the same candidate file once
    /// per overload and once per requested symbol, so the memo is what keeps
    /// the classification O(distinct candidates) rather than O(asks).
    verdicts: std::sync::Mutex<HashMap<ProjectFile, bool>>,
}

impl<'a> TestFileExclusion<'a> {
    fn new(analyzer: &'a dyn IAnalyzer) -> Self {
        Self {
            analyzer,
            verdicts: std::sync::Mutex::new(HashMap::default()),
        }
    }

    /// Whether `file` is dropped from a non-test scan.
    pub(crate) fn excludes(
        &self,
        file: &ProjectFile,
    ) -> Result<bool, brokk_bifrost_analysis::analyzer::QueryReadIncomplete> {
        if let Some(verdict) = self
            .verdicts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(file)
        {
            return Ok(*verdict);
        }
        // Classify with the lock released: `file_is_test_only` can build a
        // language's route index, and holding the memo lock across it would
        // serialize the whole-workspace usage-graph walk behind one file.
        // A racing duplicate classification is harmless because the predicate is pure.
        let verdict = is_test_like_file(
            self.analyzer,
            file,
            &rel_path_string(file),
            language_for_file(file),
        )?;
        self.verdicts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(file.clone(), verdict);
        Ok(verdict)
    }
}

/// The `test_like` predicate shared by [`classify_resolved_test_file`] and
/// [`TestFileExclusion`]: a file rooted under a test directory, carrying a
/// test filename convention, or reachable only from test-gated code.
///
/// The third disjunct is the structural one (#1546): Rust's sibling test module
/// is declared `#[cfg(test)] mod tests;` by its parent, so neither path rule
/// fires. It is a lookup into the per-language module index rather than a
/// per-file hydration, so it keeps the membership set cheap to build.
pub(crate) fn is_test_like_file(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    path: &str,
    language: Language,
) -> Result<bool, brokk_bifrost_analysis::analyzer::QueryReadIncomplete> {
    if test_paths::is_test_like_path(path, language) {
        Ok(true)
    } else {
        analyzer.file_is_test_only(file)
    }
}

/// Whether `unit`, declared in the file at `path`, is test code: declared under
/// a test path or in a structurally-evidenced test region (#1102). `None` when
/// the analyzer cannot decide, as in a diff endpoint image that omits the
/// module file declaring this one. A caller whose answer depends on the verdict
/// sets `report_unknown` to record why it is missing.
pub(crate) fn declaration_test_status(
    analyzer: &dyn IAnalyzer,
    unit: &CodeUnit,
    path: &str,
    report_unknown: bool,
) -> Option<bool> {
    if test_paths::is_test_like_path(path, language_for_file(unit.source())) {
        return Some(true);
    }
    match analyzer.in_test_region(unit) {
        Ok(is_test) => Some(is_test),
        Err(reason) => {
            if report_unknown {
                analyzer.record_query_incomplete(reason);
            }
            None
        }
    }
}

/// Build a [`UsageFinder`] whose file filter drops the excluded test files and
/// applies the optional path filter — the workspace scoping that both
/// `scan_usages` and `usage_graph` run before querying call sites.
pub(crate) fn scoped_usage_finder<'a>(
    test_files: Option<&Arc<TestFileExclusion<'a>>>,
    path_filter: Option<&Arc<ScanUsagesPathFilter>>,
) -> UsageFinder<'a> {
    let mut finder = UsageFinder::new();
    if let Some(test_files) = test_files {
        // The same verdict twice, on purpose. The retain below is the
        // correctness backstop over every candidate the walk produced; this
        // one reaches *into* the walk, so the type-hierarchy index it triggers
        // is never built over classes this request has already excluded
        // (#1748). Only the test verdict crosses -- see
        // `UsageFinder::with_test_file_exclusion` for why the path filter
        // cannot.
        let excluded = Arc::clone(test_files);
        finder = finder.with_test_file_exclusion(move |file| excluded.excludes(file));

        let test_files = Arc::clone(test_files);
        let path_filter = path_filter.map(Arc::clone);
        // The candidate files reaching this filter are the only files the scan
        // will read, so this is where the test classification is paid for --
        // per candidate, not per workspace file. The path filter runs first:
        // a file outside the requested paths cannot contribute, so its
        // classification, and any failure to classify it, is irrelevant.
        finder = finder.with_file_filter(move |file| {
            if !path_filter
                .as_ref()
                .is_none_or(|filter| filter.matches(file))
            {
                return Ok(false);
            }
            Ok(!test_files.excludes(file)?)
        });
    } else if let Some(path_filter) = path_filter.map(Arc::clone) {
        finder = finder.with_file_filter(move |file| Ok(path_filter.matches(file)));
    }
    finder
}

pub(crate) fn ambiguous_usage_symbol_from_groups(
    analyzer: &dyn IAnalyzer,
    surface: ScanUsagesSurface,
    symbol: String,
    short_name: String,
    groups: Vec<(String, Vec<CodeUnit>)>,
    note: impl Into<String>,
) -> AmbiguousUsageSymbol {
    let note = note.into();
    let total = groups.len();
    let candidate_targets: Vec<String> = groups
        .iter()
        .map(|(selector, _)| selector.clone())
        .collect();
    let candidate_details: Vec<AmbiguousUsageCandidateDetail> =
        if surface == ScanUsagesSurface::Location {
            groups
                .iter()
                .take(SCAN_USAGES_AMBIGUOUS_DETAILS_LIMIT)
                .filter_map(|(selector, units)| {
                    let unit = units.first()?;
                    // `unit` and `range` below both come from the analyzer's
                    // own declaration data, so read the same analyzed
                    // snapshot rather than the live file on disk.
                    let source = analyzer.indexed_source(unit.source())?;
                    let range =
                        code_unit_declaration_name_range(analyzer, unit.source(), &source, unit)?;
                    let path = rel_path_string(unit.source());
                    let line = range.start_line + 1;
                    let column = character_column_for_byte(&source, line, range.start_byte);
                    Some(AmbiguousUsageCandidateDetail {
                        target: selector.clone(),
                        path: path.clone(),
                        start_line: line,
                        end_line: range.end_line + 1,
                        scan_usages_by_location_target: ScanUsagesTargetSuggestion {
                            path,
                            line,
                            column,
                        },
                    })
                })
                .collect()
        } else {
            Vec::new()
        };

    let has_candidate_details = !candidate_details.is_empty();
    AmbiguousUsageSymbol {
        symbol,
        short_name,
        candidate_targets,
        candidate_details,
        candidate_details_total: has_candidate_details.then_some(total),
        candidate_details_truncated: has_candidate_details
            && total > SCAN_USAGES_AMBIGUOUS_DETAILS_LIMIT,
        candidates: Vec::new(),
        candidate_files_truncated: false,
        definition_sites_excluded: None,
        too_many_candidates: None,
        note: Some(
            if surface == ScanUsagesSurface::Location && total > SCAN_USAGES_AMBIGUOUS_DETAILS_LIMIT
            {
                format!(
                    "{} Showing first {} of {total} candidate locations.",
                    note, SCAN_USAGES_AMBIGUOUS_DETAILS_LIMIT
                )
            } else {
                note
            },
        ),
    }
}

/// The reply for a selector that matched more declarations than the tool will
/// resolve. `candidate_targets` is empty on purpose: producing it is the work
/// that was skipped, and an arbitrary subset of twenty thousand namesakes
/// would read as the answer while being meaningless. The count and the cap
/// carry the honest part (#1839).
fn too_many_resolution_candidates_symbol(
    symbol: String,
    total_candidates: usize,
    cap: usize,
) -> AmbiguousUsageSymbol {
    AmbiguousUsageSymbol {
        short_name: symbol.clone(),
        symbol,
        candidate_targets: Vec::new(),
        candidate_details: Vec::new(),
        candidate_details_total: None,
        candidate_details_truncated: false,
        candidates: Vec::new(),
        candidate_files_truncated: false,
        definition_sites_excluded: None,
        too_many_candidates: Some(TooManyResolutionCandidates {
            total_candidates,
            cap,
        }),
        note: Some(too_many_resolution_candidates_note(total_candidates, cap)),
    }
}

pub(crate) fn too_many_resolution_candidates_note(total_candidates: usize, cap: usize) -> String {
    format!(
        "The symbol matched {total_candidates} declarations, over the {cap}-declaration resolution limit for one selector, so no candidate list was produced. Qualify the symbol (add its owner or module), or pick one declaration with `path#symbol`, and re-call."
    )
}

pub(crate) enum ScanUsageTargetResolution {
    Lexical {
        symbol: String,
        file: ProjectFile,
        definition: LexicalDefinition,
    },
    Resolved {
        symbol: String,
        overloads: Vec<CodeUnit>,
    },
    Modeled {
        symbol: String,
        definition: ResolvedUsageDefinition,
    },
    NotFound(NotFoundInput),
    Ambiguous(AmbiguousUsageSymbol),
    Failure(UsageFailureInfo),
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum ScanUsagesLocationSelection {
    Point(usize),
    Line(usize),
}

#[derive(Debug, Clone)]
pub(crate) struct ScanUsageRequest {
    index: usize,
    input: ScanUsagesInput,
    input_kind: ScanUsagesInputKind,
    label: String,
    surface: ScanUsagesSurface,
}

impl ScanUsageRequest {
    pub(crate) fn symbol(index: usize, symbol: String) -> Self {
        Self {
            index,
            input: ScanUsagesInput::Symbol(symbol.clone()),
            input_kind: ScanUsagesInputKind::Symbol,
            label: symbol,
            surface: ScanUsagesSurface::Reference,
        }
    }

    fn target(index: usize, target: ScanUsagesTarget) -> Self {
        let label = scan_usages_target_label(&target);
        Self {
            index,
            input: ScanUsagesInput::Target(target),
            input_kind: ScanUsagesInputKind::Target,
            label,
            surface: ScanUsagesSurface::Location,
        }
    }
}

#[derive(Debug)]
pub(crate) struct ScanUsagesQueryScope {
    path_filter: Option<Arc<ScanUsagesPathFilter>>,
    include_tests: bool,
    ignored_paths: usize,
    session_subset: Option<SubsetCoverage>,
    /// Selectors that name nothing in this workspace: no file, no directory,
    /// and, for a glob, no path it matches (#3092).
    unmatched_paths: Vec<String>,
}

impl ScanUsagesQueryScope {
    fn new(analyzer: &dyn IAnalyzer, paths: Option<&[String]>, include_tests: bool) -> Self {
        let built = build_scan_usages_path_filter(analyzer, paths);
        Self {
            path_filter: built.filter,
            include_tests,
            ignored_paths: built.ignored_paths,
            session_subset: session_subset(analyzer),
            unmatched_paths: built.unmatched_paths,
        }
    }

    fn whole_workspace(&self) -> bool {
        self.path_filter.is_none()
    }

    fn result_scope(&self) -> ScanUsagesScope {
        let (paths, paths_omitted) = self
            .path_filter
            .as_deref()
            .map(ScanUsagesPathFilter::summarized_paths)
            .unwrap_or_default();
        let (unmatched_paths, unmatched_paths_omitted) =
            bounded_scope_paths(self.unmatched_paths.iter().map(String::as_str));
        ScanUsagesScope {
            include_tests: self.include_tests,
            whole_workspace: self.whole_workspace(),
            session_subset: self.session_subset,
            paths,
            paths_omitted,
            ignored_paths: some_if_nonzero(self.ignored_paths),
            unmatched_paths,
            unmatched_paths_omitted,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct IndexedResolvedScanTarget {
    request: ScanUsageRequest,
    symbol: String,
    overloads: Vec<CodeUnit>,
    location_selected: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ScanUsagesExecutionContext {
    cancellation: CancellationToken,
    max_candidate_files: usize,
    max_path_scoped_candidate_files: usize,
    max_source_bytes: usize,
    max_callsites: usize,
}

impl ScanUsagesExecutionContext {
    pub(crate) fn for_composite_query(cancellation: CancellationToken) -> Self {
        Self {
            cancellation,
            ..Self::default()
        }
    }

    pub(crate) fn with_cancellation(cancellation: CancellationToken) -> Self {
        Self {
            cancellation,
            ..Self::default()
        }
    }

    fn interruption_reason(&self) -> ScanUsagesIncompleteReason {
        if self.cancellation.is_timed_out() {
            ScanUsagesIncompleteReason::TimeBudget
        } else {
            ScanUsagesIncompleteReason::Cancelled
        }
    }

    #[cfg(test)]
    pub(crate) fn with_limits(
        cancellation: CancellationToken,
        max_candidate_files: usize,
        max_path_scoped_candidate_files: usize,
        max_source_bytes: usize,
        max_callsites: usize,
    ) -> Self {
        Self {
            cancellation,
            max_candidate_files,
            max_path_scoped_candidate_files,
            max_source_bytes,
            max_callsites,
        }
    }
}

impl Default for ScanUsagesExecutionContext {
    fn default() -> Self {
        Self {
            cancellation: CancellationToken::default(),
            max_candidate_files: DEFAULT_MAX_FILES,
            max_path_scoped_candidate_files: SCAN_USAGES_PATH_SCOPED_MAX_FILES,
            max_source_bytes: SCAN_USAGES_MAX_SOURCE_BYTES,
            max_callsites: SCAN_USAGES_MAX_CALLSITES,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum ScanUsagesWorkEntry {
    Usage {
        request: ScanUsageRequest,
        state: SymbolUsageRenderState,
        candidate_files_sample: Option<ScanUsagesCandidateFilesSample>,
        target_is_method: bool,
        incomplete_reason: Option<ScanUsagesIncompleteReason>,
    },
    NotFound {
        request: ScanUsageRequest,
        item: NotFoundInput,
    },
    Ambiguous {
        request: ScanUsageRequest,
        item: AmbiguousUsageSymbol,
        incomplete_reason: Option<ScanUsagesIncompleteReason>,
    },
    Failure {
        request: ScanUsageRequest,
        failure: UsageFailureInfo,
        incomplete_reason: Option<ScanUsagesIncompleteReason>,
    },
    Incomplete {
        request: ScanUsageRequest,
        symbol: Option<String>,
        reason: ScanUsagesIncompleteReason,
        message: String,
    },
    TooManyCallsites {
        request: ScanUsageRequest,
        state: SymbolUsageRenderState,
        short_name: String,
        total_callsites: usize,
        limit: usize,
        target_is_method: bool,
        candidate_files_sample: Option<ScanUsagesCandidateFilesSample>,
    },
}

/// Raw reference sites collected before the interactive response renderer.
///
/// This is crate-private because the public scan result remains bounded for
/// interactive callers. Consumers that need source-backed evidence can use
/// this result without inheriting the presentation renderer's file and byte
/// limits.
#[derive(Debug, Clone)]
pub(crate) struct ScanUsagesReferenceSites {
    pub(crate) input: ScanUsagesTarget,
    pub(crate) files: Vec<ScanUsagesReferenceFile>,
    pub(crate) incomplete_reason: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ScanUsagesReferenceFile {
    pub(crate) path: String,
    pub(crate) hits: usize,
    pub(crate) lines: Vec<usize>,
}

fn cpp_language_support(
    hook: &str,
) -> &'static dyn brokk_bifrost_analysis::analyzer::languages::LanguageSupport {
    brokk_bifrost_analysis::analyzer::languages::language_support_for_hook(Language::Cpp, hook)
        .expect("the C++ language support is registered")
}

fn macro_lexical_usage_rows(
    analyzer: &dyn IAnalyzer,
    target_file: &ProjectFile,
    target_definition: &LexicalDefinition,
    path_filter: Option<&ScanUsagesPathFilter>,
    include_tests: bool,
    context: &ScanUsagesExecutionContext,
) -> (Vec<UsageHitRow>, Option<ScanUsagesIncompleteReason>, bool) {
    let test_files = (!include_tests).then(|| TestFileExclusion::new(analyzer));
    let files = cpp_language_support("macro_lexical_candidate_files")
        .macro_lexical_candidate_files(analyzer, target_file, &context.cancellation);
    let mut admitted = Vec::new();
    for file in files {
        if path_filter.is_some_and(|filter| !filter.matches(&file)) {
            continue;
        }
        if let Some(tests) = &test_files {
            match tests.excludes(&file) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(reason) => {
                    analyzer.record_query_incomplete(reason);
                    return (
                        Vec::new(),
                        Some(ScanUsagesIncompleteReason::SemanticAnalysis),
                        false,
                    );
                }
            }
        }
        admitted.push(file);
    }
    let mut files = admitted;
    files.sort_by_key(|file| (file != target_file, file.clone()));
    if files.len() > context.max_candidate_files {
        return (
            Vec::new(),
            Some(ScanUsagesIncompleteReason::CandidateFiles),
            false,
        );
    }
    let mut rows = Vec::new();
    let mut source_bytes = 0usize;
    for file in files {
        if context.cancellation.is_cancelled() {
            return (rows, Some(context.interruption_reason()), false);
        }
        let Some(source) = analyzer.indexed_source(&file) else {
            return (
                rows,
                Some(ScanUsagesIncompleteReason::SourceUnavailable),
                false,
            );
        };
        source_bytes = source_bytes.saturating_add(source.len());
        if source_bytes > context.max_source_bytes {
            return (rows, Some(ScanUsagesIncompleteReason::SourceBytes), false);
        }
        let syntax = DeclarationNameRangeContext::new(&file, source);
        let source = syntax.content();
        let Some(root) = syntax.root_node() else {
            return (
                rows,
                Some(ScanUsagesIncompleteReason::SourceUnavailable),
                false,
            );
        };
        let usages = cpp_language_support("macro_lexical_references").macro_lexical_references(
            analyzer,
            &file,
            root,
            source,
            usize::MAX,
            &mut || context.cancellation.is_cancelled(),
        );
        if usages.cancelled {
            return (rows, Some(context.interruption_reason()), false);
        }
        if usages.truncated {
            return (rows, Some(ScanUsagesIncompleteReason::Callsites), true);
        }
        let line_starts = syntax.line_starts();
        for (range, binding) in usages.references {
            if binding.definition != *target_file
                || binding.name_range.start != target_definition.name_range.start_byte
                || binding.name_range.end != target_definition.name_range.end_byte
            {
                continue;
            }
            if rows.len() == context.max_callsites {
                return (rows, None, true);
            }
            let start = brokk_bifrost_core::text_utils::line_column_for_offset(
                source,
                line_starts,
                range.start,
            );
            let end = brokk_bifrost_core::text_utils::line_column_for_offset(
                source,
                line_starts,
                range.end,
            );
            let line_start = line_starts[start.0 - 1];
            let line_end = line_starts.get(start.0).copied().unwrap_or(source.len());
            let source_range = Range {
                start_byte: range.start,
                end_byte: range.end,
                start_line: start.0 - 1,
                end_line: end.0 - 1,
            };
            let enclosing = analyzer
                .enclosing_code_unit(&file, &source_range)
                .map(|unit| unit.fq_name())
                .unwrap_or_else(|| rel_path_string(&file));
            rows.push(UsageHitRow {
                path: rel_path_string(&file),
                line: start.0,
                column: Some(start.1),
                end_line: Some(end.0),
                end_column: Some(end.1),
                start_offset: range.start,
                end_offset: range.end,
                enclosing,
                kind: UsageHitKind::Reference,
                reason_kind: None,
                snippet: source[line_start..line_end].trim_end().to_owned(),
                confidence: 1.0,
                reference_kind: brokk_bifrost_core::analyzer::usages::model::facets_from_classified(
                    None,
                ),
            });
        }
    }
    rows.sort_by(|left, right| {
        (&left.path, left.start_offset).cmp(&(&right.path, right.start_offset))
    });
    rows.dedup_by(|left, right| {
        left.path == right.path
            && left.start_offset == right.start_offset
            && left.end_offset == right.end_offset
    });
    (rows, None, false)
}

fn lexical_label_usage_rows(
    analyzer: &dyn IAnalyzer,
    target_file: &ProjectFile,
    target_definition: &LexicalDefinition,
    path_filter: Option<&ScanUsagesPathFilter>,
    include_tests: bool,
    context: &ScanUsagesExecutionContext,
) -> (Vec<UsageHitRow>, Option<ScanUsagesIncompleteReason>, bool) {
    let test_files = (!include_tests).then(|| TestFileExclusion::new(analyzer));
    if context.cancellation.is_cancelled()
        || language_for_file(target_file) != Language::Cpp
        || path_filter.is_some_and(|filter| !filter.matches(target_file))
    {
        return (
            Vec::new(),
            context
                .cancellation
                .is_cancelled()
                .then(|| context.interruption_reason()),
            false,
        );
    }
    if let Some(tests) = &test_files {
        match tests.excludes(target_file) {
            Ok(true) => return (Vec::new(), None, false),
            Ok(false) => {}
            Err(reason) => {
                analyzer.record_query_incomplete(reason);
                return (
                    Vec::new(),
                    Some(ScanUsagesIncompleteReason::SemanticAnalysis),
                    false,
                );
            }
        }
    }
    let Some(source) = analyzer.indexed_source(target_file) else {
        return (Vec::new(), None, false);
    };
    if source.len() > context.max_source_bytes {
        return (
            Vec::new(),
            Some(ScanUsagesIncompleteReason::SourceBytes),
            false,
        );
    }
    let mut rows = Vec::new();
    let syntax_context = DeclarationNameRangeContext::new(target_file, source);
    let source = syntax_context.content();
    let Some(root) = syntax_context.root_node() else {
        return (rows, None, false);
    };
    let line_starts = syntax_context.line_starts();
    let usages = c_label_usage_ranges(
        root,
        source,
        target_definition,
        context.max_callsites,
        || context.cancellation.is_cancelled(),
    );
    if usages.cancelled {
        return (rows, Some(context.interruption_reason()), false);
    }
    for range in usages.ranges {
        let start = brokk_bifrost_core::text_utils::line_column_for_offset(
            source,
            line_starts,
            range.start_byte,
        );
        let end = brokk_bifrost_core::text_utils::line_column_for_offset(
            source,
            line_starts,
            range.end_byte,
        );
        let line_start = line_starts[start.0.saturating_sub(1)];
        let line_end = line_starts.get(start.0).copied().unwrap_or(source.len());
        let snippet = source[line_start..line_end].trim_end().to_owned();
        let enclosing = analyzer
            .enclosing_code_unit(target_file, &range)
            .map(|unit| unit.fq_name().to_owned())
            .unwrap_or_else(|| rel_path_string(target_file));
        rows.push(UsageHitRow {
            path: rel_path_string(target_file),
            line: start.0,
            column: Some(start.1),
            end_line: Some(end.0),
            end_column: Some(end.1),
            start_offset: range.start_byte,
            end_offset: range.end_byte,
            enclosing,
            kind: UsageHitKind::Reference,
            reason_kind: None,
            snippet,
            confidence: 1.0,
            reference_kind: brokk_bifrost_core::analyzer::usages::model::facets_from_classified(
                None,
            ),
        });
    }
    rows.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.start_offset.cmp(&right.start_offset))
    });
    (rows, None, usages.truncated)
}

impl ScanUsagesWorkEntry {
    fn index(&self) -> usize {
        match self {
            ScanUsagesWorkEntry::Usage { request, .. }
            | ScanUsagesWorkEntry::NotFound { request, .. }
            | ScanUsagesWorkEntry::Ambiguous { request, .. }
            | ScanUsagesWorkEntry::Failure { request, .. }
            | ScanUsagesWorkEntry::Incomplete { request, .. }
            | ScanUsagesWorkEntry::TooManyCallsites { request, .. } => request.index,
        }
    }
}

/// Whether an interrupted query still carries sites worth reporting.
fn fuzzy_result_has_hits(result: &FuzzyResult) -> bool {
    match result {
        FuzzyResult::Success {
            hits_by_overload, ..
        }
        | FuzzyResult::Incomplete {
            hits_by_overload, ..
        } => hits_by_overload.values().any(|hits| !hits.is_empty()),
        FuzzyResult::TooManyCallsites { sample_hits, .. } => !sample_hits.is_empty(),
        FuzzyResult::Failure { .. } => false,
    }
}

fn query_incomplete_reason(
    completion: UsageQueryCompletion,
    interruption_reason: ScanUsagesIncompleteReason,
) -> Option<ScanUsagesIncompleteReason> {
    match completion {
        UsageQueryCompletion::Complete => None,
        UsageQueryCompletion::Cancelled => Some(interruption_reason),
        UsageQueryCompletion::CandidateFilesBudgetExhausted => {
            Some(ScanUsagesIncompleteReason::CandidateFiles)
        }
        UsageQueryCompletion::SourceBytesBudgetExhausted => {
            Some(ScanUsagesIncompleteReason::SourceBytes)
        }
    }
}

fn incomplete_recovery_message(
    reason: ScanUsagesIncompleteReason,
    surface: ScanUsagesSurface,
) -> String {
    match reason {
        ScanUsagesIncompleteReason::Cancelled => format!(
            "usage analysis was cancelled; after cancellation clears, re-call {}",
            surface.tool_name()
        ),
        ScanUsagesIncompleteReason::TimeBudget => {
            format!(
                "usage analysis exhausted its wall-clock time budget; narrow `paths` or use a more specific selector, then re-call {}",
                surface.tool_name()
            )
        }
        ScanUsagesIncompleteReason::CandidateFiles => {
            format!(
                "usage analysis exhausted its candidate-file budget; narrow `paths`, then re-call {}",
                surface.tool_name()
            )
        }
        ScanUsagesIncompleteReason::SourceBytes => {
            format!(
                "usage analysis exhausted its source-byte budget; narrow `paths`, then re-call {}",
                surface.tool_name()
            )
        }
        ScanUsagesIncompleteReason::SourceUnavailable => format!(
            "Source or syntax was unavailable for an admitted file; {} could not complete the reference scan.",
            surface.tool_name()
        ),
        ScanUsagesIncompleteReason::SemanticAnalysis => {
            "Usage analysis did not complete semantic enumeration; absence is unverified."
                .to_string()
        }
        ScanUsagesIncompleteReason::Callsites => format!(
            "usage analysis exhausted its callsite budget; narrow `paths` or use a more specific selector, then re-call {}",
            surface.tool_name()
        ),
        ScanUsagesIncompleteReason::ResponseBudget => format!(
            "usage results were summarized to fit the response budget; re-call {} with one target to maximize retained detail, but exhaustive modeled relation retrieval is unavailable",
            surface.tool_name()
        ),
        ScanUsagesIncompleteReason::ResolutionCandidates => format!(
            "the selector matched more declarations than usage analysis will resolve; qualify it (or use `path#symbol` from a previous ambiguous reply), then re-call {}",
            surface.tool_name()
        ),
        ScanUsagesIncompleteReason::UnmatchedPaths => format!(
            "one or more `paths` selectors selected no searchable file, so this answer covers less than the request named; check the spelling in `scope.unmatched_paths` against the workspace tree, then re-call {}",
            surface.tool_name()
        ),
    }
}

fn mark_incomplete(
    entry: &mut ScanUsagesEntry,
    reason: ScanUsagesIncompleteReason,
    surface: ScanUsagesSurface,
) -> bool {
    let mut changed = entry.completion.incomplete_reason() != Some(reason);
    entry.completion = Completion::incomplete(reason);
    let recovery = incomplete_recovery_message(reason, surface);
    if entry.message.is_none() {
        entry.message = Some(recovery);
        changed = true;
    } else if entry.message.as_deref() != Some(recovery.as_str())
        && !entry.notes.contains(&recovery)
    {
        entry.notes.push(recovery);
        changed = true;
    }
    changed
}

fn incomplete_work_entry(
    request: ScanUsageRequest,
    symbol: Option<String>,
    reason: ScanUsagesIncompleteReason,
) -> ScanUsagesWorkEntry {
    let message = incomplete_recovery_message(reason, request.surface);
    ScanUsagesWorkEntry::Incomplete {
        request,
        symbol,
        reason,
        message,
    }
}

fn incomplete_requests(
    symbols: Vec<ScanUsageRequest>,
    targets: Vec<ScanUsageRequest>,
    reason: ScanUsagesIncompleteReason,
) -> Vec<ScanUsagesWorkEntry> {
    targets
        .into_iter()
        .chain(symbols)
        .map(|request| {
            let symbol = matches!(request.input_kind, ScanUsagesInputKind::Symbol)
                .then(|| request.label.clone());
            incomplete_work_entry(request, symbol, reason)
        })
        .collect()
}

pub fn scan_usages_target_label(target: &ScanUsagesTarget) -> String {
    match target.column {
        Some(column) => format!("{}:{}:{column}", target.path, target.line),
        None => format!("{}:{}", target.path, target.line),
    }
}

pub(crate) fn location_selector_failure(
    target: &ScanUsagesTarget,
    reason_kind: &str,
    reason: impl Into<String>,
) -> ScanUsageTargetResolution {
    let hint = usage_failure_hint(ScanUsagesSurface::Location, reason_kind, None, true, false);
    ScanUsageTargetResolution::Failure(UsageFailureInfo {
        symbol: scan_usages_target_label(target),
        fq_name: String::new(),
        reason_kind: reason_kind.to_string(),
        reason: reason.into(),
        candidate_files_truncated: false,
        candidate_files_sample: None,
        hint,
    })
}

pub(crate) fn usage_failure_hint(
    surface: ScanUsagesSurface,
    reason_kind: &str,
    target: Option<&CodeUnit>,
    location_selected: bool,
    candidate_files_truncated: bool,
) -> Option<String> {
    if reason_kind == "unsupported_target_shape" {
        return Some(unsupported_target_shape_guidance(target));
    }

    if candidate_files_truncated {
        return Some(format!(
            "The candidate file set exceeded the per-query cap; re-call {} with narrower `paths` to reduce the scan scope.",
            surface.tool_name()
        ));
    }

    match (reason_kind, location_selected) {
        ("no_graph_seed", true) => Some(
            "No export seed was resolved for this selected definition. Use search_symbols or get_symbol_sources to choose an exported declaration, or narrow `paths` to likely callers."
                .to_string(),
        ),
        ("no_graph_seed", false) => Some(
            "No export seed was resolved for this symbol. Use search_symbols or get_symbol_sources to choose an exported declaration, then re-call scan_usages_by_reference with that symbol."
                .to_string(),
        ),
        ("unsupported_target_language", _)
        | ("missing_analyzer_capability", _)
        | ("unsupported_target_shape", _) => None,
        _ => None,
    }
}

pub(crate) fn unsupported_target_shape_message(target: Option<&CodeUnit>) -> String {
    let Some(target) = target else {
        return "`scan_usages` cannot resolve this declaration kind yet".to_string();
    };
    format!(
        "`scan_usages` cannot resolve {} {} declarations yet",
        scan_usages_language_name(language_for_target(target)),
        target.kind().display_lowercase(),
    )
}

pub(crate) const UNSUPPORTED_TARGET_SHAPE_GUIDANCE: &str = "Use `get_symbol_sources` to inspect the declaration, then `query_code` to find syntactic candidates; `query_code` does not resolve references.";

pub(crate) fn unsupported_target_shape_guidance(target: Option<&CodeUnit>) -> String {
    let Some(target) = target else {
        return UNSUPPORTED_TARGET_SHAPE_GUIDANCE.to_string();
    };

    if target.is_macro() {
        return function_like_macro_query_guidance(
            language_for_target(target),
            target.identifier(),
        );
    }

    UNSUPPORTED_TARGET_SHAPE_GUIDANCE.to_string()
}

pub(crate) fn function_like_macro_query_guidance(language: Language, identifier: &str) -> String {
    let query = function_like_macro_query(language, identifier);
    format!(
        "Use `get_symbol_sources` to inspect the macro. For a function-like macro, call `query_code` with `{query}` to find syntactic invocation candidates; `query_code` does not resolve references."
    )
}

pub(crate) fn function_like_macro_query(language: Language, identifier: &str) -> String {
    serde_json::json!({
        "languages": [language.config_label()],
        "match": { "kind": "call", "callee": { "name": identifier } }
    })
    .to_string()
}

pub(crate) fn scan_usages_language_name(language: Language) -> &'static str {
    match language {
        Language::None => "this language",
        Language::Java => "Java",
        Language::Go => "Go",
        Language::Cpp => "C/C++",
        Language::JavaScript => "JavaScript",
        Language::TypeScript => "TypeScript",
        Language::Python => "Python",
        Language::Rust => "Rust",
        Language::Php => "PHP",
        Language::Scala => "Scala",
        Language::CSharp => "C#",
        Language::Ruby => "Ruby",
        Language::Kotlin => "Kotlin",
    }
}

pub(crate) fn scan_usages_anchor_not_found_input(
    input: impl Into<String>,
    anchor: &str,
    name: &str,
    resolved_targets: &[CodeUnit],
) -> NotFoundInput {
    if resolved_targets
        .iter()
        .all(|target| language_for_target(target) == Language::Cpp && target.is_macro())
        && !resolved_targets.is_empty()
    {
        let target = &resolved_targets[0];
        return not_found_input(
            input,
            Some(format!(
                "`{name}` has no definition in `{anchor}`. It resolves elsewhere as a C/C++ macro, which `scan_usages` cannot resolve. {}",
                unsupported_target_shape_guidance(Some(target)),
            )),
        );
    }

    anchor_not_found_input(input, anchor, name)
}

pub(crate) fn character_column_for_byte(source: &str, line: usize, byte: usize) -> Option<usize> {
    if line == 0 || byte > source.len() || !source.is_char_boundary(byte) {
        return None;
    }
    let line_starts = compute_line_starts(source);
    let line_start = *line_starts.get(line - 1)?;
    let line_end = line_starts.get(line).copied().unwrap_or(source.len());
    let slice = source.get(line_start..byte.min(line_end))?;
    Some(slice.chars().count() + 1)
}

fn c_label_on_line(
    root: tree_sitter::Node<'_>,
    source: &str,
    line: usize,
    selector: Option<&str>,
) -> Option<(String, LexicalDefinition)> {
    let mut candidates = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "labeled_statement"
            && node.start_position().row + 1 == line
            && let Some(label) = node.child_by_field_name("label")
            && let Some(identifier) = source.get(label.byte_range())
            && selector.is_none_or(|requested| requested == identifier)
            && let Some(definition) = resolve_lexical_binding(
                Language::Cpp,
                root,
                source,
                label.start_byte(),
                label.end_byte(),
                identifier,
            )
            && let LexicalBindingResolution::OtherLocal(definition) = definition
            && definition.kind == DeclarationKind::StatementLabel
        {
            candidates.push((identifier.to_owned(), definition));
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    let [candidate] = candidates.as_slice() else {
        return None;
    };
    Some(candidate.clone())
}

pub(crate) fn resolve_scan_usages_target(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    resolver: &WorkspaceFileResolver,
    target: ScanUsagesTarget,
) -> ScanUsageTargetResolution {
    let file = match resolver.resolve_literal(target.path.trim()) {
        ResolvedFileInput::File(file) => file,
        ResolvedFileInput::Ambiguous(item) => {
            return location_selector_failure(
                &target,
                "ambiguous_path",
                format!(
                    "`{}` is ambiguous; matches: {}",
                    item.input,
                    item.matches.join(", ")
                ),
            );
        }
        ResolvedFileInput::AnalyzerOwned(item) => {
            return ScanUsageTargetResolution::NotFound(NotFoundInput {
                input: scan_usages_target_label(&target),
                ..analyzer_owned_not_found_input(&item)
            });
        }
        ResolvedFileInput::NotFound(path) => {
            return ScanUsageTargetResolution::NotFound(file_not_found_input(format!(
                "{} ({path} does not resolve to a workspace file)",
                scan_usages_target_label(&target)
            )));
        }
        ResolvedFileInput::Blocked { input, kind } => {
            return location_selector_failure(
                &target,
                blocked_input_kind(kind),
                blocked_input_message(&input, kind),
            );
        }
    };

    // Location ranges use the current source projection. Read the same
    // working-tree source for line and column conversion, then fall back to
    // the indexed snapshot when the file is not readable.
    let source = match analyzer.project().read_source(&file) {
        Ok(source) => source,
        Err(_) => match analyzer.indexed_source(&file) {
            Some(source) => source,
            None => {
                return location_selector_failure(
                    &target,
                    "read_failed",
                    format!(
                        "failed to read `{}`: not indexed by analyzer",
                        rel_path_string(&file)
                    ),
                );
            }
        },
    };

    if target.column == Some(0) {
        return location_selector_failure(
            &target,
            "invalid_location",
            scan_usages_location_diagnostic(&target, &source, "column must be 1-based"),
        );
    }

    let line_starts = compute_line_starts(&source);
    let line = target.line;
    if line == 0 || line > line_starts.len() {
        return location_selector_failure(
            &target,
            "invalid_location",
            scan_usages_location_diagnostic(
                &target,
                &source,
                &format!(
                    "line {line} is outside 1..={} for this file",
                    line_starts.len()
                ),
            ),
        );
    }
    let selection = if let Some(column) = target.column {
        let line_start = line_starts[line - 1];
        let line_end = line_starts.get(line).copied().unwrap_or(source.len());
        match brokk_bifrost_core::analyzer::usages::reference_site::byte_offset_for_character_column(
            &source, line_start, line_end, line, column,
        ) {
            Ok(point) => ScanUsagesLocationSelection::Point(point),
            Err(reason) => {
                return location_selector_failure(
                    &target,
                    "invalid_location",
                    scan_usages_location_diagnostic(&target, &source, &reason),
                );
            }
        }
    } else {
        ScanUsagesLocationSelection::Line(line)
    };

    let selector = match target.symbol.as_deref() {
        None => None,
        Some(symbol) => match split_definition_selector_with_workspace_files(resolver, symbol) {
            DefinitionSelector::Name(name) => Some(name),
            DefinitionSelector::FileAnchored { anchor, lookup } => {
                let anchor_file = match resolver.resolve_literal(&anchor) {
                    ResolvedFileInput::File(file) => file,
                    ResolvedFileInput::Ambiguous(item) => {
                        return location_selector_failure(
                            &target,
                            "ambiguous_path",
                            format!(
                                "selector anchor `{}` is ambiguous; matches: {}",
                                item.input,
                                item.matches.join(", ")
                            ),
                        );
                    }
                    ResolvedFileInput::AnalyzerOwned(item) => {
                        return ScanUsageTargetResolution::NotFound(NotFoundInput {
                            input: scan_usages_target_label(&target),
                            ..analyzer_owned_not_found_input(&item)
                        });
                    }
                    ResolvedFileInput::NotFound(path) => {
                        return ScanUsageTargetResolution::NotFound(not_found_input(
                            scan_usages_target_label(&target),
                            Some(format!(
                                "selector anchor `{path}` does not resolve to a workspace file"
                            )),
                        ));
                    }
                    ResolvedFileInput::Blocked { input, kind } => {
                        return location_selector_failure(
                            &target,
                            blocked_input_kind(kind),
                            blocked_input_message(&input, kind),
                        );
                    }
                };
                if anchor_file != file {
                    return ScanUsageTargetResolution::NotFound(not_found_input(
                        scan_usages_target_label(&target),
                        Some(format!(
                            "selector anchor `{anchor}` does not match target path `{}`",
                            rel_path_string(&file)
                        )),
                    ));
                }
                Some(lookup)
            }
        },
    };

    let range_context = DeclarationNameRangeContext::new(&file, source);
    let source = range_context.content();

    if let ScanUsagesLocationSelection::Point(point) = selection
        && language_for_file(&file) == Language::Cpp
        && let Some(root) = range_context.root_node()
        && let Some(definition) = cpp_language_support("macro_lexical_definition")
            .macro_lexical_definition(
                analyzer,
                &file,
                root,
                source,
                point,
                point.saturating_add(1),
            )
        && selector.is_none_or(|requested| requested == definition.identifier)
    {
        return ScanUsageTargetResolution::Lexical {
            symbol: definition.identifier.clone(),
            file: definition.source_file.clone().unwrap_or(file),
            definition,
        };
    }

    if let ScanUsagesLocationSelection::Point(point) = selection
        && let Some(root) = range_context.root_node()
        && let Some(node) = root.named_descendant_for_byte_range(point, point.saturating_add(1))
        && let Some(identifier) = source.get(node.byte_range())
        && let Some(LexicalBindingResolution::OtherLocal(definition)) = resolve_lexical_binding(
            Language::Cpp,
            root,
            source,
            node.start_byte(),
            node.end_byte(),
            identifier,
        )
        && definition.kind == DeclarationKind::StatementLabel
        && selector.is_none_or(|requested| requested == identifier)
    {
        return ScanUsageTargetResolution::Lexical {
            symbol: identifier.to_owned(),
            file,
            definition,
        };
    }
    if let ScanUsagesLocationSelection::Line(line) = selection
        && let Some(root) = range_context.root_node()
        && let Some((symbol, definition)) = c_label_on_line(root, source, line, selector)
    {
        return ScanUsageTargetResolution::Lexical {
            symbol,
            file,
            definition,
        };
    }

    if let Some(overlay) = analyzer.semantic_model_overlay_read().published() {
        let path = rel_path_string(&file);
        let authored = overlay.symbols_at_authored_path(&path);
        // A possible record of an open lookup is a candidate, never the target.
        let authored_open = matches!(
            authored.disposition,
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(
                _
            )
        );
        let mut modeled = authored
            .records
            .into_iter()
            .filter(|symbol| {
                let brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelLocation::Authored(anchor) =
                    &symbol.location
                else {
                    return false;
                };
                // Semantic-model authored anchors carry the analyzer's 1-based
                // stored-range line convention (built from `facts.line_of_byte`
                // and `analyzer.ranges`); normalize to the 0-based rows
                // `scan_usages_target_matches_range` compares against (#2709).
                let range = brokk_bifrost_core::analyzer::model::Range {
                    start_byte: anchor.range.start_byte,
                    end_byte: anchor.range.end_byte,
                    start_line: anchor.range.start_line.saturating_sub(1),
                    end_line: anchor.range.end_line.saturating_sub(1),
                };
                scan_usages_target_matches_range(selection, range)
                    && selector.is_none_or(|requested| {
                        symbol.id == requested
                            || symbol.name == requested
                            || symbol.qualified_name == requested
                    })
            })
            .collect::<Vec<_>>();
        modeled.sort_by(|left, right| left.id.cmp(&right.id));
        modeled.dedup_by(|left, right| left.id == right.id);
        if !authored_open && modeled.len() == 1 && !modeled[0].provenance.ambiguous {
            let symbol = modeled[0].clone();
            return ScanUsageTargetResolution::Modeled {
                symbol: symbol.qualified_name.clone(),
                definition: ResolvedUsageDefinition {
                    fq_name: symbol.qualified_name.clone(),
                    path,
                    line: symbol.location.range().start_line,
                },
            };
        }
        if !modeled.is_empty() {
            let candidate_targets = modeled
                .iter()
                .map(|symbol| symbol.qualified_name.clone())
                .collect::<Vec<_>>();
            return ScanUsageTargetResolution::Ambiguous(AmbiguousUsageSymbol {
                symbol: scan_usages_target_label(&target),
                short_name: target.symbol.clone().unwrap_or_default(),
                candidate_targets,
                candidate_details: Vec::new(),
                candidate_details_total: None,
                candidate_details_truncated: false,
                candidates: Vec::new(),
                candidate_files_truncated: false,
                definition_sites_excluded: None,
                too_many_candidates: None,
                note: Some(
                    "Ambiguous modeled location; provide an exact model declaration selector."
                        .to_owned(),
                ),
            });
        }
    }

    // The selector to match is an explicit parameter (not closed over) so the
    // same pool computation can be re-run with `selector_arg: None` below for
    // the not_found corrective hint, which asks "what's actually here" rather
    // than "what matches the caller's spelling".
    let location_units =
        |units: Vec<CodeUnit>,
         selector_arg: Option<&str>,
         accept_declaration_range: bool,
         matches_selector: &dyn Fn(&CodeUnit, &str) -> bool| {
            units
                .into_iter()
                .filter_map(|unit| {
                    let selector_matches =
                        selector_arg.is_some_and(|symbol| matches_selector(&unit, symbol));
                    let mut ranges = if selector_matches || selector_arg.is_none() {
                        range_context.location_name_ranges(analyzer, &unit)
                    } else {
                        return None;
                    };
                    if selector_matches && (accept_declaration_range || unit.is_module()) {
                        // `location_ranges` carries the analyzer's 1-based
                        // stored-range line convention (#2428), while the
                        // derived name ranges above are 0-based tree-sitter
                        // rows and `scan_usages_target_matches_range` compares
                        // against the 0-based family. Normalize where the two
                        // families meet so a probe at the declaration's own
                        // reported start line (e.g. an annotation line) is
                        // accepted and one line past end is rejected (#2709).
                        ranges.extend(analyzer.location_ranges(&unit).into_iter().map(|range| {
                            Range {
                                start_line: range.start_line.saturating_sub(1),
                                end_line: range.end_line.saturating_sub(1),
                                ..range
                            }
                        }));
                        ranges.sort_unstable();
                        ranges.dedup();
                    }
                    let best_span = ranges
                        .into_iter()
                        .filter(|range| scan_usages_target_matches_range(selection, *range))
                        .map(|range| range.end_byte.saturating_sub(range.start_byte))
                        .min()?;
                    Some((unit, best_span))
                })
                .collect::<Vec<_>>()
        };

    // Exact selector forms (fq_name, definition_selector, and the display
    // symbol) are tried first; a bare identifier is accepted as a
    // location-pinned short name only in a second pass, and only when no
    // exact form matched anything at this location. This ordering is the
    // fix for #1231: without it, a short-name coincidence elsewhere in the
    // matching_units pool could out-narrow (or otherwise interfere with) a
    // genuine exact-selector match at the same location.
    // The display spelling is accepted here, not printed: it is a spelling a
    // reader plausibly types, and this check asks what the caller may have
    // meant, not which selector a result offers. `display_symbol_for_target`
    // answers the printing question instead and keeps index decoration when
    // the stripped spelling belongs to a sibling (#3302).
    let selector_matches_exact_form = |unit: &CodeUnit, symbol: &str| {
        unit.fq_name() == symbol
            || definition_selector(unit) == symbol
            || display_symbol_name(language_for_target(unit), unit.fq_name_str()) == symbol
    };
    // The location pins a single declaration, so a selector may omit leading
    // namespace or aggregate segments. Parse the selector with the language's
    // structured name reader and compare its segment texts with the candidate's
    // FQ suffix. This admits both a bare nested type (`BL_TYPE`) and a member
    // with a partially-qualified owner (`Big.x`) even when C++ renders the
    // omitted aggregate prefix with `$` (`PBlock$BL_TYPE`, `nk_alignof$Big.x`).
    // Exact selectors still get the first pass above, before this location-pinned
    // suffix match can consider them.
    let selector_matches_short_name = |unit: &CodeUnit, symbol: &str| {
        let language = language_for_target(unit);
        let selector = parse_symbol_path_fq(language, symbol, segment_interner());
        let fq = unit.fq();
        !selector.is_empty()
            && selector.len() <= fq.len()
            && fq
                .suffix_from(fq.len() - selector.len())
                .same_segment_texts(&selector)
    };

    let declarations_here = declarations_in_file(analyzer, &file);
    let mut matching_units = location_units(
        declarations_here.clone(),
        selector,
        true,
        &selector_matches_exact_form,
    );
    // Lookup-only units also need the location-pinned suffix match below.
    // Seek the selector's terminal identifier in this file, rather than its
    // full FQ: a source-written receiver can omit the creating binding's scope
    // (#3864). Exact matches still precede suffix matches, including module
    // surfaces whose source spelling differs from their declaration identity.
    let lookup_only_candidates = if matching_units.is_empty()
        && let Some(symbol) = selector
    {
        let language = language_for_file(&file);
        let name = parse_symbol_path_fq(language, symbol, segment_interner());
        let declarations = analyzer.location_declarations(&file);
        let lookup = AnalyzerDefinitionLookup::new(analyzer, language);
        name.last()
            .into_iter()
            .flat_map(|segment| {
                let identifier = segment_interner().resolve(segment).0;
                lookup.file_identifier(&file, identifier)
            })
            .filter(|unit| {
                unit.source() == &file
                    && unit.is_field()
                    && analyzer.parent_of(unit).is_none()
                    && !declarations.contains(unit)
            })
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    if matching_units.is_empty()
        && !lookup_only_candidates.is_empty()
        && UsageEcosystem::of(file.declaration_language()).is_module_scoped()
    {
        matching_units = location_units(
            lookup_only_candidates.clone(),
            selector,
            true,
            &selector_matches_exact_form,
        );
    }
    if matching_units.is_empty() && selector.is_some() {
        matching_units = location_units(
            declarations_here.clone(),
            selector,
            false,
            &selector_matches_short_name,
        );
    }
    if matching_units.is_empty() && !lookup_only_candidates.is_empty() {
        matching_units = location_units(
            lookup_only_candidates.clone(),
            selector,
            true,
            &selector_matches_exact_form,
        );
        if matching_units.is_empty() {
            matching_units = location_units(
                lookup_only_candidates,
                selector,
                false,
                &selector_matches_short_name,
            );
        }
    }

    if matching_units.is_empty() && selector.is_none() {
        return ScanUsageTargetResolution::NotFound(not_found_input(
            scan_usages_target_label(&target),
            Some(scan_usages_location_diagnostic(
                &target,
                range_context.content(),
                "no declaration at location",
            )),
        ));
    }

    if matching_units.is_empty()
        && let Some(symbol) = target.symbol.as_deref()
    {
        // The location itself resolves to a declaration, just not under this
        // spelling. Name the resolvable candidate so the corrective message
        // never reads as a bare refusal (I5-honesty, #1231): state that
        // selectors are fully-qualified, and offer what a line-only request
        // at this same location would have resolved to.
        let here = resolve_location_groups(
            analyzer,
            token,
            location_units(declarations_here, None, false, &selector_matches_exact_form),
            true,
        );
        let reason = match here.first() {
            Some((candidate, _)) => format!(
                "no declaration matching `{symbol}` at location; the declaration here is `{candidate}` \u{2014} selectors use fully-qualified names"
            ),
            None => format!(
                "no declaration matching `{symbol}` at location; selectors use fully-qualified names"
            ),
        };
        return ScanUsageTargetResolution::NotFound(not_found_input(
            scan_usages_target_label(&target),
            Some(scan_usages_location_diagnostic(
                &target,
                range_context.content(),
                &reason,
            )),
        ));
    }

    let groups = resolve_location_groups(analyzer, token, matching_units, selector.is_none());
    if groups.len() > 1 {
        let label = scan_usages_target_label(&target);
        return ScanUsageTargetResolution::Ambiguous(ambiguous_usage_symbol_from_groups(
            analyzer,
            ScanUsagesSurface::Location,
            label.clone(),
            label,
            groups,
            "Ambiguous location; refine the line/column target.",
        ));
    }

    let (_, overloads) = groups
        .into_iter()
        .next()
        .expect("non-empty target groups: matching_units was checked non-empty above");
    let symbol = definition_selector(&overloads[0]);
    ScanUsageTargetResolution::Resolved { symbol, overloads }
}

/// Narrow a location-matched pool (`CodeUnit`, byte-span-of-narrowest-matching-range)
/// to the narrowest span, optionally drop synthetic identities that share a
/// source declaration's name range (see the doc comment at the call site),
/// and partition what remains into distinct selectable definitions via
/// [`distinct_definitions`]. Shared by the main resolution path and the
/// not_found corrective hint so both report exactly the same candidate for
/// the same location.
fn resolve_location_groups(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    pool: Vec<(CodeUnit, usize)>,
    filter_synthetic: bool,
) -> Vec<(String, Vec<CodeUnit>)> {
    let Some(narrowest_span) = pool.iter().map(|(_, span)| *span).min() else {
        return Vec::new();
    };
    let mut matches: Vec<CodeUnit> = pool
        .into_iter()
        .filter_map(|(unit, span)| (span == narrowest_span).then_some(unit))
        .collect();

    // A source-backed synthetic identity may intentionally share its declaration
    // name range with the source declaration that owns it. Scala primary
    // constructors are the current example: `class Service(value: String)`
    // defines both the `Service` type and a synthetic `Service.Service`
    // constructor at the `Service` token. A plain location target selects the
    // source declaration, while an explicit `symbol` selector can still request
    // the synthetic identity.
    if filter_synthetic && matches.iter().any(|unit| !unit.is_synthetic()) {
        matches.retain(|unit| !unit.is_synthetic());
    }

    matches.sort_by(|left, right| {
        primary_range(analyzer, left)
            .map(|range| (range.start_line, range.start_byte))
            .cmp(&primary_range(analyzer, right).map(|range| (range.start_line, range.start_byte)))
            .then_with(|| left.fq_name().cmp(&right.fq_name()))
    });

    distinct_definitions(analyzer, token, matches)
}

pub(crate) fn scan_usages_location_diagnostic(
    target: &ScanUsagesTarget,
    source: &str,
    reason: &str,
) -> String {
    render_location_diagnostic(
        source,
        &target.path,
        target.line,
        target.column,
        reason,
        "move the target to a declaration name token and retry scan_usages_by_location; use get_summaries on the file or search_symbols if the declaration location is unknown.",
    )
}

/// Every declaration `file` owns, each listed once.
///
/// The member walk enumerates declarations, not paths to them. A nested
/// declaration is reachable from every enclosing declaration the analyzer also
/// lists at file scope -- a C++ method is reachable as itself, through its
/// class, and through its namespace -- so a walk without a visited set emits
/// one copy per path and the count grows with nesting depth. Those copies are
/// the same `CodeUnit`, so every consumer downstream repeats identical work:
/// `resolve_location_target` hands three identical overloads to the usage
/// query, and the C++ inverse scan then scans every candidate file once per
/// copy (#1496).
pub(crate) fn declarations_in_file(analyzer: &dyn IAnalyzer, file: &ProjectFile) -> Vec<CodeUnit> {
    let mut declarations: Vec<CodeUnit> = Vec::new();
    let mut seen: HashSet<CodeUnit> = HashSet::default();
    let mut stack: Vec<CodeUnit> = Vec::new();
    for unit in analyzer.location_declarations(file) {
        if unit.source() == file && seen.insert(unit.clone()) {
            stack.push(unit.clone());
            declarations.push(unit);
        }
    }
    while let Some(unit) = stack.pop() {
        if !unit.is_class() && !unit.is_module() {
            continue;
        }
        for child in analyzer.location_children_in_file(&unit) {
            if !child.is_class() && !child.is_function() && !child.is_field() {
                continue;
            }
            if child.source() != file || !seen.insert(child.clone()) {
                continue;
            }
            stack.push(child.clone());
            declarations.push(child);
        }
    }
    declarations
}

pub(crate) fn scan_usages_target_matches_range(
    selection: ScanUsagesLocationSelection,
    range: Range,
) -> bool {
    match selection {
        ScanUsagesLocationSelection::Point(point) => {
            range.start_byte <= point && range.end_byte > point
        }
        ScanUsagesLocationSelection::Line(line) => {
            let zero_based_line = line - 1;
            range.start_line <= zero_based_line && range.end_line >= zero_based_line
        }
    }
}

pub(crate) fn resolved_usage_definition(
    analyzer: &dyn IAnalyzer,
    overloads: &[CodeUnit],
) -> Option<ResolvedUsageDefinition> {
    overloads
        .iter()
        .filter_map(|unit| {
            let range = primary_range(analyzer, unit)?;
            Some((unit, range))
        })
        .min_by(|(left, left_range), (right, right_range)| {
            rel_path_string(left.source())
                .cmp(&rel_path_string(right.source()))
                .then_with(|| left_range.start_line.cmp(&right_range.start_line))
                .then_with(|| left_range.start_byte.cmp(&right_range.start_byte))
                .then_with(|| left.fq_name().cmp(&right.fq_name()))
        })
        .map(|(unit, range)| ResolvedUsageDefinition {
            fq_name: unit.fq_name(),
            path: rel_path_string(unit.source()),
            line: range.start_line,
        })
}

pub(crate) fn present_reference_only_sibling_extensions_by_language(
    analyzer: &dyn IAnalyzer,
) -> BTreeMap<Language, Vec<&'static str>> {
    let mut present = BTreeMap::new();
    // `all_files_shared`, not `all_files`: this reads each path's extension and
    // keeps nothing, so deep-cloning the project's whole listing to do it is
    // pure waste (the same swap as `route_summary_targets_with_cancellation`).
    let Ok(files) = analyzer.project().all_files_shared() else {
        return present;
    };

    let mut workspace_extensions = HashSet::default();
    for file in files.iter() {
        if let Some(extension) = file
            .rel_path()
            .extension()
            .and_then(|extension| extension.to_str())
        {
            workspace_extensions.insert(extension.to_ascii_lowercase());
        }
    }

    for language in Language::ANALYZABLE {
        let language_present = language
            .reference_only_sibling_extensions()
            .iter()
            .copied()
            .filter(|extension| workspace_extensions.contains(*extension))
            .collect::<Vec<_>>();
        if !language_present.is_empty() {
            present.insert(language, language_present);
        }
    }

    present
}

pub(crate) fn reference_only_absence_note(
    overloads: &[CodeUnit],
    present_by_language: &BTreeMap<Language, Vec<&'static str>>,
) -> Option<String> {
    let language = overloads.first().map(language_for_target)?;
    let extensions = present_by_language.get(&language)?;
    let extension_list = extensions
        .iter()
        .map(|extension| format!(".{extension}"))
        .collect::<Vec<_>>()
        .join("/");
    Some(format!(
        "workspace contains {extension_list} files that may reference this symbol but are not analyzed; inspect or analyze those files separately before concluding absence"
    ))
}

pub fn scan_usages_by_reference(
    analyzer: &dyn IAnalyzer,
    params: ScanUsagesByReferenceParams,
) -> ScanUsagesResult {
    scan_usages_by_reference_with_cancellation(analyzer, params, CancellationToken::default())
}

pub fn scan_usages_by_reference_with_cancellation(
    analyzer: &dyn IAnalyzer,
    params: ScanUsagesByReferenceParams,
    cancellation: CancellationToken,
) -> ScanUsagesResult {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    scan_usages_by_reference_with_context(
        analyzer,
        token,
        params,
        &ScanUsagesExecutionContext::with_cancellation(cancellation),
    )
}

fn fold_scan_usages_entry_read_gap(
    entry: &mut ScanUsagesEntry,
    incomplete: &crate::result_incomplete::ToolResultIncomplete,
) {
    entry.completion.mark_incomplete(match incomplete.reason {
        crate::result_incomplete::ToolResultIncompleteReason::Cancelled => {
            ScanUsagesIncompleteReason::Cancelled
        }
        crate::result_incomplete::ToolResultIncompleteReason::StructureUnavailable => {
            ScanUsagesIncompleteReason::SourceUnavailable
        }
        _ => ScanUsagesIncompleteReason::SemanticAnalysis,
    });
    withdraw_absence(entry);
    entry
        .notes
        .push(format!("structured evidence incomplete: {incomplete:?}"));
}

pub(crate) fn scan_usages_by_reference_with_context(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    params: ScanUsagesByReferenceParams,
    context: &ScanUsagesExecutionContext,
) -> ScanUsagesResult {
    let symbols = params
        .symbols
        .into_iter()
        .enumerate()
        .map(|(index, symbol)| ScanUsageRequest::symbol(index, symbol))
        .collect();
    let mut result = scan_usages_backend(
        analyzer,
        token,
        ScanUsagesSurface::Reference,
        params.include_tests,
        params.paths.as_deref(),
        symbols,
        Vec::new(),
        params.include_same_owner,
        context,
    );
    attach_model_relations(analyzer, &mut result);
    result
}

pub fn scan_usages_by_location(
    analyzer: &dyn IAnalyzer,
    params: ScanUsagesByLocationParams,
) -> ScanUsagesResult {
    scan_usages_by_location_with_cancellation(analyzer, params, CancellationToken::default())
}

pub fn scan_usages_by_location_with_cancellation(
    analyzer: &dyn IAnalyzer,
    params: ScanUsagesByLocationParams,
    cancellation: CancellationToken,
) -> ScanUsagesResult {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    scan_usages_by_location_with_context(
        analyzer,
        token,
        params,
        &ScanUsagesExecutionContext::with_cancellation(cancellation),
    )
}

pub(crate) fn scan_usages_by_location_with_context(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    params: ScanUsagesByLocationParams,
    context: &ScanUsagesExecutionContext,
) -> ScanUsagesResult {
    let targets = params
        .targets
        .into_iter()
        .enumerate()
        .map(|(index, target)| ScanUsageRequest::target(index, target))
        .collect();
    let mut result = scan_usages_backend(
        analyzer,
        token,
        ScanUsagesSurface::Location,
        params.include_tests,
        params.paths.as_deref(),
        Vec::new(),
        targets,
        params.include_same_owner,
        context,
    );
    attach_model_relations(analyzer, &mut result);
    result
}

/// The reference rows of one declaration selected by location, before the
/// interactive renderer's per-file and byte limits apply. `entry` carries the
/// status, completeness and absence caveats exactly as `scan_usages_by_location`
/// reports them.
#[derive(Debug)]
pub(crate) struct LocationUsageRows {
    pub(crate) entry: ScanUsagesEntry,
    /// Proven sites, including the same-owner, import, re-export and
    /// declared-contract sites the scan tool does not list.
    pub(crate) proven: Vec<UsageHitRow>,
    pub(crate) unproven: Vec<UsageHitRow>,
    /// Unproven sites counted but not retained by the finder's cap, so
    /// `unproven` is a sample when this is not zero.
    pub(crate) unproven_unlisted: usize,
    /// Set when the workspace holds files of a kind the scanner knows may
    /// reference the symbol but cannot analyze (`.vue`, `.erb`, ...): the
    /// scan's answer, empty or not, does not cover them.
    pub(crate) reference_only_note: Option<String>,
    /// Notes the scan raised about uses it does not list: advisory sites
    /// (for example a reference under an inactive Rust `#[cfg]`) and the
    /// analysis-incomplete detail. A consumer that claims absence must not do
    /// so while any is present.
    pub(crate) scan_notes: Vec<String>,
}

/// Scan the usages of the declaration named at `target`, in tests too, and
/// return its rows unrendered. Used by consumers that list every site, such as
/// the `lsp` tool, instead of the bounded `scan_usages_by_location` response.
pub(crate) fn scan_usage_rows_by_location(
    analyzer: &dyn IAnalyzer,
    target: ScanUsagesTarget,
    cancellation: CancellationToken,
) -> LocationUsageRows {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    let context = ScanUsagesExecutionContext::with_cancellation(cancellation);
    let request = ScanUsageRequest::target(0, target);
    let work = match heavy_scan_pool() {
        Ok(pool) => {
            let attribution = brokk_bifrost_analysis::analyzer::CarriedContext::current();
            let (mut entries, _) = pool.install(|| {
                attribution.run(|| {
                    scan_usages_backend_on_pool(
                        analyzer,
                        token,
                        true,
                        None,
                        Vec::new(),
                        vec![request],
                        true,
                        &context,
                    )
                })
            });
            assert_eq!(entries.len(), 1, "one target yields one work entry");
            entries.pop().expect("one work entry")
        }
        Err(stop) => ScanUsagesWorkEntry::Incomplete {
            request,
            symbol: None,
            reason: ScanUsagesIncompleteReason::SemanticAnalysis,
            message: stop.to_string(),
        },
    };
    let mut entry = classify_scan_usages_entry(&work);
    // The entry's completeness includes the interactive renderer's own limit on
    // listed files (`ResponseBudget`), which does not apply here: every row is
    // returned. Completeness is the scan's own: cancellation, time, the
    // candidate-file cap and the call-site cap.
    if let ScanUsagesWorkEntry::Usage {
        state,
        incomplete_reason,
        ..
    } = &work
        && entry.completion.incomplete_reason() == Some(ScanUsagesIncompleteReason::ResponseBudget)
    {
        let scan_reason = incomplete_reason.or_else(|| {
            state
                .candidate_files_truncated
                .then_some(ScanUsagesIncompleteReason::CandidateFiles)
        });
        entry.completion = Completion::from_reason(scan_reason);
        if scan_reason.is_none() {
            entry
                .absence_caveats
                .retain(|caveat| *caveat != ScanUsagesAbsenceCaveat::ScanIncomplete);
        }
    }
    let (proven, unproven, unproven_unlisted, reference_only_note, scan_notes) = match work {
        ScanUsagesWorkEntry::Usage { state, .. }
        | ScanUsagesWorkEntry::TooManyCallsites { state, .. } => {
            let mut proven = state.hits;
            proven.extend(state.same_owner_rows);
            proven.extend(state.editor_only_rows);
            let mut unproven = state.unproven_rows;
            unproven.extend(state.editor_only_unproven_rows);
            (
                proven,
                unproven,
                state.unproven_unlisted,
                state.reference_only_absence_note,
                state
                    .advisory_notes
                    .into_iter()
                    .chain(state.base_note)
                    .collect(),
            )
        }
        _ => (Vec::new(), Vec::new(), 0, None, Vec::new()),
    };
    LocationUsageRows {
        entry,
        proven,
        unproven,
        unproven_unlisted,
        reference_only_note,
        scan_notes,
    }
}

/// Dedicated rayon pool for usage-scan fan-out.
///
/// A scan's per-candidate work saturates whichever pool runs it. On the
/// global pool that starves every concurrent light request whose own
/// resolution injects nested parallel work from a non-worker thread: the
/// injected job parks on a latch until a worker frees, and none frees until
/// the scan finishes. The `mcp_fairness` scenario in
/// benchmark/interactive-latency.toml measures exactly this overlap. Scans
/// therefore fan out on their own pool, sized one thread below the machine so
/// interactive queries keep idle global workers and CPU headroom. The analyzer
/// parallelism setting remains an upper bound so batch consumers can prevent
/// this dedicated pool from defeating their process-wide concurrency budget.
fn heavy_scan_pool() -> Result<Arc<rayon::ThreadPool>, ResolutionPrepStop> {
    static POOL: Mutex<Option<Arc<rayon::ThreadPool>>> = Mutex::new(None);
    get_or_build_scan_pool(&POOL, build_scan_pool)
}

fn build_scan_pool() -> Result<rayon::ThreadPool, rayon::ThreadPoolBuildError> {
    let machine_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let threads = AnalyzerConfig::default()
        .parallelism()
        .min(machine_threads.saturating_sub(1).max(1));
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .thread_name(|index| format!("bifrost-scan-{index}"))
        .build()
}

fn get_or_build_scan_pool(
    cache: &Mutex<Option<Arc<rayon::ThreadPool>>>,
    build: impl FnOnce() -> Result<rayon::ThreadPool, rayon::ThreadPoolBuildError>,
) -> Result<Arc<rayon::ThreadPool>, ResolutionPrepStop> {
    let mut cached = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(pool) = cached.as_ref() {
        return Ok(Arc::clone(pool));
    }
    let pool = Arc::new(build().map_err(|error| {
        ResolutionPrepStop::Unavailable(format!(
            "failed to build the usage-scan thread pool: {error}"
        ))
    })?);
    *cached = Some(Arc::clone(&pool));
    Ok(pool)
}

fn prepare_scan_pool(
    analyzer: &dyn IAnalyzer,
    context: &ScanUsagesExecutionContext,
) -> Result<Arc<rayon::ThreadPool>, ResolutionPrepStop> {
    crate::result_incomplete::ensure_resolution_outcome(analyzer, Some(&context.cancellation))?;
    heavy_scan_pool()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_usages_backend(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    surface: ScanUsagesSurface,
    include_tests: bool,
    paths: Option<&[String]>,
    symbols: Vec<ScanUsageRequest>,
    targets: Vec<ScanUsageRequest>,
    include_same_owner: bool,
    context: &ScanUsagesExecutionContext,
) -> ScanUsagesResult {
    let pool = match prepare_scan_pool(analyzer, context) {
        Ok(pool) => pool,
        Err(stop) => {
            let reason = match &stop {
                ResolutionPrepStop::TimeBudget => ScanUsagesIncompleteReason::TimeBudget,
                ResolutionPrepStop::Cancelled => ScanUsagesIncompleteReason::Cancelled,
                ResolutionPrepStop::Unavailable(_) => ScanUsagesIncompleteReason::SemanticAnalysis,
            };
            let message = stop.to_string();
            let mut entries = incomplete_requests(symbols, targets, reason);
            for entry in &mut entries {
                if let ScanUsagesWorkEntry::Incomplete {
                    message: detail, ..
                } = entry
                {
                    *detail = message.clone();
                }
            }
            entries.sort_by_key(ScanUsagesWorkEntry::index);
            return render_scan_usages_with_budget(
                entries,
                ScanUsagesQueryScope::new(analyzer, paths, include_tests).result_scope(),
                surface,
            );
        }
    };
    let attribution = brokk_bifrost_analysis::analyzer::CarriedContext::current();
    pool.install(|| {
        attribution.run(|| {
            let (entries, scope) = scan_usages_backend_on_pool(
                analyzer,
                token,
                include_tests,
                paths,
                symbols,
                targets,
                include_same_owner,
                context,
            );
            render_scan_usages_with_budget(entries, scope, surface)
        })
    })
}

#[allow(clippy::too_many_arguments)]
fn scan_usages_backend_on_pool(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    include_tests: bool,
    paths: Option<&[String]>,
    symbols: Vec<ScanUsageRequest>,
    targets: Vec<ScanUsageRequest>,
    include_same_owner: bool,
    context: &ScanUsagesExecutionContext,
) -> (Vec<ScanUsagesWorkEntry>, ScanUsagesScope) {
    let _scope = profiling::scope("searchtools::scan_usages_on_pool");
    // A batch is one read-only analyzer request. Keep the read cache alive across
    // target resolution and every per-target UsageFinder query so later targets
    // reuse hydrated file states and prepared syntax from earlier targets. The
    // finder's nested query scopes remain useful for standalone callers; nested
    // scopes do not clear the cache while this outer scope is active.
    // The scope carries the request's token, so name coverage under both
    // symbol routes stops with it (#21856); the context observes the same
    // signal, which the dropped `Cancelled` read gaps below rely on.
    let context = &ScanUsagesExecutionContext {
        cancellation: observing_inherited_cancellation(analyzer, Some(&context.cancellation))
            .expect("the execution context supplies its cancellation token"),
        ..context.clone()
    };
    let _analyzer_query = AnalyzerQueryScope::with_cancellation(analyzer, &context.cancellation);

    let query_scope = ScanUsagesQueryScope::new(analyzer, paths, include_tests);
    if context.cancellation.is_cancelled() {
        let mut entries = incomplete_requests(symbols, targets, context.interruption_reason());
        entries.sort_by_key(ScanUsagesWorkEntry::index);
        return (entries, query_scope.result_scope());
    }
    let _active_scan_inputs =
        brokk_bifrost_core::analyzer::carried_context::ActiveScanInputsGuard::enter();

    // When the caller scopes the query to `paths`, the answer can only live in those files, so
    // resolve the candidate set straight from them instead of enumerating references across the
    // whole workspace and filtering after the fact. This bounds the search by the number of
    // `paths`, not by how common the symbols are — a single high-fan-in name (`Context`, `func`)
    // no longer drags an O(workspace) reference scan behind it. The set is built once and reused
    // for every symbol; the finder's file filter still drops excluded test files on top.
    let path_scoped_candidates = query_scope.path_filter.as_ref().map(|filter| {
        let _scope = profiling::scope("searchtools::scan_usages_path_candidates");
        let mut files = HashSet::default();
        for file in analyzer.analyzed_files() {
            if context.cancellation.is_cancelled() {
                break;
            }
            if filter.matches(&file) {
                files.insert(file);
            }
        }
        ExplicitCandidateProvider::new(Arc::new(files))
    });

    if context.cancellation.is_cancelled() {
        let mut entries = incomplete_requests(symbols, targets, context.interruption_reason());
        entries.sort_by_key(ScanUsagesWorkEntry::index);
        return (entries, query_scope.result_scope());
    }

    let test_files = test_file_exclusion(analyzer, include_tests);
    if context.cancellation.is_cancelled() {
        let mut entries = incomplete_requests(symbols, targets, context.interruption_reason());
        entries.sort_by_key(ScanUsagesWorkEntry::index);
        return (entries, query_scope.result_scope());
    }
    let reference_only_sibling_extensions =
        present_reference_only_sibling_extensions_by_language(analyzer);
    if context.cancellation.is_cancelled() {
        let mut entries = incomplete_requests(symbols, targets, context.interruption_reason());
        entries.sort_by_key(ScanUsagesWorkEntry::index);
        return (entries, query_scope.result_scope());
    }

    let mut work_entries = Vec::new();
    let mut resolved_targets = Vec::new();

    // Candidate inventory, path selection and reference-only sibling coverage
    // determine the search domain of every target in this batch.
    let shared_gap = _analyzer_query.read_completion().err().filter(|reason| {
        !matches!(
            reason,
            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled
        )
    });
    let mut resolution_gaps = HashMap::default();
    let resolver = WorkspaceFileResolver::for_analyzer(analyzer);
    for request in targets {
        let index = request.index;
        let resolution_scope = AnalyzerQueryScope::new(analyzer);
        'resolution: {
            if context.cancellation.is_cancelled() {
                work_entries.push(incomplete_work_entry(
                    request,
                    None,
                    context.interruption_reason(),
                ));
                break 'resolution;
            }
            let target = match &request.input {
                ScanUsagesInput::Target(target) => target.clone(),
                ScanUsagesInput::Symbol(_) => unreachable!("target request has target input"),
            };
            let resolution = {
                let _scope = profiling::scope("searchtools::scan_usages_target_resolution");
                resolve_scan_usages_target(analyzer, token, &resolver, target)
            };
            if context.cancellation.is_cancelled() {
                work_entries.push(incomplete_work_entry(
                    request,
                    None,
                    context.interruption_reason(),
                ));
                break 'resolution;
            }
            match resolution {
                ScanUsageTargetResolution::Lexical {
                    symbol,
                    file,
                    definition,
                } => {
                    let scan = if definition.kind == DeclarationKind::StatementLabel {
                        lexical_label_usage_rows
                    } else {
                        macro_lexical_usage_rows
                    };
                    let (rows, incomplete_reason, truncated) = scan(
                        analyzer,
                        &file,
                        &definition,
                        query_scope.path_filter.as_deref(),
                        include_tests,
                        context,
                    );
                    if let Some(reason) = incomplete_reason {
                        work_entries.push(incomplete_work_entry(request, Some(symbol), reason));
                        break 'resolution;
                    }
                    let resolved_definition = ResolvedUsageDefinition {
                        fq_name: symbol.clone(),
                        path: rel_path_string(&file),
                        line: definition.name_range.start_line,
                    };
                    let state = SymbolUsageRenderState::new(
                        symbol.clone(),
                        Some(resolved_definition),
                        false,
                        0,
                        rows,
                        0,
                        Vec::new(),
                        None,
                        None,
                        Vec::new(),
                        include_same_owner,
                    );
                    if truncated {
                        work_entries.push(ScanUsagesWorkEntry::TooManyCallsites {
                            request,
                            state,
                            short_name: symbol,
                            total_callsites: context.max_callsites.saturating_add(1),
                            limit: context.max_callsites,
                            target_is_method: false,
                            candidate_files_sample: None,
                        });
                    } else {
                        work_entries.push(ScanUsagesWorkEntry::Usage {
                            request,
                            state,
                            candidate_files_sample: None,
                            target_is_method: false,
                            incomplete_reason: None,
                        });
                    }
                }
                ScanUsageTargetResolution::Resolved { symbol, overloads } => {
                    resolved_targets.push(IndexedResolvedScanTarget {
                        request,
                        symbol,
                        overloads,
                        location_selected: true,
                    });
                }
                ScanUsageTargetResolution::Modeled { symbol, definition } => {
                    work_entries.push(ScanUsagesWorkEntry::Usage {
                        request,
                        state: SymbolUsageRenderState::new(
                            symbol,
                            Some(definition),
                            false,
                            0,
                            Vec::new(),
                            0,
                            Vec::new(),
                            None,
                            None,
                            Vec::new(),
                            include_same_owner,
                        ),
                        candidate_files_sample: None,
                        target_is_method: false,
                        incomplete_reason: None,
                    });
                }
                ScanUsageTargetResolution::NotFound(item) => {
                    work_entries.push(ScanUsagesWorkEntry::NotFound { request, item });
                }
                ScanUsageTargetResolution::Ambiguous(item) => {
                    work_entries.push(ScanUsagesWorkEntry::Ambiguous {
                        request,
                        item,
                        incomplete_reason: None,
                    });
                }
                ScanUsageTargetResolution::Failure(failure) => {
                    work_entries.push(ScanUsagesWorkEntry::Failure {
                        request,
                        failure,
                        incomplete_reason: None,
                    });
                }
            }
        }
        if let Some(reason) = resolution_scope
            .read_completion()
            .err()
            .or_else(|| shared_gap.clone())
            && !matches!(
                reason,
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled
            )
        {
            resolution_gaps.insert(index, reason);
        }
    }

    for request in symbols {
        let index = request.index;
        let resolution_scope = AnalyzerQueryScope::new(analyzer);
        'resolution: {
            let symbol = request.label.clone();
            if context.cancellation.is_cancelled() {
                work_entries.push(incomplete_work_entry(
                    request,
                    Some(symbol),
                    context.interruption_reason(),
                ));
                break 'resolution;
            }
            if symbol.trim().is_empty() {
                work_entries.push(ScanUsagesWorkEntry::NotFound {
                    request,
                    item: NotFoundInput {
                        input: symbol,
                        note: Some("symbol must not be empty".to_string()),
                        analyzer_owned: None,
                    },
                });
                break 'resolution;
            }
            let (anchor, lookup) = match split_workspace_definition_selector(analyzer, &symbol) {
                DefinitionSelector::Name(name) => (None, name),
                DefinitionSelector::FileAnchored { anchor, lookup } => (Some(anchor), lookup),
            };
            let (kind, bare_lookup) = split_kind_qualified_lookup(lookup);
            // Resolution is inside the scan's budget, not beside it. A file anchor
            // is part of resolution itself: filter candidates to that file before
            // the resolver decides whether the spelling is ambiguous. Otherwise a
            // global namesake can reject the path#symbol recovery before the later
            // anchor narrowing ever runs.
            //
            // An anchored miss still runs the global lookup once for the existing
            // "defined elsewhere" diagnostic. Normalize its ambiguous candidates
            // into one candidate list; the anchor branch below will find that none
            // live in the requested file and report the scoped miss rather than a
            // global ambiguity.
            let keep_scanning = || !context.cancellation.is_cancelled();
            let resolution_budget =
                FuzzyResolveBudget::new(&keep_scanning, SCAN_USAGES_MAX_RESOLUTION_CANDIDATES);
            let resolution = {
                let _scope = profiling::scope("searchtools::scan_usages_symbol_resolution");
                match anchor.as_deref() {
                    Some(anchor) => {
                        brokk_bifrost_analysis::analyzer::name_coverage::record_anchored_name_coverage(
                            analyzer,
                            bare_lookup,
                            anchor,
                        );
                        match resolve_codeunit_fuzzy_bounded_with(
                            analyzer,
                            bare_lookup,
                            |unit| {
                                rel_path_string(unit.source()) == anchor
                                    && kind.is_none_or(|kind| unit.kind() == kind)
                            },
                            resolution_budget,
                        ) {
                            // The global lookup only feeds the "defined elsewhere"
                            // diagnostic, so it records no malformed-file coverage.
                            Ok(CodeUnitResolution::NotFound) => {
                                resolve_codeunit_fuzzy_bounded_with(
                                    analyzer,
                                    bare_lookup,
                                    |_| true,
                                    resolution_budget,
                                )
                                .map(|global| match global {
                                    CodeUnitResolution::Ambiguous(candidates) => {
                                        CodeUnitResolution::Resolved(candidates)
                                    }
                                    other => other,
                                })
                            }
                            scoped => scoped,
                        }
                    }
                    None => {
                        resolve_codeunit_fuzzy_bounded(analyzer, bare_lookup, resolution_budget)
                            .map(|lookup| lookup.answer(analyzer))
                    }
                }
            };
            let resolution = match resolution {
                Ok(resolution) => resolution,
                // The budget expired mid-resolution. Reported through the same
                // incomplete entry a budget expiry anywhere else in the scan uses.
                Err(FuzzyResolveStop::Cancelled) => {
                    work_entries.push(incomplete_work_entry(
                        request,
                        Some(symbol),
                        context.interruption_reason(),
                    ));
                    break 'resolution;
                }
                Err(FuzzyResolveStop::TooManyCandidates { total, limit }) => {
                    let item = too_many_resolution_candidates_symbol(symbol, total, limit);
                    work_entries.push(ScanUsagesWorkEntry::Ambiguous {
                        request,
                        item,
                        incomplete_reason: Some(ScanUsagesIncompleteReason::ResolutionCandidates),
                    });
                    break 'resolution;
                }
            };
            if context.cancellation.is_cancelled() {
                work_entries.push(incomplete_work_entry(
                    request,
                    Some(symbol),
                    context.interruption_reason(),
                ));
                break 'resolution;
            }
            let overloads = match resolution {
                CodeUnitResolution::Resolved(overloads) => overloads,
                CodeUnitResolution::Ambiguous(candidate_targets) => {
                    let groups = distinct_definitions(analyzer, token, candidate_targets);
                    let item = ambiguous_usage_symbol_from_groups(
                        analyzer,
                        ScanUsagesSurface::Reference,
                        symbol.clone(),
                        symbol,
                        groups,
                        "Ambiguous; re-call scan_usages_by_reference with one symbol from candidate_targets.",
                    );
                    work_entries.push(ScanUsagesWorkEntry::Ambiguous {
                        request,
                        item,
                        incomplete_reason: None,
                    });
                    break 'resolution;
                }
                CodeUnitResolution::NotFound => {
                    let item = unsupported_path_qualified_scan_symbol(&resolver, &symbol)
                        .unwrap_or_else(|| {
                            path_like_symbol_not_found_input(
                                symbol.clone(),
                                PathLikeSymbolGuidanceContext::ScanUsages,
                            )
                        });
                    work_entries.push(ScanUsagesWorkEntry::NotFound { request, item });
                    break 'resolution;
                }
            };

            let overloads = match anchor {
                // A file-anchored selector picks one definition from a prior
                // ambiguous result; narrow to that file before scanning.
                Some(anchor) => {
                    let not_found = scan_usages_anchor_not_found_input(
                        symbol.clone(),
                        &anchor,
                        lookup,
                        &overloads,
                    );
                    let narrowed: Vec<CodeUnit> = overloads
                        .into_iter()
                        .filter(|unit| rel_path_string(unit.source()) == anchor)
                        .collect();
                    let narrowed = prefer_exact_lookup_matches(narrowed, lookup);
                    if narrowed.is_empty() {
                        work_entries.push(ScanUsagesWorkEntry::NotFound {
                            request,
                            item: not_found,
                        });
                        break 'resolution;
                    }
                    narrowed
                }
                // A bare name resolving to module-scoped definitions in different
                // files (two JS/TS files exporting `Anchor`) is several distinct
                // symbols, not one with overloads; surface them as selectable
                // candidates rather than scanning a conflation of all of them.
                None => {
                    let groups = distinct_definitions(analyzer, token, overloads);
                    if groups.len() > 1 {
                        let item = ambiguous_usage_symbol_from_groups(
                            analyzer,
                            ScanUsagesSurface::Reference,
                            symbol.clone(),
                            symbol,
                            groups,
                            "Ambiguous; re-call scan_usages_by_reference with one symbol from candidate_targets.",
                        );
                        work_entries.push(ScanUsagesWorkEntry::Ambiguous {
                            request,
                            item,
                            incomplete_reason: None,
                        });
                        break 'resolution;
                    }
                    groups.into_iter().flat_map(|(_, units)| units).collect()
                }
            };

            resolved_targets.push(IndexedResolvedScanTarget {
                request,
                symbol,
                overloads,
                location_selected: false,
            });
        }
        if let Some(reason) = resolution_scope
            .read_completion()
            .err()
            .or_else(|| shared_gap.clone())
            && !matches!(
                reason,
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled
            )
        {
            resolution_gaps.insert(index, reason);
        }
    }

    // Resolved symbols in one request are independent semantic questions over
    // the same immutable analyzer snapshot. Running them serially makes a
    // multi-symbol path-scoped request spend its entire wall budget on the
    // first broad target and report every later target as unexamined. Fan them
    // out on the dedicated heavy-scan pool that already owns this call; each
    // UsageFinder retains its own replay frontier and result state.
    let attribution = brokk_bifrost_analysis::analyzer::CarriedContext::current();
    let resolved_queries: Vec<_> = resolved_targets
        .into_par_iter()
        .map(|mut resolved| {
            attribution.run(|| {
                if context.cancellation.is_cancelled() {
                    return (resolved, None);
                }
                // A source this target's scan read incompletely (for example a
                // C# `#if` branch that was never parsed) can hide usages or
                // choose the FQNs rendered for them. Each target collects its
                // own gaps; cancellation is reported by the context instead.
                let target_scope = AnalyzerQueryScope::new(analyzer);
                // Location selection starts from physical extraction rows. Give
                // both scan entry points the same structural target before usage
                // resolution, while range and signature reads retain provenance.
                for unit in &mut resolved.overloads {
                    *unit = analyzer.canonical_code_unit(unit, Some(&context.cancellation));
                }
                let finder =
                    scoped_usage_finder(test_files.as_ref(), query_scope.path_filter.as_ref())
                        .with_cancellation(context.cancellation.clone());
                let max_candidate_files = if path_scoped_candidates.is_some() {
                    context.max_path_scoped_candidate_files
                } else {
                    context.max_candidate_files
                };
                let query = finder.query_with_provider_and_source_budget(
                    analyzer,
                    &resolved.overloads,
                    path_scoped_candidates
                        .as_ref()
                        .map(|provider| provider as &dyn CandidateFileProvider),
                    max_candidate_files,
                    context.max_callsites,
                    Some(context.max_source_bytes),
                );
                let interrupted = context.cancellation.is_cancelled();
                let read_gap = target_scope.read_completion().err().filter(|reason| {
                    !matches!(
                        reason,
                        brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled
                    )
                });
                (resolved, Some((query, interrupted, read_gap)))
            })
        })
        .collect();

    for (resolved, query) in resolved_queries {
        let IndexedResolvedScanTarget {
            request,
            symbol,
            overloads,
            location_selected,
        } = resolved;
        let Some((query, interrupted, read_gap)) = query else {
            work_entries.push(incomplete_work_entry(
                request,
                Some(symbol),
                context.interruption_reason(),
            ));
            continue;
        };
        let resolved_definition = resolved_usage_definition(analyzer, &overloads);
        let target_is_method = overloads
            .iter()
            .any(|unit| unit.is_function() && parent_fq_name_for_target(unit).is_some());
        let interruption_reason = context.interruption_reason();
        let mut incomplete_reason = if interrupted {
            Some(interruption_reason)
        } else {
            query_incomplete_reason(query.completion, interruption_reason)
        };
        let soft_time_budget_incomplete = !interrupted
            && matches!(
                &query.result,
                FuzzyResult::Incomplete { diagnostics, .. }
                    if diagnostics.iter().any(|diagnostic| diagnostic.reason_kind == "time_budget")
            );
        if soft_time_budget_incomplete {
            incomplete_reason = Some(ScanUsagesIncompleteReason::TimeBudget);
        }
        // An interrupted scan that already proved sites reports them as a
        // partial usage entry. Collapsing to an Incomplete entry here would
        // render "0 usages" for a symbol we know is referenced.
        if matches!(
            incomplete_reason,
            Some(ScanUsagesIncompleteReason::Cancelled | ScanUsagesIncompleteReason::TimeBudget)
        ) && !fuzzy_result_has_hits(&query.result)
            && !soft_time_budget_incomplete
        {
            work_entries.push(incomplete_work_entry(
                request,
                Some(symbol),
                incomplete_reason.expect("interruption reason is present"),
            ));
            continue;
        }
        let truncated = query.candidate_files_truncated;
        let advisory_notes: Vec<String> = query
            .advisory_diagnostics
            .into_iter()
            .map(|diagnostic| diagnostic.reason)
            .collect();
        let candidate_files_sample =
            query
                .candidate_files_sample
                .as_ref()
                .map(|sample| ScanUsagesCandidateFilesSample {
                    scanned: sample.scanned.iter().map(rel_path_string).collect(),
                    omitted: sample.omitted.iter().map(rel_path_string).collect(),
                    omitted_count: sample.omitted_count,
                });

        let (callsite_cap, semantic_note) = incomplete_cap_and_note(&query.result);
        if semantic_note.is_some() {
            incomplete_reason.get_or_insert(ScanUsagesIncompleteReason::SemanticAnalysis);
        }
        let semantic_note = match read_gap.or_else(|| resolution_gaps.remove(&request.index)) {
            Some(reason) => {
                incomplete_reason.get_or_insert(ScanUsagesIncompleteReason::SemanticAnalysis);
                let gap_note = format!(
                    "A scanned source was read incompletely, so usages may be missing: {reason:?}"
                );
                Some(match semantic_note {
                    Some(note) => format!("{note} {gap_note}"),
                    None => gap_note,
                })
            }
            None => semantic_note,
        };
        match query.result {
            FuzzyResult::Success {
                hits_by_overload,
                unproven_by_overload,
                unproven_total_by_overload,
            }
            | FuzzyResult::Incomplete {
                hits_by_overload,
                unproven_by_overload,
                unproven_total_by_overload,
                ..
            } => {
                let hits: Vec<UsageHit> = hits_by_overload
                    .into_values()
                    .flat_map(BTreeSet::into_iter)
                    .collect();
                let filtered = filter_and_dedupe_hits(analyzer, &overloads, hits);
                let unproven_unlisted: usize = unproven_total_by_overload
                    .iter()
                    .map(|(target, total)| {
                        let retained = unproven_by_overload.get(target).map_or(0, |hits| {
                            hits.iter()
                                .filter(|hit| hit.kind.included_in(UsageHitSurface::ExternalUsages))
                                .count()
                        });
                        total.saturating_sub(retained)
                    })
                    .sum();
                let unproven_hits: Vec<UsageHit> = unproven_by_overload
                    .into_values()
                    .flat_map(BTreeSet::into_iter)
                    .collect();
                let retained_distinct = unproven_hits
                    .iter()
                    .filter(|hit| hit.kind.included_in(UsageHitSurface::ExternalUsages))
                    .collect::<BTreeSet<_>>()
                    .len();
                let unproven_total = retained_distinct.saturating_add(unproven_unlisted);
                let filtered_unproven = filter_and_dedupe_hits(analyzer, &overloads, unproven_hits);
                let definition_sites_excluded = filtered
                    .definition_sites_excluded
                    .saturating_add(filtered_unproven.definition_sites_excluded);

                let reference_note =
                    reference_only_absence_note(&overloads, &reference_only_sibling_extensions);
                let state = if let Some(cap) = callsite_cap {
                    let note = match semantic_note {
                        Some(note) => {
                            format!("{} {note}", too_many_callsites_summary_note(cap.limit))
                        }
                        None => too_many_callsites_summary_note(cap.limit),
                    };
                    SymbolUsageRenderState::partial_summary(
                        symbol,
                        resolved_definition.clone(),
                        cap.total_callsites,
                        truncated,
                        definition_sites_excluded,
                        filtered.hits,
                        unproven_total,
                        filtered_unproven.hits,
                        Some(note),
                        reference_note,
                        filtered.same_owner,
                        include_same_owner,
                    )
                } else {
                    SymbolUsageRenderState::new(
                        symbol,
                        resolved_definition.clone(),
                        truncated,
                        definition_sites_excluded,
                        filtered.hits,
                        unproven_total,
                        filtered_unproven.hits,
                        semantic_note,
                        reference_note,
                        filtered.same_owner,
                        include_same_owner,
                    )
                }
                .with_advisory_notes(advisory_notes)
                .with_unproven_unlisted(unproven_unlisted)
                .with_editor_only_rows(
                    filtered.editor_only,
                    // Unproven same-owner sites are also unproven candidates
                    // the scan tools do not list; they count as retained in
                    // `unproven_unlisted` above, so they belong here.
                    filtered_unproven
                        .editor_only
                        .into_iter()
                        .chain(filtered_unproven.same_owner)
                        .collect(),
                );
                if let Some(cap) = callsite_cap {
                    work_entries.push(ScanUsagesWorkEntry::TooManyCallsites {
                        request,
                        state,
                        short_name: overloads[0].short_name().to_string(),
                        total_callsites: cap.total_callsites,
                        limit: cap.limit,
                        target_is_method,
                        candidate_files_sample,
                    });
                } else {
                    work_entries.push(ScanUsagesWorkEntry::Usage {
                        request,
                        state,
                        candidate_files_sample,
                        target_is_method,
                        incomplete_reason,
                    });
                }
            }
            FuzzyResult::Failure {
                fq_name,
                reason_kind,
                reason,
            } => {
                let reason = if reason_kind == "unsupported_target_shape" {
                    unsupported_target_shape_message(overloads.first())
                } else {
                    reason
                };
                let failure = UsageFailureInfo {
                    symbol,
                    fq_name,
                    hint: usage_failure_hint(
                        request.surface,
                        &reason_kind,
                        overloads.first(),
                        location_selected,
                        truncated,
                    ),
                    reason_kind,
                    reason,
                    candidate_files_truncated: truncated,
                    candidate_files_sample,
                };
                work_entries.push(ScanUsagesWorkEntry::Failure {
                    request,
                    failure,
                    incomplete_reason,
                });
            }
            FuzzyResult::TooManyCallsites {
                short_name,
                total_callsites,
                limit,
                sample_hits,
            } => {
                let filtered =
                    filter_and_dedupe_hits(analyzer, &overloads, sample_hits.into_iter().collect());
                let state = SymbolUsageRenderState::partial_summary(
                    symbol.clone(),
                    resolved_definition.clone(),
                    total_callsites,
                    truncated,
                    filtered.definition_sites_excluded,
                    filtered.hits,
                    0,
                    Vec::new(),
                    Some(too_many_callsites_summary_note(limit)),
                    reference_only_absence_note(&overloads, &reference_only_sibling_extensions),
                    filtered.same_owner,
                    include_same_owner,
                );
                work_entries.push(ScanUsagesWorkEntry::TooManyCallsites {
                    request,
                    state,
                    short_name,
                    total_callsites,
                    limit,
                    target_is_method,
                    candidate_files_sample,
                });
            }
        }
    }

    for entry in &mut work_entries {
        if let Some(reason) = resolution_gaps.remove(&entry.index()) {
            match entry {
                ScanUsagesWorkEntry::Usage {
                    incomplete_reason, ..
                }
                | ScanUsagesWorkEntry::Ambiguous {
                    incomplete_reason, ..
                }
                | ScanUsagesWorkEntry::Failure {
                    incomplete_reason, ..
                } => {
                    incomplete_reason.get_or_insert(ScanUsagesIncompleteReason::SemanticAnalysis);
                }
                ScanUsagesWorkEntry::NotFound { request, .. } => {
                    *entry = ScanUsagesWorkEntry::Incomplete {
                        request: request.clone(),
                        symbol: None,
                        reason: ScanUsagesIncompleteReason::SemanticAnalysis,
                        message: format!("Target resolution read incomplete evidence: {reason:?}"),
                    };
                }
                _ => {}
            }
        }
    }

    work_entries.sort_by_key(ScanUsagesWorkEntry::index);
    (work_entries, query_scope.result_scope())
}

/// Collect source-backed reference sites for location-selected targets before
/// interactive rendering applies its response budget.
pub(crate) fn scan_usage_reference_sites_by_location(
    analyzer: &dyn IAnalyzer,
    params: ScanUsagesByLocationParams,
    cancellation: CancellationToken,
) -> Vec<ScanUsagesReferenceSites> {
    let scope = AnalyzerQueryScope::new(analyzer);
    scan_usage_reference_sites_by_location_with_context(
        analyzer,
        scope.token(),
        params,
        &ScanUsagesExecutionContext::with_cancellation(cancellation),
    )
}

/// The request-scoped form used by composed tools that share a query context.
pub(crate) fn scan_usage_reference_sites_by_location_with_context(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    params: ScanUsagesByLocationParams,
    context: &ScanUsagesExecutionContext,
) -> Vec<ScanUsagesReferenceSites> {
    if params.targets.is_empty() {
        return Vec::new();
    }
    let pool = match prepare_scan_pool(analyzer, context) {
        Ok(pool) => pool,
        Err(stop) => {
            return params
                .targets
                .into_iter()
                .map(|target| ScanUsagesReferenceSites {
                    input: target,
                    files: Vec::new(),
                    incomplete_reason: Some(stop.to_string()),
                })
                .collect();
        }
    };
    let targets = params
        .targets
        .into_iter()
        .enumerate()
        .map(|(index, target)| ScanUsageRequest::target(index, target))
        .collect();
    let attribution = brokk_bifrost_analysis::analyzer::CarriedContext::current();
    let (entries, scope) = pool.install(|| {
        attribution.run(|| {
            scan_usages_backend_on_pool(
                analyzer,
                token,
                params.include_tests,
                params.paths.as_deref(),
                Vec::new(),
                targets,
                params.include_same_owner,
                context,
            )
        })
    });
    collect_scan_usages_reference_sites(analyzer, entries, scope, context)
}

fn collect_scan_usages_reference_sites(
    analyzer: &dyn IAnalyzer,
    entries: Vec<ScanUsagesWorkEntry>,
    scope: ScanUsagesScope,
    context: &ScanUsagesExecutionContext,
) -> Vec<ScanUsagesReferenceSites> {
    let mut classified: Vec<_> = entries
        .iter()
        .map(classify_scan_usages_reference_entry)
        .collect();
    // Models can contribute authored reference sites (for example generated
    // accessors). Keep that evidence without fitting it to an interactive reply.
    if !context.cancellation.is_cancelled()
        && let Some(overlay) = analyzer.semantic_model_overlay_read().published()
    {
        attach_model_relations_to_entries(analyzer, &overlay, &scope, &mut classified);
    }
    entries
        .into_iter()
        .zip(classified)
        .map(|(entry, mut classified)| {
            if !scope.unmatched_paths.is_empty() {
                downgrade_for_unmatched_paths(&mut classified, ScanUsagesSurface::Location);
            }
            if context.cancellation.is_cancelled() {
                mark_incomplete(
                    &mut classified,
                    context.interruption_reason(),
                    ScanUsagesSurface::Location,
                );
            }
            let incomplete_reason = raw_reference_incomplete_reason(&classified);
            let files = raw_reference_files(&entry, &classified.files);
            let input = match &classified.input {
                ScanUsagesInput::Target(target) => target.clone(),
                ScanUsagesInput::Symbol(symbol) => {
                    unreachable!("location reference scan produced a symbol input: {symbol}")
                }
            };
            ScanUsagesReferenceSites {
                input,
                files,
                incomplete_reason,
            }
        })
        .collect()
}

pub(crate) fn incomplete_cap_and_note(
    result: &FuzzyResult,
) -> (
    Option<brokk_bifrost_core::analyzer::usages::model::CallsiteCap>,
    Option<String>,
) {
    match result {
        FuzzyResult::Incomplete { diagnostics, .. } => (
            diagnostics
                .iter()
                .filter_map(|diagnostic| diagnostic.callsite_cap)
                .max_by_key(|cap| (cap.total_callsites, cap.limit)),
            Some(format!("Usage analysis is incomplete: {diagnostics:?}")),
        ),
        _ => (None, None),
    }
}

fn classify_scan_usages_reference_entry(entry: &ScanUsagesWorkEntry) -> ScanUsagesEntry {
    match entry {
        ScanUsagesWorkEntry::Usage {
            request,
            state,
            candidate_files_sample,
            target_is_method,
            incomplete_reason,
        } => classify_usage_entry(
            request,
            (raw_symbol_usages(state), state.unproven_unlisted > 0),
            candidate_files_sample.clone(),
            false,
            None,
            *target_is_method,
            *incomplete_reason,
        ),
        ScanUsagesWorkEntry::TooManyCallsites {
            request,
            state,
            short_name,
            total_callsites,
            limit,
            target_is_method,
            candidate_files_sample,
        } => classify_usage_entry(
            request,
            (raw_symbol_usages(state), state.unproven_unlisted > 0),
            candidate_files_sample.clone(),
            true,
            Some((short_name.clone(), *total_callsites, *limit)),
            *target_is_method,
            Some(ScanUsagesIncompleteReason::Callsites),
        ),
        _ => classify_scan_usages_entry(entry),
    }
}

fn raw_symbol_usages(state: &SymbolUsageRenderState) -> SymbolUsages {
    symbol_usages_base(state)
}

fn symbol_usages_base(state: &SymbolUsageRenderState) -> SymbolUsages {
    SymbolUsages {
        symbol: state.symbol.clone(),
        fq_name: state.fq_name.clone(),
        definition_path: state.definition_path.clone(),
        definition_line: state.definition_line,
        total_hits: state.total_hits,
        unproven_hits: state.unproven_hits,
        same_owner_sites: some_if_nonzero(state.same_owner_sites),
        rendering: state.rendering,
        candidate_files_truncated: state.candidate_files_truncated,
        reference_only_siblings: state.reference_only_absence_note.is_some(),
        definition_sites_excluded: some_if_nonzero(state.definition_sites_excluded),
        files_truncated: None,
        note: state.base_note.clone(),
        top_enclosing: Vec::new(),
        files: Vec::new(),
        same_owner_files: Vec::new(),
        unproven_files: Vec::new(),
        model_relations: Vec::new(),
    }
}

fn raw_reference_files(
    entry: &ScanUsagesWorkEntry,
    modeled_files: &[UsageFileGroup],
) -> Vec<ScanUsagesReferenceFile> {
    let mut grouped: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    if let Some(state) = entry_render_state(entry) {
        for hit in &state.hits {
            grouped.entry(&hit.path).or_default().push(hit.line);
        }
    }
    for file in modeled_files {
        assert!(
            file.hit_count.is_none(),
            "model source sites must retain lines"
        );
        grouped
            .entry(&file.path)
            .or_default()
            .extend(file.hits.iter().map(|hit| hit.line));
    }
    grouped
        .into_iter()
        .map(|(path, mut lines)| {
            lines.sort_unstable();
            ScanUsagesReferenceFile {
                hits: lines.len(),
                path: path.to_owned(),
                lines,
            }
        })
        .collect()
}

fn raw_reference_incomplete_reason(entry: &ScanUsagesEntry) -> Option<String> {
    let incomplete_reason = entry.completion.incomplete_reason();
    if incomplete_reason == Some(ScanUsagesIncompleteReason::SemanticAnalysis) {
        // Keep named resolver stop reasons on the raw batch surface.
        return Some(format!("SemanticAnalysis: {:?}", entry.notes));
    }
    match entry.status {
        ScanUsagesStatus::Found
        | ScanUsagesStatus::VerifiedAbsent
        | ScanUsagesStatus::NoExternalUsages => {
            incomplete_reason.map(|reason| format!("{reason:?}"))
        }
        status => Some(match entry.message.as_deref() {
            Some(message) => format!("scan status {status:?}: {message}"),
            None => format!("scan status {status:?}"),
        }),
    }
}

pub use brokk_bifrost_analysis::analyzer::usages::workspace_graph::ImplicitUsageGraphCallers as UsageGraphImplicitCallers;

/// A definition node in the workspace usage graph.
///
/// Nodes are the classes and functions (methods included) that a consumer can
/// run PageRank or another centrality analysis over. Fields, modules, and
/// macros are intentionally excluded to keep the graph focused on the
/// call/reference structure a code map cares about. `id` is the exact stable
/// declaration identity. `fqn`, `language`, and `path` are display and lookup
/// metadata, not identity, so overloads and otherwise duplicate names remain
/// distinct nodes. `fqn` matches the names returned by [`search_symbols`].
#[derive(Debug, Clone, Serialize)]
pub struct UsageGraphNode {
    /// The workspace trait method implemented by this Rust method. Any caller
    /// of that trait method may dispatch here, so a backward walk from this
    /// node also continues from the `implements` target, which is a graph node.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub implements: Option<DeclarationId>,
    /// Methods callable by external trait code or implicit language operations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub implicit_callers: Option<UsageGraphImplicitCallers>,
    pub id: DeclarationId,
    pub fqn: String,
    /// The language ecosystem the node belongs to (JS and TS share one). Part of
    /// the node identity so the same fqn in two languages stays two nodes; for
    /// file-scoped ecosystems (JavaScript/TypeScript) the `path` also
    /// participates, so two files exporting the same name stay two nodes.
    pub language: String,
    pub path: String,
    pub start_line: usize,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// One concrete reference site behind a [`UsageGraphEdge`]: the workspace-relative
/// file `path` and the 1-based `line` where the reference occurs. Lines match the
/// `line` of a [`scan_usages`] hit and a node's `start_line`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord, schemars::JsonSchema)]
pub struct UsageGraphCallSite {
    pub path: String,
    pub line: usize,
}

/// A directed edge from a caller to a callee, aggregated across call sites.
///
/// `from_id` and `to_id` identify the exact endpoint declarations. `from` and
/// `to` are their fully qualified display names: `from` is the enclosing
/// definition of each reference, `to` is the symbol being referenced. `weight`
/// is the number of distinct `(file, line, caller)` reference sites, which
/// mirrors the reference-count weighting an aider-style repo map uses (two
/// references to the same callee on one line count once).
///
/// `sites` lists those reference locations (`{path, line}`), so a consumer can
/// build a caller→callee map *with* call sites instead of re-scraping them;
/// `sites.len() == weight`. Per-site snippets remain the domain of [`scan_usages`].
#[derive(Debug, Clone, Serialize)]
pub struct UsageGraphEdge {
    /// Proven only when every retained reference site is proven.
    pub proven: bool,
    pub from_id: DeclarationId,
    pub to_id: DeclarationId,
    pub from: String,
    pub to: String,
    /// The language ecosystem both endpoints belong to — disambiguates `from`/`to`
    /// when the same fqn exists in more than one language.
    pub language: String,
    pub weight: usize,
    /// Reference locations for this edge, sorted by `(path, line)`. One per distinct
    /// `(file, line, caller)` site, so `sites.len() == weight`.
    pub sites: Vec<UsageGraphCallSite>,
}

type UsageGraphEdgeSites = BTreeMap<
    (DeclarationId, DeclarationId),
    (CodeUnit, CodeUnit, Vec<UsageGraphCallSite>, UsageProof),
>;

/// A symbol whose call sites exceeded the analyzer's enumeration guardrail.
///
/// These symbols still appear in `nodes`; only their inbound edges are omitted,
/// because the analyzer stopped before enumerating every caller. Surfacing them
/// lets a consumer decide whether to re-query the hot symbol with a narrower
/// `paths` scope. Mirrors the `too_many_callsites` signal from [`scan_usages`].
#[derive(Debug, Clone, Serialize)]
pub struct UsageGraphTruncatedSymbol {
    pub node_id: DeclarationId,
    pub fqn: String,
    pub language: String,
    pub total_callsites: usize,
    pub limit: usize,
}

pub use brokk_bifrost_store::analyzer::store::resolution_operation::graph_stage::GraphFileSkipReason;

/// A requested file deliberately omitted from the selected graph, with evidence.
#[derive(Debug, Clone, Serialize)]
pub struct UsageGraphFileNote {
    pub path: String,
    #[serde(flatten)]
    pub reason: GraphFileSkipReason,
}

#[derive(Debug, Clone, Serialize)]
pub struct UsageGraphScopeObligation {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct UsageGraphIncompleteReason {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovery_error: Option<String>,
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_path: Option<String>,
    /// The usage ecosystem (`UsageEcosystem::as_str`) of the edge pass this
    /// reason refused. Set only by a pass refusal; every edge of that ecosystem
    /// is missing from the graph, and the edges of other passes stand.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused_ecosystem: Option<String>,
}

/// One possible caller whose reference did not become a drawn graph edge.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UsageGraphWithheldReference {
    pub from_id: Option<DeclarationId>,
    pub from: Option<String>,
    pub path: String,
    pub line: usize,
    #[serde(flatten)]
    pub callee: UsageGraphWithheldCallee,
    pub reasons: Vec<UsageGraphWithheldReason>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct UsageGraphWithheldReason {
    pub code: String,
    pub message: String,
}

/// A terminal name leaves the target set open; `to_id` names a graph node.
/// Declarations outside the graph's type/callable domain remain terminal names.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(untagged)]
pub enum UsageGraphWithheldCallee {
    Named { name: String },
    Declaration { to_id: DeclarationId },
}

/// Bridge the shared legacy scan's unresolved locations to the same evidence
/// vocabulary used by native graph providers. Caller keys were selected from
/// the file's declaration index at record time and retain their exact identity.
fn legacy_usage_graph_withheld_references<
    K: brokk_bifrost_core::analyzer::usages::inverted_edges::NodeKey,
>(
    analyzer: &dyn IAnalyzer,
    sites: BTreeMap<
        (Option<K>, String),
        Vec<brokk_bifrost_core::analyzer::usages::inverted_edges::UnprovenCallSite>,
    >,
) -> Vec<WithheldReference> {
    sites
        .into_iter()
        .flat_map(|((caller, _name), sites)| {
            sites.into_iter().map(move |site| {
                let file = ProjectFile::new(analyzer.project().root(), site.path.as_ref());
                let enclosing = site.enclosing;
                debug_assert!(
                    enclosing
                        .as_ref()
                        .is_none_or(|unit| Some(K::from_unit(unit)) == caller)
                );
                WithheldReference {
                    site: EdgeSite {
                        site_kind: None,
                        file,
                        range: site.range,
                        ast_id: None,
                        enclosing,
                    },
                    callee: WithheldCallee::Named(site.name),
                    reason: WithheldReferenceReason::LegacyUnprovenSite,
                    // Containment-derived enclosing: never positive
                    // owner evidence for exactly that declaration.
                    owner_resolved: false,
                }
            })
        })
        .collect()
}

/// Exercise the language-pass/public-bridge boundary with full site evidence.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn legacy_usage_graph_withheld_references_for_test<
    K: brokk_bifrost_core::analyzer::usages::inverted_edges::NodeKey,
>(
    analyzer: &dyn IAnalyzer,
    sites: BTreeMap<
        (Option<K>, String),
        Vec<brokk_bifrost_core::analyzer::usages::inverted_edges::UnprovenCallSite>,
    >,
) -> Vec<WithheldReference> {
    legacy_usage_graph_withheld_references(analyzer, sites)
}

fn render_usage_graph_withheld_references<'a>(
    catalog: &WorkspaceUsageCatalog,
    references: impl IntoIterator<Item = &'a WithheldReference>,
) -> Vec<UsageGraphWithheldReference> {
    let mut result = references
        .into_iter()
        .map(|reference| {
            let caller = reference
                .site
                .enclosing
                .as_ref()
                .and_then(|unit| catalog.index_for_id(&unit.declaration_id()))
                .map(|index| &catalog.nodes[index]);
            let callee = match &reference.callee {
                WithheldCallee::Named(name) => {
                    UsageGraphWithheldCallee::Named { name: name.clone() }
                }
                WithheldCallee::Declaration(unit) if is_graph_declaration(unit) => {
                    let index = catalog.index_for_id(&unit.declaration_id()).expect(
                        "withheld target declaration is explicitly retained as a graph node",
                    );
                    UsageGraphWithheldCallee::Declaration {
                        to_id: catalog.nodes[index].key.id.clone(),
                    }
                }
                WithheldCallee::Declaration(unit) => UsageGraphWithheldCallee::Named {
                    name: brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                        unit.terminal_name(),
                    )
                    .to_owned(),
                },
            };
            UsageGraphWithheldReference {
                from_id: caller.map(|node| node.key.id.clone()),
                from: caller.map(|node| node.key.fqn.clone()),
                path: rel_path_string(&reference.site.file),
                line: reference.site.range.start_line,
                callee,
                reasons: vec![UsageGraphWithheldReason {
                    code: reference.reason.edge_reason().label().to_owned(),
                    message: reference.reason.message().to_owned(),
                }],
            }
        })
        .collect::<Vec<_>>();
    result.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.line.cmp(&right.line))
            .then_with(|| left.from.cmp(&right.from))
            .then_with(|| left.callee.cmp(&right.callee))
            .then_with(|| left.from_id.cmp(&right.from_id))
    });
    let mut merged: Vec<UsageGraphWithheldReference> = Vec::new();
    for row in result {
        assert!(!row.reasons.is_empty());
        if let Some(last) = merged.last_mut().filter(|last| {
            last.path == row.path
                && last.line == row.line
                && last.from == row.from
                && last.callee == row.callee
                && last.from_id == row.from_id
        }) {
            last.reasons.extend(row.reasons);
            last.reasons.sort();
            last.reasons.dedup();
        } else {
            merged.push(row);
        }
    }
    merged
}

/// The resolved definition/reference graph for the whole workspace.
#[derive(Debug, Clone, Serialize)]
pub struct UsageGraphResult {
    /// The graph is complete relative to these stated assumptions; they are not incompleteness.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scope_obligations: Vec<UsageGraphScopeObligation>,
    /// Add a candidate edge from `from_id` to every node whose terminal name
    /// matches `name`, or directly to `to_id`. When `from_id` is absent, treat
    /// the file's declarations as possible callers.
    pub withheld_references: Vec<UsageGraphWithheldReference>,
    /// False when any pass could not name a withheld reference: that pass
    /// supplies no absence evidence. Other graph completeness limits still apply.
    pub withheld_references_complete: bool,
    pub complete: bool,
    /// Present only when this session covers an explicitly named subset of the
    /// workspace, in which case the graph spans that many files (#2770).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_subset: Option<SubsetCoverage>,
    pub nodes: Vec<UsageGraphNode>,
    pub edges: Vec<UsageGraphEdge>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub truncated_symbols: Vec<UsageGraphTruncatedSymbol>,
    pub incomplete_reasons: Vec<UsageGraphIncompleteReason>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub file_notes: Vec<UsageGraphFileNote>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub build_configurations: Vec<UsageGraphBuildConfiguration>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub csharp_compilations: Vec<UsageGraphCSharpCompilation>,
}

impl crate::searchtools::summaries::ReadCompleted for UsageGraphResult {
    fn reports_complete(&self) -> bool {
        self.complete
    }

    fn mark_read_incomplete(
        &mut self,
        reason: crate::searchtools::summaries::SummaryIncompleteReason,
    ) {
        self.complete = false;
        self.incomplete_reasons.push(UsageGraphIncompleteReason {
            discovery_error: None,
            code: "read_incomplete".to_owned(),
            message: crate::searchtools::summaries::read_incomplete_notice(Some(reason)),
            path: None,
            module_path: None,
            refused_ecosystem: None,
        });
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UsageGraphCSharpCompilation {
    pub project_path: Option<String>,
    pub configuration: String,
    pub target_framework: Option<String>,
    pub defined_symbols: Vec<String>,
    pub named_open_symbols: Vec<String>,
    pub closed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open_reason: Option<String>,
}

fn usage_graph_csharp_compilations(
    analyzer: &dyn IAnalyzer,
) -> Option<Vec<UsageGraphCSharpCompilation>> {
    if let Some(selection) = brokk_bifrost_analysis::analyzer::languages::language_support_for_hook(
        Language::CSharp,
        "csharp_selected_usage_graph_configurations",
    )
    .expect("the C# language support is registered")
    .csharp_selected_usage_graph_configurations(analyzer)
    {
        return Some(
            selection?
                .into_iter()
                .map(|compilation| UsageGraphCSharpCompilation {
                    project_path: compilation.project_path,
                    configuration: compilation.configuration,
                    target_framework: compilation.target_framework,
                    defined_symbols: compilation.symbols,
                    named_open_symbols: compilation.named_open,
                    closed: compilation.closed,
                    open_reason: compilation.open_reason,
                })
                .collect(),
        );
    }
    Some(Vec::new())
}

#[derive(Debug, Clone, Serialize)]
pub struct UsageGraphBuildConfiguration {
    pub language: &'static str,
    pub goos: String,
    pub goarch: String,
    pub cgo_enabled: bool,
    pub tags: Vec<String>,
}

fn usage_graph_build_configurations(analyzer: &dyn IAnalyzer) -> Vec<UsageGraphBuildConfiguration> {
    use brokk_bifrost_core::analyzer::common::language_for_file;

    if !analyzer
        .analyzed_files()
        .iter()
        .any(|file| language_for_file(file) == brokk_bifrost_core::analyzer::model::Language::Go)
    {
        return Vec::new();
    }
    let Some(selected) = analyzer.go_selected_build_configuration() else {
        return Vec::new();
    };
    vec![UsageGraphBuildConfiguration {
        language: "go",
        goos: selected.goos,
        goarch: selected.goarch,
        cgo_enabled: selected.cgo_enabled,
        tags: selected.tags,
    }]
}

/// Atomic selected-Java result for the exact whole-workspace usage-graph
/// boundary used by the private comparison harness.
///
/// The scope is deliberately fixed to the incumbent unscoped
/// `include_tests=true, depth=1` operation. `Incomplete` retains sound positive
/// nodes and proven edge sites but cannot certify absence. Cancellation,
/// generation drift, and store failure publish no `UsageGraphResult` prefix.
#[cfg(any(test, feature = "test-support"))]
pub enum SelectedUsageGraphBuildOutcome {
    Complete(UsageGraphResult),
    Incomplete(UsageGraphResult),
    Cancelled,
    Stale,
}

/// Stable operation-local work and output counts for one selected graph build.
///
/// The sink is published atomically with a complete public result. Cancelled,
/// stale, and failed operations leave the caller-provided default value
/// unchanged, so telemetry can never describe a discarded graph prefix.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SelectedUsageGraphTelemetry {
    pub published: bool,
    pub complete: bool,
    pub generation: u64,
    pub reference_count: usize,
    pub projected_edge_count: usize,
    pub batch_count: usize,
    pub root_binding_metrics: ResolutionBatchMetrics,
    pub node_count: usize,
    pub edge_count: usize,
    pub site_count: usize,
    pub truncated_symbol_count: usize,
    pub incomplete_reason_count: usize,
}

/// Build the selected-Java counterpart of
/// `usage_graph(include_tests=true, paths=None, depth=1)`.
///
/// Snapshot collection and canonical catalog construction remain explicit
/// inputs so a benchmark can include them inside the same timer without
/// exposing a second graph implementation. The canonical workspace reducer
/// remains the only admission, proof, cap, and topology authority.
#[cfg(any(test, feature = "test-support"))]
pub fn build_selected_unscoped_usage_graph<S>(
    analyzer: &dyn IAnalyzer,
    selected: &SelectedFactResolutionSnapshot<'_, S>,
    edge_catalog: &FactReferenceEdgeCatalog<'_>,
    maximum_batch_size: usize,
    cancellation: &CancellationToken,
    telemetry: &mut SelectedUsageGraphTelemetry,
) -> StoreResult<SelectedUsageGraphBuildOutcome>
where
    S: FactResolutionSource,
{
    assert_eq!(
        *telemetry,
        SelectedUsageGraphTelemetry::default(),
        "selected Java usage-graph telemetry is one-operation state"
    );
    let projection = build_selected_workspace_usage_graph_projection(
        analyzer,
        selected,
        edge_catalog,
        maximum_batch_size,
        cancellation,
    )?;
    let (projection_complete, projection) = match projection {
        SelectedWorkspaceUsageGraphProjectionOutcome::Complete(projection) => (true, projection),
        SelectedWorkspaceUsageGraphProjectionOutcome::Incomplete(projection) => (false, projection),
        SelectedWorkspaceUsageGraphProjectionOutcome::Cancelled => {
            return Ok(SelectedUsageGraphBuildOutcome::Cancelled);
        }
        SelectedWorkspaceUsageGraphProjectionOutcome::Stale => {
            return Ok(SelectedUsageGraphBuildOutcome::Stale);
        }
        SelectedWorkspaceUsageGraphProjectionOutcome::Unavailable(reason) => {
            return Err(brokk_bifrost_store::analyzer::store::StoreError::new(
                reason,
            ));
        }
    };
    let pending_telemetry = SelectedUsageGraphTelemetry {
        published: true,
        complete: false,
        generation: projection.generation,
        reference_count: projection.reference_count,
        projected_edge_count: projection.projected_edge_count,
        batch_count: projection.batch_count,
        root_binding_metrics: projection.root_binding_metrics,
        ..SelectedUsageGraphTelemetry::default()
    };
    let generation = pending_telemetry.generation;
    let Some(result) = selected_usage_graph_result(projection, projection_complete, cancellation)
    else {
        return Ok(SelectedUsageGraphBuildOutcome::Cancelled);
    };
    if cancellation.is_cancelled() {
        return Ok(SelectedUsageGraphBuildOutcome::Cancelled);
    }
    if analyzer.project().analysis_generation() != generation {
        return Ok(SelectedUsageGraphBuildOutcome::Stale);
    }
    let mut site_count = 0_usize;
    for edge in &result.edges {
        if cancellation.is_cancelled() {
            return Ok(SelectedUsageGraphBuildOutcome::Cancelled);
        }
        site_count = site_count
            .checked_add(edge.sites.len())
            .expect("selected Java usage-graph site count must fit usize");
    }
    let pending_telemetry = SelectedUsageGraphTelemetry {
        complete: result.complete,
        node_count: result.nodes.len(),
        edge_count: result.edges.len(),
        site_count,
        truncated_symbol_count: result.truncated_symbols.len(),
        incomplete_reason_count: result.incomplete_reasons.len(),
        ..pending_telemetry
    };
    if cancellation.is_cancelled() {
        return Ok(SelectedUsageGraphBuildOutcome::Cancelled);
    }
    if analyzer.project().analysis_generation() != generation {
        return Ok(SelectedUsageGraphBuildOutcome::Stale);
    }
    *telemetry = pending_telemetry;
    if result.complete {
        Ok(SelectedUsageGraphBuildOutcome::Complete(result))
    } else {
        Ok(SelectedUsageGraphBuildOutcome::Incomplete(result))
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn selected_usage_graph_result(
    projection: SelectedWorkspaceUsageGraphProjection,
    projection_complete: bool,
    cancellation: &CancellationToken,
) -> Option<UsageGraphResult> {
    let SelectedWorkspaceUsageGraphProjection {
        completeness,
        scope_obligations,
        mut nodes,
        edges,
        forward_completeness,
        kind_projection_complete,
        unresolved_names,
        withheld_references,
        skipped_callers,
        build_selection_unavailable,
        domain_discovery_failures,
        ..
    } = projection;
    let mut incomplete = BTreeSet::new();
    if !completeness.partial_files.is_empty() {
        incomplete.insert((
            "read_incomplete".to_owned(),
            crate::searchtools::summaries::read_incomplete_notice(Some(
                crate::searchtools::summaries::SummaryIncompleteReason::SemanticEvidenceGap,
            )),
        ));
    }
    if !projection_complete
        && ((build_selection_unavailable.is_none()
            && domain_discovery_failures.is_empty()
            && !skipped_callers
                .values()
                .any(GraphFileSkipReason::opens_incompleteness))
            || !forward_completeness.is_complete()
            || !kind_projection_complete)
    {
        incomplete.insert((
            "selected_reference_graph_incomplete".to_string(),
            format!(
                "selected canonical forward graph is incomplete: forward={forward_completeness:?}, kind_projection_complete={kind_projection_complete}, unresolved_names={unresolved_names:?}"
            ),
        ));
    }
    record_native_graph_obligations(&mut incomplete, &forward_completeness);
    let mut unproven_inbound = 0_usize;
    for node in &nodes {
        if cancellation.is_cancelled() {
            return None;
        }
        unproven_inbound = unproven_inbound
            .checked_add(node.unproven_inbound)
            .expect("selected Java unproven inbound count must fit usize");
    }
    if unproven_inbound > 0 {
        incomplete.insert((
            "unproven_reference_edges".to_string(),
            format!(
                "selected canonical graph retained {unproven_inbound} unproven inbound reference sites"
            ),
        ));
    }
    let mut ids = nodes
        .iter()
        .flat_map(|node| node.declaration_ids.iter().cloned())
        .collect::<HashSet<_>>();
    for reference in &withheld_references {
        if let WithheldCallee::Declaration(target) = &reference.callee
            && is_graph_declaration(target)
            && ids.insert(target.declaration_id())
        {
            let catalog = WorkspaceUsageCatalog::from_declarations(
                vec![(target.clone(), None)], brokk_bifrost_analysis::analyzer::i_analyzer::DeclarationInventoryCompleteness::default(),
                cancellation,
            )?;
            nodes.extend(catalog.nodes);
        }
    }
    let catalog = WorkspaceUsageCatalog::from_reduced_nodes(nodes, completeness, cancellation)?;
    let public_withheld = render_usage_graph_withheld_references(&catalog, &withheld_references);
    // The ranking reducer's raw cap counts distinct byte offsets. The public
    // contract caps distinct `(path, line)` sites, so its finalizer must derive
    // truncation from the retained site inventory rather than importing the
    // ranking-only `truncated_inbound` marker.
    let truncated_by_id = BTreeMap::new();
    let mut edge_sites = BTreeMap::new();
    for edge in edges {
        if edge.sites.is_empty() && edge.unproven_sites.is_empty() {
            continue;
        }
        if cancellation.is_cancelled() {
            return None;
        }
        let from = catalog.nodes[edge.from].primary.clone();
        let to = catalog.nodes[edge.to].primary.clone();
        let mut sites = Vec::with_capacity(edge.sites.len());
        for (file, line) in edge
            .sites
            .into_iter()
            .chain(edge.unproven_sites.iter().cloned())
        {
            if cancellation.is_cancelled() {
                return None;
            }
            sites.push(UsageGraphCallSite {
                path: rel_path_string(&file),
                line,
            });
        }
        let previous = edge_sites.insert(
            (from.declaration_id(), to.declaration_id()),
            (
                from,
                to,
                sites,
                if edge.unproven_sites.is_empty() {
                    UsageProof::Proven
                } else {
                    UsageProof::Unproven
                },
            ),
        );
        assert!(
            previous.is_none(),
            "one reduced selected graph edge exists per exact endpoint pair"
        );
    }
    if cancellation.is_cancelled() {
        return None;
    }
    let mut result = finalize_selected_usage_graph_result(
        catalog,
        edge_sites,
        truncated_by_id,
        incomplete,
        cancellation,
    )?;
    result.scope_obligations = scope_obligations
        .into_iter()
        .map(|obligation| UsageGraphScopeObligation {
            code: obligation.code,
            message: obligation.message,
        })
        .collect();
    result.withheld_references = public_withheld;
    result.withheld_references_complete = unresolved_names.is_some();
    record_graph_domain_failures(&mut result, domain_discovery_failures);
    record_graph_build_selection_unavailable(&mut result, build_selection_unavailable);
    if !record_graph_skipped_callers(&mut result, skipped_callers, cancellation) {
        return None;
    }
    debug_assert_unique_usage_graph_file_notes(&result);
    Some(result)
}

// Graph-wide language obligations keep their codes and never alter edge proof.
fn record_native_graph_obligations(
    incomplete: &mut BTreeSet<(String, String)>,
    completeness: &brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeCompleteness,
) {
    use brokk_bifrost_analysis::analyzer::structural::reference_edges::{
        EdgeCompleteness, EdgeIncompleteReason,
    };
    if let EdgeCompleteness::Incomplete { reasons } = completeness {
        for reason in reasons {
            if let EdgeIncompleteReason::UsageAnalysisFailed {
                reason_kind,
                reason,
            } = reason
            {
                incomplete.insert((reason_kind.clone(), reason.clone()));
            }
        }
    }
}

/// Distinct `(start_byte, end_byte)` spans and one-based start lines of the
/// selected sites that share one reason group.
type SelectedSiteGroup = (BTreeSet<(usize, usize)>, BTreeSet<usize>);

/// Most distinct lines a grouped selected-site reason lists.
const MAX_SHOWN_SITE_LINES: usize = 10;

/// One reason line for every selected site of `path` that shares `label`: the
/// exact site count plus at most [`MAX_SHOWN_SITE_LINES`] of the distinct
/// one-based lines, so the reason stays bounded however many sites a diff touches.
fn selected_site_gap_message(
    path: &str,
    label: &str,
    site_count: usize,
    lines: &BTreeSet<usize>,
) -> String {
    assert!(
        site_count >= lines.len() && !lines.is_empty(),
        "a selected-site group has at least one site per distinct line: {site_count} sites, {lines:?}"
    );
    let sites = if site_count == 1 { "site" } else { "sites" };
    fn join_lines<'a>(lines: impl Iterator<Item = &'a usize>) -> String {
        lines.map(usize::to_string).collect::<Vec<_>>().join(", ")
    }
    match lines.len() {
        1 => format!(
            "{path}: {label} ({site_count} {sites} at line {})",
            lines.first().expect("one line")
        ),
        count if count <= MAX_SHOWN_SITE_LINES => format!(
            "{path}: {label} ({site_count} {sites} at lines {})",
            join_lines(lines.iter())
        ),
        count => format!(
            "{path}: {label} ({site_count} {sites} across {count} lines, {}..={}; first {MAX_SHOWN_SITE_LINES}: {})",
            lines.first().expect("lines"),
            lines.last().expect("lines"),
            join_lines(lines.iter().take(MAX_SHOWN_SITE_LINES))
        ),
    }
}

fn usage_graph_resolution_stop(
    analyzer: &dyn IAnalyzer,
    cancellation: &CancellationToken,
) -> Option<UsageGraphResult> {
    crate::result_incomplete::ensure_resolution_outcome(analyzer, Some(cancellation))
        .err()
        .map(|stop| stopped_usage_graph(analyzer, &stop))
}

fn stopped_usage_graph(
    analyzer: &dyn IAnalyzer,
    stop: &crate::result_incomplete::ResolutionPrepStop,
) -> UsageGraphResult {
    let kind = match stop {
        crate::result_incomplete::ResolutionPrepStop::TimeBudget => "time_budget",
        crate::result_incomplete::ResolutionPrepStop::Cancelled => "cancelled",
        crate::result_incomplete::ResolutionPrepStop::Unavailable(_) => "analysis_incomplete",
    };
    unavailable_graph(analyzer, kind, stop.to_string())
}

/// The graph of a request that read nothing, for the reason `code` names.
pub(crate) fn unavailable_graph(
    analyzer: &dyn IAnalyzer,
    code: &str,
    message: String,
) -> UsageGraphResult {
    unavailable_usage_graph_result(
        analyzer,
        &UsageGraphPathDiagnostics::default(),
        code,
        message,
    )
}

/// Prepare `languages` and no other language of the workspace.
pub(crate) fn ensure_resolution_of_languages(
    analyzer: &dyn IAnalyzer,
    languages: &[Language],
    cancellation: &CancellationToken,
) -> Result<(), crate::result_incomplete::ResolutionPrepStop> {
    require_live(cancellation)?;
    if languages.is_empty() {
        return Ok(());
    }
    let build = CancellationToken::new();
    let outcome =
        analyzer.ensure_resolution_for_languages_for_tool(languages, &build, cancellation);
    require_ready(outcome, cancellation)
}

fn require_live(
    cancellation: &CancellationToken,
) -> Result<(), crate::result_incomplete::ResolutionPrepStop> {
    use crate::result_incomplete::ResolutionPrepStop;

    // Polling notices an expired deadline, so it comes before the reason.
    if !cancellation.is_cancelled() {
        Ok(())
    } else if cancellation.is_timed_out() {
        Err(ResolutionPrepStop::TimeBudget)
    } else {
        Err(ResolutionPrepStop::Cancelled)
    }
}

fn require_ready(
    outcome: Result<
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    >,
    cancellation: &CancellationToken,
) -> Result<(), crate::result_incomplete::ResolutionPrepStop> {
    use crate::result_incomplete::ResolutionPrepStop;
    use brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome as Outcome;

    require_live(cancellation)?;
    Err(ResolutionPrepStop::Unavailable(match outcome {
        Ok(Outcome::Ready(_)) => return Ok(()),
        Ok(Outcome::Cancelled) => return Err(ResolutionPrepStop::Cancelled),
        Ok(Outcome::StillPreparing { completed, total }) => {
            format!("resolution is still being prepared ({completed}/{total})")
        }
        Ok(Outcome::NotPrepared {
            cause,
            missing_count,
        }) => cause.files_message(missing_count),
        Err(error) => format!("resolution preparation failed: {error}"),
    }))
}

/// Prepare what [`usage_graph_at_lines`] reads for `demanded`. A language whose
/// projection publishes its own smaller input needs no full preparation. Any
/// other needs its whole ecosystem, because its references can resolve into a
/// sibling language.
fn ensure_selected_line_resolution(
    analyzer: &dyn IAnalyzer,
    demanded: &BTreeMap<String, BTreeSet<usize>>,
    cancellation: &CancellationToken,
) -> Result<(), crate::result_incomplete::ResolutionPrepStop> {
    let root = analyzer.project().root();
    let selected = demanded
        .iter()
        .filter(|(_, lines)| !lines.is_empty())
        .map(|(path, _)| ProjectFile::new(root, path).declaration_language())
        .collect::<HashSet<_>>();
    let build = CancellationToken::new();
    let passes = brokk_bifrost_analysis::analyzer::languages::edge_passes();
    let mut ecosystems = Vec::new();
    for entry in &passes {
        if !entry
            .languages
            .iter()
            .any(|language| selected.contains(language))
        {
            continue;
        }
        let projected = match entry.backend {
            LanguageGraphBackend::Native(provider) => {
                require_live(cancellation)?;
                provider.ensure_selected_lines(analyzer, &build, cancellation)
            }
            LanguageGraphBackend::Legacy(_) => None,
        };
        match projected {
            Some(outcome) => require_ready(outcome, cancellation)?,
            None => ecosystems.push(entry.ecosystem),
        }
    }
    let languages = passes
        .iter()
        .filter(|entry| ecosystems.contains(&entry.ecosystem))
        .flat_map(|entry| entry.languages.iter().copied())
        .collect::<Vec<_>>();
    ensure_resolution_of_languages(analyzer, &languages, cancellation)
}

type UsageGraphSiteKey = (String, usize, String, String);
type UsageGraphEndpointPair = (DeclarationId, DeclarationId);
type UsageGraphExactSites = HashMap<UsageGraphSiteKey, BTreeSet<UsageGraphEndpointPair>>;

/// Resolve the selected one-based reference start lines, not whole caller files.
/// The occurrence inventory and graph reduction remain query-local. Parsing and
/// occurrence classification still read a whole file; only target resolution is
/// proportional to the selected sites. This is a different scope from a rooted
/// outbound graph and does not certify relationships at unvisited sites.
pub(crate) fn usage_graph_at_lines(
    analyzer: &dyn IAnalyzer,
    demanded: &BTreeMap<String, BTreeSet<usize>>,
    cancellation: &CancellationToken,
) -> UsageGraphResult {
    if cancellation.is_cancelled() {
        return unavailable_usage_graph_result(
            analyzer,
            &UsageGraphPathDiagnostics::default(),
            "cancelled",
            "selected-line graph was cancelled".to_string(),
        );
    }
    if demanded.values().all(BTreeSet::is_empty) {
        // No line is selected, so an empty graph is the complete answer.
        let catalog = WorkspaceUsageCatalog::from_declarations(
            Vec::new(),
            brokk_bifrost_analysis::analyzer::i_analyzer::DeclarationInventoryCompleteness::default(
            ),
            &CancellationToken::default(),
        )
        .expect("uncancelled empty graph catalog construction");
        return finalize_usage_graph_result(
            analyzer,
            &UsageGraphPathDiagnostics::default(),
            catalog,
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeSet::new(),
            &BTreeMap::new(),
        );
    }
    if let Err(stop) = ensure_selected_line_resolution(analyzer, demanded, cancellation) {
        return stopped_usage_graph(analyzer, &stop);
    }
    use brokk_bifrost_analysis::analyzer::structural::occurrence_rows::occurrences_for_file_at_lines;

    use brokk_bifrost_analysis::analyzer::structural::reference_edges::forward_axis_gate;

    use brokk_bifrost_analysis::analyzer::structural::reference_edges::forward_edges_from_occurrences;

    use brokk_bifrost_core::analyzer::usages::model::UsageProof;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

    let _timing = profiling::scope("usage_graph::selected_lines");
    let query = AnalyzerQueryScope::with_cancellation(analyzer, cancellation);
    let generation = analyzer.project().analysis_generation();
    let files = analyzer
        .analyzed_files()
        .into_iter()
        .map(|file| (rel_path_string(&file), file))
        .collect::<HashMap<_, _>>();
    let mut incomplete = BTreeSet::new();
    // Per (status code, file, status): the distinct unresolved occurrence spans
    // and their one-based start lines. One reason per group, not per site.
    let mut unresolved_sites: BTreeMap<(String, String, String), SelectedSiteGroup> =
        BTreeMap::new();
    let mut unproven_sites: BTreeMap<String, SelectedSiteGroup> = BTreeMap::new();
    let mut rows = Vec::new();
    let mut selected_references = 0usize;
    let native = match native_selected_line_graphs(analyzer, demanded, &files, cancellation) {
        Ok(native) => native,
        Err((code, reason)) => {
            return unavailable_usage_graph_result(
                analyzer,
                &UsageGraphPathDiagnostics::default(),
                code,
                reason,
            );
        }
    };
    incomplete.extend(native.incomplete);
    let mut native_open_sites: BTreeMap<
        (
            String,
            brokk_bifrost_analysis::analyzer::languages::SelectedLineOpenReason,
        ),
        SelectedSiteGroup,
    > = BTreeMap::new();
    let mut native_projections = Vec::new();
    for edges in native.graphs {
        selected_references += edges.graph.reference_count;
        rows.extend(edges.rows);
        for site in edges.open_sites {
            let (spans, site_lines) = native_open_sites
                .entry((rel_path_string(&site.file), site.reason))
                .or_default();
            if let Some(range) = site.range {
                spans.insert((range.start_byte, range.end_byte));
                site_lines.insert(range.start_line);
            }
        }
        native_projections.push(edges.graph);
    }
    for (path, lines) in demanded {
        if lines.is_empty() || native.paths.contains(path) {
            continue;
        }
        let Some(file) = files.get(path) else {
            incomplete.insert((
                "unavailable_canonical_facts".to_string(),
                format!("selected reference lines have no analyzed file: {path}"),
            ));
            continue;
        };
        if let Some(unsupported) = forward_axis_gate(analyzer, file, generation) {
            incomplete.insert((
                "forward_reference_unsupported".into(),
                format!("{path}: {:?}", unsupported.completeness),
            ));
            continue;
        }
        let occurrences = match occurrences_for_file_at_lines(analyzer, file, lines, cancellation) {
            Ok(occurrences) => occurrences,
            Err(_) => {
                return unavailable_usage_graph_result(
                    analyzer,
                    &UsageGraphPathDiagnostics::default(),
                    "cancelled",
                    "selected-line reference resolution was cancelled".into(),
                );
            }
        };
        for row in &occurrences.rows {
            if !lines.contains(&row.range.start_line) {
                continue;
            }
            if row.class
                == brokk_bifrost_core::analyzer::structural::occurrences::OccurrenceClass::Reference
            {
                selected_references += 1;
            }
            if let Some(status) = row.resolution_status
                && !matches!(
                    status,
                    DefinitionLookupStatus::Resolved | DefinitionLookupStatus::NoDefinition
                )
            {
                let (spans, site_lines) = unresolved_sites
                    .entry((
                        status.as_str().to_string(),
                        path.clone(),
                        format!("{status:?}"),
                    ))
                    .or_default();
                spans.insert((row.range.start_byte, row.range.end_byte));
                site_lines.insert(row.range.start_line);
            }
        }
        let derived = forward_edges_from_occurrences(analyzer, file, occurrences, generation)
            .expect("forward edge conversion does not perform cancellable work");
        if !derived.completeness.is_complete() {
            incomplete.insert((
                "forward_reference_incomplete".into(),
                format!("{path}: {:?}", derived.completeness),
            ));
        }
        rows.extend(derived.edges);
    }
    profiling::note_with(|| {
        format!(
            "selected-line graph files={} selected_references={} retained_edges={}",
            demanded.len(),
            selected_references,
            rows.len()
        )
    });
    if cancellation.is_cancelled() {
        return unavailable_usage_graph_result(
            analyzer,
            &UsageGraphPathDiagnostics::default(),
            "cancelled",
            "selected-line graph was cancelled".into(),
        );
    }
    let units_by_id = rows
        .iter()
        .flat_map(|row| {
            row.site
                .enclosing
                .iter()
                .chain(std::iter::once(&row.target))
        })
        .map(|unit| (unit.declaration_id(), unit.clone()))
        .collect::<HashMap<_, _>>();
    let declarations = units_by_id
        .values()
        .filter(|unit| is_graph_declaration(unit))
        .map(|unit| (unit.clone(), primary_range(analyzer, unit)))
        .collect();
    let Some(catalog) = WorkspaceUsageCatalog::from_declarations(
        declarations,
        brokk_bifrost_analysis::analyzer::i_analyzer::DeclarationInventoryCompleteness::default(),
        cancellation,
    ) else {
        return unavailable_usage_graph_result(
            analyzer,
            &UsageGraphPathDiagnostics::default(),
            "cancelled",
            "selected-line catalog was cancelled".into(),
        );
    };
    let target_spans = catalog
        .nodes
        .iter()
        .map(|node| {
            node.declaration_ids
                .iter()
                .filter_map(|id| units_by_id.get(id))
                .flat_map(|unit| {
                    analyzer
                        .ranges(unit)
                        .into_iter()
                        .map(|range| (unit.source().clone(), range))
                })
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let mut edge_sites = BTreeMap::new();
    for row in rows {
        let Some(source_id) = row.source_id() else {
            continue;
        };
        let (Some(from), Some(to)) = (
            catalog.index_for_id(&source_id),
            catalog.index_for_id(&row.target_id()),
        ) else {
            continue;
        };
        let source = &catalog.nodes[from];
        let target = &catalog.nodes[to];
        if source.key.id == target.key.id
            || !row.included_in_external_usage_graph(&target_spans[to])
        {
            continue;
        }
        if row.proof != UsageProof::Proven {
            // A candidate is no edge: it would read as a call the diff added or
            // removed, and would demote the proven sites of its pair. The
            // reason names its file and lines and keeps the graph incomplete.
            let (spans, site_lines) = unproven_sites
                .entry(rel_path_string(&row.site.file))
                .or_default();
            spans.insert((row.site.range.start_byte, row.site.range.end_byte));
            site_lines.insert(row.site.range.start_line);
            continue;
        }
        let entry = edge_sites
            .entry((source.key.id.clone(), target.key.id.clone()))
            .or_insert_with(|| {
                (
                    source.primary.clone(),
                    target.primary.clone(),
                    Vec::new(),
                    UsageProof::Proven,
                )
            });
        entry.2.push(UsageGraphCallSite {
            path: rel_path_string(&row.site.file),
            line: row.site.range.start_line,
        });
    }
    if generation != analyzer.project().analysis_generation() {
        return unavailable_usage_graph_result(
            analyzer,
            &UsageGraphPathDiagnostics::default(),
            "stale_generation",
            "workspace changed during selected-line graph resolution".into(),
        );
    }
    if cancellation.is_cancelled() {
        return unavailable_usage_graph_result(
            analyzer,
            &UsageGraphPathDiagnostics::default(),
            "cancelled",
            "selected-line graph was cancelled".into(),
        );
    }
    if let Some(error) = query.store_error() {
        return unavailable_usage_graph_result(
            analyzer,
            &UsageGraphPathDiagnostics::default(),
            "query_failed",
            error.to_string(),
        );
    }
    for ((code, path, status), (spans, site_lines)) in &unresolved_sites {
        incomplete.insert((
            code.clone(),
            selected_site_gap_message(path, status, spans.len(), site_lines),
        ));
    }
    for (path, (spans, site_lines)) in &unproven_sites {
        incomplete.insert((
            "unproven_reference_edges".to_string(),
            selected_site_gap_message(path, "unproven reference targets", spans.len(), site_lines),
        ));
    }
    for ((path, reason), (spans, site_lines)) in &native_open_sites {
        use brokk_bifrost_analysis::analyzer::languages::SelectedLineOpenReason;
        let (code, label) = match reason {
            SelectedLineOpenReason::UnprovenCallTarget => {
                ("unproven_call_targets", "calls without a proven target")
            }
            SelectedLineOpenReason::UnresolvedReference => {
                ("forward_reference_incomplete", "unresolved references")
            }
            SelectedLineOpenReason::SyntaxError => ("syntax_error", "unreadable syntax"),
        };
        incomplete.insert((
            code.to_string(),
            if spans.is_empty() {
                format!("{path}: {label} without a source position")
            } else {
                selected_site_gap_message(path, label, spans.len(), site_lines)
            },
        ));
    }
    let mut result = finalize_usage_graph_result(
        analyzer,
        &UsageGraphPathDiagnostics::default(),
        catalog,
        edge_sites,
        BTreeMap::new(),
        incomplete,
        &BTreeMap::new(),
    );
    for graph in native_projections {
        record_graph_domain_failures(&mut result, graph.domain_discovery_failures);
        record_graph_build_selection_unavailable(&mut result, graph.build_selection_unavailable);
        // This also settles `complete` after the reasons above. It stops only
        // when the request is cancelled, which the check below reports.
        record_graph_skipped_callers(&mut result, graph.skipped_callers, cancellation);
    }
    if let Some(error) = query.store_error() {
        return unavailable_usage_graph_result(
            analyzer,
            &UsageGraphPathDiagnostics::default(),
            "query_failed",
            error.to_string(),
        );
    }
    if cancellation.is_cancelled() {
        return unavailable_usage_graph_result(
            analyzer,
            &UsageGraphPathDiagnostics::default(),
            "cancelled",
            "selected-line graph was cancelled during finalization".into(),
        );
    }
    if generation != analyzer.project().analysis_generation() {
        return unavailable_usage_graph_result(
            analyzer,
            &UsageGraphPathDiagnostics::default(),
            "stale_generation",
            "workspace changed during selected-line graph finalization".into(),
        );
    }
    crate::searchtools::summaries::fold_root_read_gap(&mut result, &query, Some(cancellation));
    result
}

/// The selected lines that native providers answered.
#[derive(Default)]
struct NativeSelectedLineGraphs {
    /// Every path whose language has a selected-line projection, including the
    /// paths that an unavailable one leaves to an incomplete reason.
    paths: HashSet<String>,
    graphs: Vec<brokk_bifrost_analysis::analyzer::languages::SelectedLineCallEdges>,
    incomplete: BTreeSet<(String, String)>,
}

/// Ask each native provider for the selected lines of its languages. An `Err`
/// is the reason code and message that end the whole request.
fn native_selected_line_graphs(
    analyzer: &dyn IAnalyzer,
    demanded: &BTreeMap<String, BTreeSet<usize>>,
    files: &HashMap<String, ProjectFile>,
    cancellation: &CancellationToken,
) -> Result<NativeSelectedLineGraphs, (&'static str, String)> {
    use brokk_bifrost_analysis::analyzer::languages::{SelectedLineCallEdgesOutcome, edge_passes};
    use brokk_bifrost_analysis::analyzer::structural::reference_edges::{
        EdgeCompleteness, EdgeIncompleteReason,
    };

    let generation = analyzer.project().analysis_generation();
    let selected = demanded
        .iter()
        .filter(|(_, lines)| !lines.is_empty())
        .filter_map(|(path, lines)| Some((files.get(path)?.clone(), lines.clone())))
        .collect::<BTreeMap<_, _>>();
    let mut native = NativeSelectedLineGraphs::default();
    for entry in edge_passes() {
        let LanguageGraphBackend::Native(provider) = entry.backend else {
            continue;
        };
        let selected = selected
            .iter()
            .filter(|(file, _)| entry.languages.contains(&file.declaration_language()))
            .map(|(file, lines)| (file.clone(), lines.clone()))
            .collect::<BTreeMap<_, _>>();
        if selected.is_empty() {
            continue;
        }
        let Some(outcome) = provider.selected_line_call_edges(analyzer, &selected, cancellation)
        else {
            continue;
        };
        native.paths.extend(selected.keys().map(rel_path_string));
        let pass = entry.id.as_str();
        let selected_files = selected.into_keys().collect::<Vec<_>>();
        if let Some(failure) = provider.input_failure(analyzer, &selected_files) {
            native.incomplete.insert((
                "unavailable_canonical_facts".into(),
                format!("{pass}: {}; files: {:?}", failure.reason, failure.files),
            ));
            continue;
        }
        let edges = match outcome {
            Ok(SelectedLineCallEdgesOutcome::Projected(edges)) => *edges,
            Ok(SelectedLineCallEdgesOutcome::Cancelled) => {
                return Err(("cancelled", "selected-line graph was cancelled".into()));
            }
            Ok(SelectedLineCallEdgesOutcome::Stale) => {
                return Err((
                    "stale_generation",
                    "selected-line projection lost selected generation authority".into(),
                ));
            }
            Ok(SelectedLineCallEdgesOutcome::Unavailable(reason)) => {
                native.incomplete.insert((
                    "unavailable_canonical_facts".into(),
                    format!("{pass}: {reason}; files: {selected_files:?}"),
                ));
                continue;
            }
            Err(error) => {
                analyzer.record_query_failure(error.clone());
                return Err(("native_graph_failed", error.to_string()));
            }
        };
        let graph = &edges.graph;
        if graph.generation != generation {
            return Err((
                "stale_generation",
                "workspace changed during selected-line projection".into(),
            ));
        }
        if !graph.completeness.partial_files.is_empty() {
            native.incomplete.insert((
                "read_incomplete".into(),
                crate::searchtools::summaries::read_incomplete_notice(Some(
                    crate::searchtools::summaries::SummaryIncompleteReason::SemanticEvidenceGap,
                )),
            ));
        }
        if let EdgeCompleteness::Incomplete { reasons } = &graph.forward_completeness
            && reasons.contains(&EdgeIncompleteReason::ReferenceEnumerationIncomplete)
        {
            native.incomplete.insert((
                "forward_reference_incomplete".into(),
                format!("{pass}: the stored references of the selected files are incomplete"),
            ));
        }
        if !edges.source_listing_complete {
            native.incomplete.insert((
                "selected_reference_graph_incomplete".into(),
                format!(
                    "{pass}: the workspace listing omits sources: {:?}",
                    graph.incomplete_inventory
                ),
            ));
        }
        for (file, reason) in &graph.skipped_callers {
            if *reason == GraphFileSkipReason::ExcludedBuildSelection {
                native.incomplete.insert((
                    "excluded_build_selection".into(),
                    format!(
                        "{}: the selected build excludes this file, so its calls are not resolved",
                        rel_path_string(file)
                    ),
                ));
            }
        }
        native.graphs.push(edges);
    }
    Ok(native)
}

/// Build the whole-workspace resolved usage graph: classes and functions as
/// nodes, caller -> callee references as weighted edges.
///
/// This is the bulk counterpart to [`scan_usages`]. Where `scan_usages` answers
/// "who calls this one symbol" with per-call-site detail, `usage_graph` walks
/// every class and function once and returns the aggregated graph, so a consumer
/// can run PageRank (or another ranking) to build a code map without issuing one
/// `scan_usages` call per symbol.
///
/// Edges reuse the same graph-backed resolution path as `scan_usages` and the
/// same definition-site exclusion, so a
/// definition's own declaration never counts as a reference to itself. Self
/// references (a recursive call whose enclosing definition *is* the callee) are
/// dropped because they do not affect centrality ranking. Every edge endpoint
/// is guaranteed to be a node: a reference whose enclosing caller is not itself
/// a class or function (a module- or field-level call site) is dropped, so the
/// nodes and edges can be loaded into a graph library without phantom nodes.
///
/// With `paths`, work starts from declarations in those files and expands only
/// resolved endpoints up to `depth`; it does not hydrate the workspace's full
/// declaration inventory. Without `paths`, every workspace declaration is a
/// root and depth one is the complete graph.
pub fn usage_graph(analyzer: &dyn IAnalyzer, params: UsageGraphParams) -> UsageGraphResult {
    usage_graph_with_cancellation(analyzer, params, CancellationToken::default())
}

/// Build a usage graph under the caller's cooperative cancellation authority.
pub fn usage_graph_with_cancellation(
    analyzer: &dyn IAnalyzer,
    params: UsageGraphParams,
    cancellation: CancellationToken,
) -> UsageGraphResult {
    usage_graph_with_passes(
        analyzer,
        params,
        &brokk_bifrost_analysis::analyzer::languages::edge_passes(),
        &cancellation,
    )
}

pub(crate) fn usage_graph_with_passes(
    analyzer: &dyn IAnalyzer,
    params: UsageGraphParams,
    passes: &[brokk_bifrost_analysis::analyzer::languages::EdgePassEntry],
    cancellation: &CancellationToken,
) -> UsageGraphResult {
    if let Some(result) = usage_graph_resolution_stop(analyzer, cancellation) {
        return result;
    }
    // One request boundary for the whole scan. The exact layer resolves every
    // file's occurrence batch through the definition resolver, and each batch
    // opens its own nested AnalyzerQueryScope; without this outer scope the
    // per-request memos (definition candidates by fq name, prepared syntax,
    // parent units, query file states) are discarded at every file boundary,
    // and the shrinking-scope walk re-issues the same definitions(fqn) SQL
    // lookups across files -- 32.5k calls for 2.7k distinct names on the
    // issue #2679 reproduction, 12x pure repetition. It is also the scope that
    // sees a read the graph stages recorded but did not list (#15918).
    let analyzer_query = AnalyzerQueryScope::with_cancellation(analyzer, cancellation);
    let mut result =
        usage_graph_in_request(analyzer, &analyzer_query, params, passes, cancellation);
    crate::searchtools::summaries::fold_root_read_gap(
        &mut result,
        &analyzer_query,
        Some(cancellation),
    );
    result
}

fn usage_graph_in_request(
    analyzer: &dyn IAnalyzer,
    analyzer_query: &AnalyzerQueryScope<'_>,
    params: UsageGraphParams,
    passes: &[brokk_bifrost_analysis::analyzer::languages::EdgePassEntry],
    cancellation: &CancellationToken,
) -> UsageGraphResult {
    let _scope = profiling::scope("searchtools::usage_graph");
    if cancellation.is_cancelled() {
        return unavailable_usage_graph_result(
            analyzer,
            &UsageGraphPathDiagnostics::default(),
            "cancelled",
            "usage graph was cancelled".into(),
        );
    }
    let generation = analyzer.project().analysis_generation();
    assert!(params.depth > 0, "usage_graph depth must be positive");

    let rooted = params.paths.is_some();
    let built_path_filter = build_scan_usages_path_filter(analyzer, params.paths.as_deref());
    let path_diagnostics = UsageGraphPathDiagnostics {
        unmatched_paths: built_path_filter.unmatched_paths,
        invalid_paths: built_path_filter.invalid_paths,
    };
    let cancelled = || {
        unavailable_usage_graph_result(
            analyzer,
            &path_diagnostics,
            "cancelled",
            "usage graph was cancelled".into(),
        )
    };
    let path_filter = built_path_filter.filter;
    let test_files = test_file_exclusion(analyzer, params.include_tests);

    let classification_failures = std::sync::Mutex::new(Vec::new());
    // Roots are the named files of a rooted request, or every analyzed file.
    // Only roots are classified here: a file outside the roots is classified
    // by `keep_file` if and when a pass scans it, so a file the request never
    // reaches cannot make the graph incomplete.
    let root_files: Vec<ProjectFile> = analyzer
        .analyzed_files()
        .into_iter()
        .filter(|file| {
            !rooted
                || path_filter
                    .as_ref()
                    .is_some_and(|filter| filter.matches(file))
        })
        .filter(|file| {
            test_files
                .as_ref()
                .is_none_or(|exclusion| match exclusion.excludes(file) {
                    Ok(true) => false,
                    Ok(false) => true,
                    Err(reason) => {
                        analyzer.record_query_incomplete(reason.clone());
                        classification_failures
                            .lock()
                            .unwrap()
                            .push((rel_path_string(file), reason));
                        false
                    }
                })
        })
        .collect();

    // An unavailable declaration catalog may be empty. Check input authority
    // before the catalog build, without building any edge indexes.
    //
    // The question is asked of the files this request will resolve. A rooted
    // request resolves the files it named, so it neither pays for nor is
    // failed by a file it never named. An unrooted request resolves the
    // workspace, and there the set has to be the *analyzable* inventory
    // rather than `analyzed_files`: publication readiness is part of the
    // analyzed-file predicate, so a file whose canonical facts were never
    // published is missing from that listing for exactly the reason the
    // preflight exists to report. `source_file_inventory` is the listing that
    // keeps it -- "source files owned by this analyzer, including files whose
    // parse products are unavailable" -- and it reads the project's shared
    // file listing, not the store.
    let source_inventory = (!rooted).then(|| {
        brokk_bifrost_analysis::analyzer::i_analyzer::SourceInventoryPreflight::acquire(analyzer)
    });
    let preflight_files: Vec<ProjectFile> = if rooted {
        root_files.clone()
    } else {
        source_inventory
            .as_ref()
            .expect("unrooted inventory acquired")
            .rows
            .iter()
            .filter(|file| {
                test_files
                    .as_ref()
                    .is_none_or(|exclusion| match exclusion.excludes(file) {
                        Ok(true) => false,
                        Ok(false) => true,
                        Err(reason) => {
                            analyzer.record_query_incomplete(reason.clone());
                            classification_failures
                                .lock()
                                .unwrap()
                                .push((rel_path_string(file), reason));
                            false
                        }
                    })
            })
            .cloned()
            .collect()
    };
    let mut unavailable_passes = HashSet::default();
    let mut incomplete: BTreeSet<(String, String)> = BTreeSet::new();
    // The pass each refusal reason in `incomplete` belongs to, so the reason
    // carries its ecosystem as data.
    let mut refused_ecosystems: BTreeMap<(String, String), &'static str> = BTreeMap::new();
    let rooted_ecosystems =
        rooted.then(|| crate::relevance::selected_usage_ecosystems(analyzer, root_files.iter()));
    for entry in passes {
        if cancellation.is_cancelled() {
            return cancelled();
        }
        if rooted_ecosystems
            .as_ref()
            .is_some_and(|selected| !selected.contains(&entry.ecosystem))
        {
            continue;
        }
        if let Some(failure) = entry.backend.input_failure(analyzer, &preflight_files) {
            unavailable_passes.insert(entry.id);
            let reason = (
                "unavailable_canonical_facts".to_string(),
                format!(
                    "{}: {}; files: {:?}",
                    entry.id.as_str(),
                    failure.reason,
                    failure.files
                ),
            );
            refused_ecosystems.insert(reason.clone(), entry.ecosystem.as_str());
            incomplete.insert(reason);
            continue;
        }
        // An excluded source contributes no edges and no declarations, so
        // the graph is partial over it rather than unavailable.
        let excluded = match entry.backend.excluded_sources(analyzer) {
            Ok(excluded) => excluded,
            Err(error) => {
                return unavailable_usage_graph_result(
                    analyzer,
                    &path_diagnostics,
                    "query_failed",
                    error.to_string(),
                );
            }
        };
        for (file, reason) in excluded {
            incomplete.insert((
                "source_admission_refused".to_string(),
                format!(
                    "{}: {}: source admission refused this file ({reason}); the graph has no edges from it",
                    entry.id.as_str(),
                    rel_path_string(&file)
                ),
            ));
        }
    }

    let root_catalog = {
        let _scope = profiling::scope("usage_graph::root_catalog_build");
        if rooted {
            let Some(catalog) = WorkspaceUsageCatalog::build_for_files_with_cancellation(
                analyzer,
                &root_files,
                cancellation,
            ) else {
                return cancelled();
            };
            catalog
        } else {
            let Some(catalog) =
                WorkspaceUsageCatalog::build_with_cancellation(analyzer, cancellation)
            else {
                if cancellation.is_cancelled() {
                    return cancelled();
                }
                if incomplete.is_empty() {
                    incomplete.insert((
                        "unavailable_canonical_facts".to_string(),
                        "the workspace declaration catalog was unavailable".to_string(),
                    ));
                }
                let catalog = WorkspaceUsageCatalog::from_declarations(
                    Vec::new(), brokk_bifrost_analysis::analyzer::i_analyzer::DeclarationInventoryCompleteness::default(),
                    &CancellationToken::default(),
                )
                .expect("uncancelled unavailable usage graph catalog construction");
                return finalize_usage_graph_result(
                    analyzer,
                    &path_diagnostics,
                    catalog,
                    BTreeMap::new(),
                    BTreeMap::new(),
                    incomplete,
                    &refused_ecosystems,
                );
            };
            catalog
        }
    };

    let selected_root_files: HashSet<_> = root_files.iter().collect();
    if root_catalog
        .completeness
        .partial_files
        .iter()
        .any(|file| selected_root_files.contains(file))
    {
        incomplete.insert((
            "read_incomplete".to_owned(),
            crate::searchtools::summaries::read_incomplete_notice(Some(
                crate::searchtools::summaries::SummaryIncompleteReason::SemanticEvidenceGap,
            )),
        ));
    }

    let mut declarations: Vec<(CodeUnit, Option<Range>)> = root_catalog
        .nodes
        .iter()
        .map(|node| (node.primary.clone(), node.primary_range))
        .collect();
    let mut files_by_id: HashMap<DeclarationId, HashSet<ProjectFile>> = HashMap::default();
    // `declarations` holds one primary per node, so each layer catalog groups
    // only primaries. The other members of a merged C++ or C# node are joined
    // back to it through this map (#3671).
    let mut merged_members: HashMap<DeclarationId, DeclarationId> = HashMap::default();
    let mut frontier: BTreeSet<DeclarationId> = BTreeSet::new();
    for node in &root_catalog.nodes {
        frontier.insert(node.key.id.clone());
        files_by_id
            .entry(node.key.id.clone())
            .or_default()
            .extend(node.declaration_files.iter().cloned());
        merged_members.extend(
            node.declaration_ids
                .iter()
                .filter(|id| **id != node.key.id)
                .map(|id| (id.clone(), node.key.id.clone())),
        );
    }
    let mut visited = frontier.clone();

    // Exact identities are retained from semantic resolution through
    // aggregation. The mature language plugins produce location-bearing FQN
    // edges; the common engine joins those sites to exact declarations. When
    // an FQN is overloaded or duplicated, the structural occurrence relation
    // is used only to disambiguate that exact site. A closed ambiguity keeps
    // each exact target as an unproven candidate edge. Other incomplete
    // bindings keep their existing proof and completeness behavior.
    let mut edge_sites: UsageGraphEdgeSites = BTreeMap::new();
    let mut truncated_by_id: BTreeMap<DeclarationId, usize> = BTreeMap::new();
    let mut capped_targets = Vec::new();
    let mut record_truncation = |unit: CodeUnit, count: usize| {
        truncated_by_id
            .entry(unit.declaration_id())
            .and_modify(|current| *current = (*current).max(count))
            .or_insert_with(|| {
                capped_targets.push(unit);
                count
            });
    };
    let keep_endpoint = |unit: &CodeUnit| {
        test_files
            .as_ref()
            .is_none_or(|exclusion| match exclusion.excludes(unit.source()) {
                Ok(true) => false,
                Ok(false) => true,
                Err(reason) => {
                    analyzer.record_query_incomplete(reason.clone());
                    classification_failures
                        .lock()
                        .unwrap()
                        .push((rel_path_string(unit.source()), reason));
                    false
                }
            })
    };
    let definitions = AnalyzerDefinitionLookup::new(analyzer, Language::None);
    let mut endpoints_by_name: HashMap<(UsageEcosystem, String), Vec<CodeUnit>> =
        HashMap::default();
    let mut non_graph_keys = HashSet::default();
    // `declarations` only grows within the depth loop (newly-discovered
    // targets are pushed onto it as the frontier expands), so the catalog
    // built from it is stable within one iteration and only needs rebuilding
    // once a later iteration has appended more entries -- not on every
    // iteration of `params.depth`, which just re-clones and re-sorts the
    // same, unchanged prefix each time.
    let mut layer_catalog_once: Option<(usize, WorkspaceUsageCatalog)> = None;
    let mut native_projections: Vec<SelectedWorkspaceUsageGraphProjection> = Vec::new();
    let mut legacy_withheld = Vec::new();
    let mut missing_relative_imports = BTreeSet::new();
    // The causes of an incomplete source inventory an edge pass resolved over.
    // A rooted request skips the workspace inventory preflight, so the pass that
    // holds the inventory it resolved against is the only place to learn them.
    let mut pass_inventory_incomplete: Option<
        Vec<brokk_bifrost_core::analyzer::query_batch::QueryIncompleteReason>,
    > = None;
    let mut legacy_withheld_complete = true;
    let mut native_admitted_callers = HashSet::default();
    let mut skipped_callers = std::collections::BTreeMap::new();
    let mut build_selection_unavailable = None;
    let mut domain_discovery_failures = BTreeSet::new();

    for layer in 0..params.depth {
        if cancellation.is_cancelled() {
            return cancelled();
        }
        if frontier.is_empty() && layer > 0 {
            break;
        }
        let mut scan_files = BTreeSet::new();
        if layer == 0 {
            // Empty files still need a native reference-inventory certificate.
            scan_files.extend(root_files.iter().cloned());
        }
        for id in &frontier {
            if let Some(files) = files_by_id.get(id) {
                scan_files.extend(files.iter().cloned());
            }
        }
        let scan_files = scan_files.into_iter().collect::<Vec<_>>();
        let scan_files_by_path = scan_files
            .iter()
            .map(|file| (rel_path_string(file), file.clone()))
            .collect::<HashMap<_, _>>();
        let mut exact_by_site = UsageGraphExactSites::default();
        let mut point_exact_by_site = UsageGraphExactSites::default();
        let mut structural_exact_by_site = UsageGraphExactSites::default();
        let mut inverse_exact_by_site = UsageGraphExactSites::default();
        let mut authoritative_exact_sites: HashSet<UsageGraphSiteKey> = HashSet::default();
        if layer_catalog_once
            .as_ref()
            .is_none_or(|(built_len, _)| *built_len != declarations.len())
        {
            let _scope = profiling::scope("usage_graph::layer_catalog_build");
            let Some(mut catalog) = WorkspaceUsageCatalog::from_declarations(
                declarations
                    .iter()
                    .map(|(unit, _)| (unit.clone(), None))
                    .collect(),
                root_catalog.completeness.clone(),
                cancellation,
            ) else {
                return cancelled();
            };
            catalog.join_members(&merged_members);
            layer_catalog_once = Some((declarations.len(), catalog));
        }
        let layer_catalog = &layer_catalog_once.as_ref().unwrap().1;

        let mut legacy_edges: BTreeMap<
            (UsageEcosystem, String, String),
            Vec<brokk_bifrost_core::analyzer::usages::inverted_edges::CallSite>,
        > = BTreeMap::new();
        let mut logical_family_edges: HashSet<(UsageEcosystem, String, String)> =
            HashSet::default();
        let mut legacy_truncated: BTreeMap<(UsageEcosystem, String), usize> = BTreeMap::new();
        for entry in passes {
            if cancellation.is_cancelled() {
                return cancelled();
            }
            if unavailable_passes.contains(&entry.id) {
                continue;
            }
            let _scope = profiling::scope(format!("usage_graph::resolve_{}", entry.id.as_str()));
            let pass = match entry.backend {
                LanguageGraphBackend::Legacy(pass) => pass,
                LanguageGraphBackend::Native(provider) => {
                    let files = scan_files
                        .iter()
                        .filter(|file| {
                            entry.languages.contains(&file.declaration_language())
                                && !native_admitted_callers.contains(*file)
                                && test_files.as_ref().is_none_or(|exclusion| {
                                    match exclusion.excludes(file) {
                                        Ok(true) => false,
                                        Ok(false) => true,
                                        Err(reason) => {
                                            analyzer.record_query_incomplete(reason.clone());
                                            classification_failures
                                                .lock()
                                                .unwrap()
                                                .push((rel_path_string(file), reason));
                                            false
                                        }
                                    }
                                })
                        })
                        .cloned()
                        .collect::<Vec<_>>();
                    if files.is_empty() {
                        continue;
                    }
                    let (complete, projection) =
                        match provider.project(analyzer, &files, cancellation) {
                            Ok(SelectedWorkspaceUsageGraphProjectionOutcome::Complete(
                                projection,
                            )) => (true, projection),
                            Ok(SelectedWorkspaceUsageGraphProjectionOutcome::Incomplete(
                                projection,
                            )) => (false, projection),
                            Ok(SelectedWorkspaceUsageGraphProjectionOutcome::Cancelled) => {
                                return unavailable_usage_graph_result(
                                    analyzer,
                                    &path_diagnostics,
                                    "cancelled",
                                    "native graph projection was cancelled".into(),
                                );
                            }
                            Ok(SelectedWorkspaceUsageGraphProjectionOutcome::Stale) => {
                                return unavailable_usage_graph_result(
                                    analyzer,
                                    &path_diagnostics,
                                    "stale_generation",
                                    "native graph projection lost selected generation authority"
                                        .into(),
                                );
                            }
                            Ok(SelectedWorkspaceUsageGraphProjectionOutcome::Unavailable(
                                reason,
                            )) => {
                                return unavailable_usage_graph_result(
                                    analyzer,
                                    &path_diagnostics,
                                    "unavailable_canonical_facts",
                                    reason,
                                );
                            }
                            Err(error) => {
                                analyzer.record_query_failure(error.clone());
                                return unavailable_usage_graph_result(
                                    analyzer,
                                    &path_diagnostics,
                                    "native_graph_failed",
                                    error.to_string(),
                                );
                            }
                        };
                    if cancellation.is_cancelled() {
                        return cancelled();
                    }
                    if projection.generation != generation
                        || analyzer.project().analysis_generation() != generation
                    {
                        return unavailable_usage_graph_result(
                            analyzer,
                            &path_diagnostics,
                            "stale_generation",
                            "workspace changed during native graph projection".into(),
                        );
                    }
                    let expected_callers = files.into_iter().collect::<HashSet<_>>();
                    projection.certify_callers(&expected_callers);
                    if let Some(reasons) = &projection.incomplete_inventory {
                        pass_inventory_incomplete
                            .get_or_insert_default()
                            .extend(reasons.iter().cloned());
                    }
                    if !projection.completeness.partial_files.is_empty() {
                        incomplete.insert((
                            "read_incomplete".to_owned(),
                            crate::searchtools::summaries::read_incomplete_notice(Some(
                                crate::searchtools::summaries::SummaryIncompleteReason::SemanticEvidenceGap,
                            )),
                        ));
                    }
                    native_admitted_callers.extend(expected_callers);
                    skipped_callers.extend(projection.skipped_callers.clone());
                    domain_discovery_failures
                        .extend(projection.domain_discovery_failures.iter().cloned());
                    if let Some(reason) = &projection.build_selection_unavailable {
                        if let Some(previous) = &build_selection_unavailable {
                            assert_eq!(
                                previous, reason,
                                "one selected build supplies graph admission"
                            );
                        }
                        build_selection_unavailable = Some(reason.clone());
                    }
                    // Skipped modules have dedicated structured reasons below.
                    if !complete
                        && ((projection.build_selection_unavailable.is_none()
                            && projection.domain_discovery_failures.is_empty()
                            && !projection
                                .skipped_callers
                                .values()
                                .any(GraphFileSkipReason::opens_incompleteness))
                            || !projection.forward_completeness.is_complete()
                            || !projection.kind_projection_complete)
                    {
                        incomplete.insert((
                            "selected_reference_graph_incomplete".into(),
                            format!(
                                "{}: forward={:?}; kind_projection_complete={}; unresolved_names={:?}",
                                entry.id.as_str(),
                                projection.forward_completeness,
                                projection.kind_projection_complete,
                                projection.unresolved_names
                            ),
                        ));
                    }
                    record_native_graph_obligations(
                        &mut incomplete,
                        &projection.forward_completeness,
                    );
                    let unproven = projection
                        .nodes
                        .iter()
                        .filter(|node| node.unproven_inbound > 0)
                        .map(|node| (node.key.id.clone(), node.unproven_inbound))
                        .collect::<Vec<_>>();
                    if !unproven.is_empty() {
                        incomplete.insert((
                            "unproven_reference_edges".into(),
                            format!("{}: unproven inbound sites {unproven:?}", entry.id.as_str()),
                        ));
                    }
                    for node in &projection.nodes {
                        if layer == 0
                            && projection
                                .admitted_callers()
                                .contains(node.primary.source())
                            && visited.insert(node.key.id.clone())
                        {
                            frontier.insert(node.key.id.clone());
                            files_by_id
                                .entry(node.key.id.clone())
                                .or_default()
                                .extend(node.declaration_files.iter().cloned());
                            declarations.push((node.primary.clone(), node.primary_range));
                        }
                    }
                    missing_relative_imports.extend(
                        projection
                            .relative_import_routes
                            .iter()
                            .filter_map(|(path, gap, _)| {
                                gap.as_ref().map(|gap| (path.clone(), gap.clone()))
                            }),
                    );
                    native_projections.push(projection);
                    continue;
                }
            };
            let plugin_callers = declarations
                .iter()
                .map(|(unit, _)| unit)
                .filter(|unit| {
                    UsageEcosystem::of(language_for_target(unit)) == entry.ecosystem
                        && frontier.contains(&unit.declaration_id())
                })
                .collect::<Vec<_>>();
            if plugin_callers.is_empty() {
                continue;
            }
            let fqns = plugin_callers
                .iter()
                .map(|unit| unit.fq_name())
                .collect::<HashSet<_>>();
            let scoped_callers = plugin_callers
                .iter()
                .map(|unit| {
                    brokk_bifrost_core::analyzer::usages::inverted_edges::UsageNodeKey::new(
                        unit.source().clone(),
                        unit.fq_name(),
                    )
                })
                .collect::<HashSet<_>>();
            let keep_file = |file: &ProjectFile| {
                scan_files.contains(file)
                    && test_files
                        .as_ref()
                        .is_none_or(|exclusion| match exclusion.excludes(file) {
                            Ok(true) => false,
                            Ok(false) => true,
                            Err(reason) => {
                                analyzer.record_query_incomplete(reason.clone());
                                classification_failures
                                    .lock()
                                    .unwrap()
                                    .push((rel_path_string(file), reason));
                                false
                            }
                        })
            };
            let ctx = brokk_bifrost_analysis::analyzer::languages::EdgeSiteScanCtx {
                cancellation,
                analyzer,
                fqns: &fqns,
                scoped_callers: &scoped_callers,
                keep_file: &keep_file,
            };
            let sites = pass.edge_sites(&ctx);
            if cancellation.is_cancelled() {
                return cancelled();
            }
            match sites {
                Some(brokk_bifrost_analysis::analyzer::languages::LanguageEdgeSites::Fqn(
                    result,
                )) => {
                    for (path, targets) in &result.unresolved_relative_imports {
                        for target in targets {
                            missing_relative_imports.insert((path.clone(), target.clone()));
                        }
                    }
                    if let Some(reasons) = &result.incomplete_inventory {
                        pass_inventory_incomplete
                            .get_or_insert_default()
                            .extend(reasons.iter().cloned());
                    }
                    legacy_withheld_complete &= result.unproven_sites_complete;
                    legacy_withheld.extend(legacy_usage_graph_withheld_references(
                        analyzer,
                        result.unproven_sites,
                    ));
                    for ((from, to), sites) in result.edges {
                        if pass.permits_logical_family_targets() {
                            logical_family_edges.insert((
                                entry.ecosystem,
                                from.clone(),
                                to.clone(),
                            ));
                        }
                        legacy_edges
                            .entry((entry.ecosystem, from, to))
                            .or_default()
                            .extend(sites);
                    }
                    for (target, count) in result.truncated {
                        legacy_truncated
                            .entry((entry.ecosystem, target))
                            .and_modify(|current| *current = (*current).max(count))
                            .or_insert(count);
                    }
                }
                Some(brokk_bifrost_analysis::analyzer::languages::LanguageEdgeSites::Scoped(
                    result,
                )) => {
                    for (path, targets) in &result.unresolved_relative_imports {
                        for target in targets {
                            missing_relative_imports.insert((path.clone(), target.clone()));
                        }
                    }
                    if let Some(reasons) = &result.incomplete_inventory {
                        pass_inventory_incomplete
                            .get_or_insert_default()
                            .extend(reasons.iter().cloned());
                    }
                    legacy_withheld_complete &= result.unproven_sites_complete;
                    legacy_withheld.extend(legacy_usage_graph_withheld_references(
                        analyzer,
                        result.unproven_sites,
                    ));
                    // This branch has the same two costs the `Fqn` branch above was
                    // just fixed for: a store round trip per edge target, and a
                    // linear scan of `declarations` per edge for the caller. Batch
                    // and index once per pass instead of once per edge (bifrost#15).
                    let target_fqns = result
                        .edges
                        .keys()
                        .map(|(_, to)| to.fqn.clone())
                        .chain(result.truncated.keys().map(|target| target.fqn.clone()))
                        .collect::<Vec<_>>();
                    for language in [Language::TypeScript, Language::JavaScript] {
                        definitions.prefetch_fqn_in_language(language, &target_fqns);
                    }
                    let mut callers_by_key: HashMap<(ProjectFile, String), Vec<CodeUnit>> =
                        HashMap::default();
                    for (unit, _) in &declarations {
                        callers_by_key
                            .entry((unit.source().clone(), unit.fq_name()))
                            .or_default()
                            .push(unit.clone());
                    }
                    let scoped_targets = |file: &ProjectFile, fqn: &str| {
                        graph_target_candidates(
                            [Language::TypeScript, Language::JavaScript]
                                .into_iter()
                                .flat_map(|language| definitions.fqn_in_language(fqn, language))
                                .filter(|unit| unit.source() == file),
                        )
                    };
                    for ((from, to), sites) in result.edges {
                        let callers = callers_by_key
                            .get(&(from.file.clone(), from.fqn.clone()))
                            .cloned()
                            .unwrap_or_default();
                        let Some(targets) = scoped_targets(&to.file, &to.fqn) else {
                            continue;
                        };
                        let Some(caller) = unique_graph_unit(&callers) else {
                            incomplete.insert((
                                if callers.is_empty() {
                                    "exact_reference_join_incomplete"
                                } else {
                                    "ambiguous_reference_source"
                                }
                                .to_string(),
                                format!(
                                    "module-scoped source {} in {} was not one exact declaration",
                                    from.fqn,
                                    rel_path_string(&from.file)
                                ),
                            ));
                            continue;
                        };
                        let Some(target) = unique_graph_unit(&targets) else {
                            incomplete.insert((
                                if targets.is_empty() {
                                    "exact_reference_join_incomplete"
                                } else {
                                    "ambiguous_reference_target"
                                }
                                .to_string(),
                                format!(
                                    "module-scoped target {} in {} was not one exact declaration",
                                    to.fqn,
                                    rel_path_string(&to.file)
                                ),
                            ));
                            continue;
                        };
                        for site in &sites {
                            let site_key = (
                                site.path.clone(),
                                site.line,
                                from.fqn.clone(),
                                to.fqn.clone(),
                            );
                            authoritative_exact_sites.insert(site_key.clone());
                            exact_by_site
                                .entry(site_key)
                                .or_default()
                                .insert((caller.declaration_id(), target.declaration_id()));
                        }
                        legacy_edges
                            .entry((entry.ecosystem, from.fqn, to.fqn))
                            .or_default()
                            .extend(sites);
                    }
                    for (target, count) in result.truncated {
                        // The scoped pass names the capped declaration by file.
                        // Joining by FQN alone would confuse it with a namesake.
                        let Some(targets) = scoped_targets(&target.file, &target.fqn) else {
                            continue;
                        };
                        if let Some(unit) = unique_graph_unit(&targets) {
                            record_truncation(unit, count);
                        } else {
                            incomplete.insert((
                                "callsites_truncated".to_string(),
                                format!(
                                    "call sites were truncated for module-scoped target {} in {}, which was not one exact declaration",
                                    target.fqn,
                                    rel_path_string(&target.file)
                                ),
                            ));
                        }
                    }
                }
                Some(
                    brokk_bifrost_analysis::analyzer::languages::LanguageEdgeSites::Unavailable(
                        failure,
                    ),
                ) => {
                    let reason = (
                        "unavailable_canonical_facts".to_string(),
                        format!(
                            "{}: {}; files: {:?}",
                            entry.id.as_str(),
                            failure.reason,
                            failure.files
                        ),
                    );
                    refused_ecosystems.insert(reason.clone(), entry.ecosystem.as_str());
                    incomplete.insert(reason);
                }
                None => {}
            }
        }

        let endpoint_keys = legacy_edges
            .keys()
            .map(|(ecosystem, _, target)| (*ecosystem, target.clone()))
            .chain(legacy_truncated.keys().cloned())
            .collect::<BTreeSet<_>>();

        // A rooted layer can contain a namesake of a target in another file.
        // Index local declarations once and batch all endpoint names per language
        // so joining both sets needs no per-edge store round trip (bifrost#15).
        let mut declarations_by_key: HashMap<(UsageEcosystem, String), Vec<CodeUnit>> =
            HashMap::default();
        {
            let _scope = profiling::scope("usage_graph::declarations_by_key_build");
            for (unit, _) in &declarations {
                declarations_by_key
                    .entry((
                        UsageEcosystem::of(language_for_target(unit)),
                        unit.fq_name(),
                    ))
                    .or_default()
                    .push(unit.clone());
            }
        }
        let mut store_endpoint_names: HashMap<Language, Vec<String>> = HashMap::default();
        for (ecosystem, to_name) in &endpoint_keys {
            for language in ecosystem_languages(*ecosystem) {
                store_endpoint_names
                    .entry(*language)
                    .or_default()
                    .push(to_name.clone());
            }
        }
        for (language, names) in store_endpoint_names {
            definitions.prefetch_fqn_in_language(language, &names);
        }

        {
            let _scope = profiling::scope("usage_graph::endpoint_keys_resolution");
            for endpoint_key in endpoint_keys {
                endpoints_by_name
                    .entry(endpoint_key)
                    .or_insert_with_key(|(ecosystem, to_name)| {
                        let mut endpoints = declarations_by_key
                            .get(&(*ecosystem, to_name.clone()))
                            .cloned()
                            .unwrap_or_default();
                        let mut seen = HashSet::default();
                        endpoints.retain(|unit| seen.insert(unit.declaration_id()));
                        let candidates = graph_target_candidates(
                            ecosystem_languages(*ecosystem).iter().flat_map(|language| {
                                definitions.fqn_in_language(to_name, *language)
                            }),
                        );
                        if candidates.is_none() && endpoints.is_empty() {
                            non_graph_keys.insert((*ecosystem, to_name.clone()));
                        }
                        endpoints.extend(
                            candidates
                                .unwrap_or_default()
                                .into_iter()
                                .filter(keep_endpoint)
                                .filter(|unit| seen.insert(unit.declaration_id())),
                        );
                        endpoints
                    });
            }
        }

        // Finalization uses only exact_by_site for authoritative scoped sites.
        // The fallback scans already discard rows for those keys, so avoid
        // triggering work and incomplete diagnostics on their behalf. The
        // emptiness check skips building owned keys when no scoped pass ran.
        let is_authoritative =
            |site: &brokk_bifrost_core::analyzer::usages::inverted_edges::CallSite,
             from: &str,
             to: &str| {
                !authoritative_exact_sites.is_empty()
                    && authoritative_exact_sites.contains(&(
                        site.path.clone(),
                        site.line,
                        from.to_owned(),
                        to.to_owned(),
                    ))
            };

        // The structural exact table below is only ever probed at the site
        // keys of AMBIGUOUS legacy edges (unique_graph_unit is None), so the
        // fallback scan only needs those sites' lines. Scanning every
        // admitted file resolved every occurrence in the workspace to serve
        // those probes -- 41.8k occurrence resolutions on the issue #2679
        // reproduction, most of the diff's whole cost.
        let structural_exact_sites: Vec<(ProjectFile, BTreeSet<usize>)> = {
            let mut by_file: BTreeMap<ProjectFile, BTreeSet<usize>> = BTreeMap::new();
            for ((ecosystem, from_name, to_name), sites) in &legacy_edges {
                let endpoint_key = (*ecosystem, to_name.clone());
                if unique_graph_unit(&endpoints_by_name[&endpoint_key]).is_none() {
                    for site in sites {
                        if is_authoritative(site, from_name, to_name) {
                            continue;
                        }
                        if let Some(file) = scan_files_by_path.get(&site.path) {
                            by_file.entry(file.clone()).or_default().insert(site.line);
                        }
                    }
                }
            }
            by_file.into_iter().collect()
        };

        let mut next = BTreeSet::new();

        // Retain file-major native products across layers: a later frontier
        // can reach another caller in an already scanned file without asking
        // the provider to resolve that file a second time.
        for projection in &native_projections {
            for edge in projection.edges.iter().chain(
                projection
                    .same_owner_edges
                    .iter()
                    .filter(|_| params.include_same_owner),
            ) {
                if edge.sites.is_empty()
                    && edge.unproven_sites.is_empty()
                    && (!params.include_same_owner
                        || (edge.same_owner_sites.is_empty()
                            && edge.unproven_same_owner_sites.is_empty()))
                {
                    continue;
                }
                let source = &projection.nodes[edge.from];
                let target = &projection.nodes[edge.to];
                if !frontier.contains(&source.key.id) {
                    continue;
                }
                if visited.insert(target.key.id.clone()) {
                    next.insert(target.key.id.clone());
                    files_by_id
                        .entry(target.key.id.clone())
                        .or_default()
                        .extend(target.declaration_files.iter().cloned());
                    declarations.push((target.primary.clone(), target.primary_range));
                }
                let entry = edge_sites
                    .entry((source.key.id.clone(), target.key.id.clone()))
                    .or_insert_with(|| {
                        (
                            source.primary.clone(),
                            target.primary.clone(),
                            Vec::new(),
                            UsageProof::Proven,
                        )
                    });
                if !edge.unproven_sites.is_empty()
                    || (params.include_same_owner && !edge.unproven_same_owner_sites.is_empty())
                {
                    entry.3 = UsageProof::Unproven;
                }
                entry.2.extend(
                    edge.sites
                        .iter()
                        .chain(&edge.unproven_sites)
                        .chain(
                            edge.same_owner_sites
                                .iter()
                                .chain(&edge.unproven_same_owner_sites)
                                .filter(|_| params.include_same_owner),
                        )
                        .map(|(file, line)| UsageGraphCallSite {
                            path: rel_path_string(file),
                            line: *line,
                        }),
                );
            }
        }

        // A file referenced by many ambiguous edges was hitting the slow
        // `get_definition` fallback once per edge, and each call built a
        // fresh `DefinitionBatchContext` with empty tree/source caches --
        // re-parsing that file's AST once per edge instead of once total. On
        // the k8s reproduction, files touched by the fallback averaged
        // 9-17x as many calls as distinct files (and climbing). Deferring
        // the slow path and batching it per file below collapses that back
        // to one call per file; the fast-path scan (this pass) and the
        // per-site finalization (the last pass, below) are unchanged. See
        // bifrost#15.
        struct DeferredSlowPathSite {
            site_key: UsageGraphSiteKey,
            from_name: String,
            to_name: String,
            line: usize,
            spans: Vec<(usize, usize)>,
            endpoints_snapshot: Vec<CodeUnit>,
        }
        let mut pending_slow_path: HashMap<ProjectFile, Vec<DeferredSlowPathSite>> =
            HashMap::default();

        // Every ambiguous target's fast-path scan and exact-reference scan is
        // independent of every other target's: site keys embed `to_name`, so
        // two different targets can never write the same key, and `endpoints`
        // starts fresh from `endpoints_by_name` for each one. On a workspace
        // the size of a large monorepo this loop ran hundreds of these scans
        // sequentially, each taking anywhere from single-digit milliseconds
        // to several seconds -- collectively most of usage_graph's remaining
        // runtime after the fixes above. Select the ambiguous targets first
        // (cheap and sequential), collect every caller in BTreeMap order,
        // run each target's scan in parallel on the shared heavy-scan
        // pool, then merge every result back in sequentially. See bifrost#15.
        struct AmbiguousTarget<'a> {
            ecosystem: UsageEcosystem,
            to_name: &'a str,
            callers: Vec<(
                &'a str,
                &'a [brokk_bifrost_core::analyzer::usages::inverted_edges::CallSite],
            )>,
        }
        let mut ambiguous_targets: Vec<AmbiguousTarget<'_>> = Vec::new();
        let mut target_indices = HashMap::default();
        for ((ecosystem, from_name, to_name), sites) in &legacy_edges {
            let endpoint_key = (*ecosystem, to_name.clone());
            if unique_graph_unit(&endpoints_by_name[&endpoint_key]).is_none() {
                if sites
                    .iter()
                    .all(|site| is_authoritative(site, from_name, to_name))
                {
                    continue;
                }
                let index = *target_indices.entry(endpoint_key).or_insert_with(|| {
                    let index = ambiguous_targets.len();
                    ambiguous_targets.push(AmbiguousTarget {
                        ecosystem: *ecosystem,
                        to_name,
                        callers: Vec::new(),
                    });
                    index
                });
                ambiguous_targets[index].callers.push((from_name, sites));
            }
        }

        if !structural_exact_sites.is_empty() {
            let structural =
                ReferenceEngine::new().scan_file_edges_at_lines(analyzer, &structural_exact_sites);
            if !structural.completeness.is_complete() {
                incomplete.insert((
                    "exact_reference_join_incomplete".to_string(),
                    "structural exact reference attribution was incomplete".to_string(),
                ));
            }
            let (sites, vetoed) =
                exact_sites_from_reference_rows(structural.edges, &authoritative_exact_sites);
            for (site_key, pairs) in sites {
                structural_exact_by_site
                    .entry(site_key)
                    .or_default()
                    .extend(pairs);
            }
            veto_exact_sites(&mut structural_exact_by_site, vetoed);
        }

        struct AmbiguousTargetResult {
            ecosystem: UsageEcosystem,
            to_name: String,
            endpoints: Vec<CodeUnit>,
            new_authoritative_sites: Vec<UsageGraphSiteKey>,
            new_exact_by_site: Vec<(UsageGraphSiteKey, BTreeSet<UsageGraphEndpointPair>)>,
            new_pending_slow_path: Vec<(ProjectFile, DeferredSlowPathSite)>,
            new_inverse_exact_by_site: UsageGraphExactSites,
            vetoed_inverse_sites: HashSet<UsageGraphSiteKey>,
            incomplete_reasons: Vec<(String, String)>,
        }
        // The bounded semantic pass deliberately aggregates by its legacy
        // graph key. When that key names multiple exact declarations, ask
        // the same language plugin's target side to retain the overload
        // identity for only this layer's admitted files. This is a rare
        // ambiguity join, not a second unconditional workspace scan.
        let admitted_files = scan_files.iter().cloned().collect::<HashSet<_>>();
        // `authoritative_exact_sites` as it stands before this parallel
        // section is safe to share read-only: nothing below writes into it
        // until the sequential merge, and a key any worker below could ever
        // query embeds that worker's own `to_name`, so no worker can
        // possibly need to see another worker's (still pending) insertion.
        let authoritative_exact_sites_snapshot = &authoritative_exact_sites;
        let attribution = brokk_bifrost_analysis::analyzer::CarriedContext::current();
        let pool = match heavy_scan_pool() {
            Ok(pool) => pool,
            Err(stop) => {
                return unavailable_usage_graph_result(
                    analyzer,
                    &path_diagnostics,
                    "analysis_incomplete",
                    stop.to_string(),
                );
            }
        };
        let results: Vec<AmbiguousTargetResult> = pool.install(|| attribution.run(|| {
            let attribution = brokk_bifrost_analysis::analyzer::CarriedContext::current();
            ambiguous_targets
                .par_iter()
                .map(|target| attribution.run(|| {
                    let endpoint_key = (target.ecosystem, target.to_name.to_string());
                    let mut endpoints = endpoints_by_name[&endpoint_key].clone();
                    let mut new_authoritative_sites = Vec::new();
                    let mut new_exact_by_site = Vec::new();
                    let mut new_pending_slow_path = Vec::new();
                    for (from_name, site) in target.callers.iter().flat_map(|(from_name, sites)| {
                        sites.iter().map(move |site| (*from_name, site))
                    }) {
                        let site_key = (
                            site.path.clone(),
                            site.line,
                            from_name.to_string(),
                            target.to_name.to_string(),
                        );
                        if authoritative_exact_sites_snapshot.contains(&site_key)
                            || site.spans.is_empty()
                        {
                            continue;
                        }
                        let Some(file) = scan_files_by_path.get(&site.path) else {
                            continue;
                        };
                        if !site.exact_targets.is_empty() {
                            let (start, end) = site.spans[0];
                            let range = Range {
                                start_byte: start,
                                end_byte: end,
                                start_line: site.line,
                                end_line: site.line,
                            };
                            if let Some(source_unit) = analyzer
                                .enclosing_code_unit(file, &range)
                                .filter(|unit| unit.fq_name() == from_name)
                                && let Some(source_index) =
                                    layer_catalog.index_for_id(&source_unit.declaration_id())
                            {
                                let source_id = layer_catalog.nodes[source_index].key.id.clone();
                                let pairs = site
                                    .exact_targets
                                    .iter()
                                    .filter(|candidate| {
                                        candidate.fq_name() == target.to_name
                                            && is_graph_declaration(candidate)
                                    })
                                    .map(|candidate| {
                                        if !endpoints.iter().any(|endpoint| {
                                            endpoint.declaration_id()
                                                == candidate.declaration_id()
                                        }) {
                                            endpoints.push(candidate.clone());
                                        }
                                        candidate.clone()
                                    })
                                    .map(|candidate| (source_id.clone(), candidate.declaration_id()))
                                    .collect::<BTreeSet<_>>();
                                if !pairs.is_empty() {
                                    new_authoritative_sites.push(site_key.clone());
                                    new_exact_by_site.push((site_key, pairs));
                                    continue;
                                }
                            }
                        }
                        new_pending_slow_path.push((
                            file.clone(),
                            DeferredSlowPathSite {
                                site_key,
                                from_name: from_name.to_string(),
                                to_name: target.to_name.to_string(),
                                line: site.line,
                                spans: site.spans.clone(),
                                endpoints_snapshot: endpoints.clone(),
                            },
                        ));
                    }

                    // Keep the indexed import candidate provider while allowing
                    // the request token to interrupt reference resolution.
                    let exact = ReferenceEngine::new()
                        .with_cancellation(cancellation.clone())
                        .with_file_filter(|file| Ok(admitted_files.contains(file)))
                        .references_to_edges_with_provider(
                            analyzer,
                            &endpoints,
                            Some(&brokk_bifrost_analysis::analyzer::usages::candidates::ImportGraphCandidateProvider::new()),
                            scan_files.len(),
                            brokk_bifrost_analysis::analyzer::usages::inverted_edges::MAX_CALLSITES
                                .saturating_mul(endpoints.len()),
                            None,
                        );
                    let mut incomplete_reasons = Vec::new();
                    if !exact.completeness.is_complete() {
                        incomplete_reasons.push((
                            "exact_reference_join_incomplete".to_string(),
                            format!(
                                "exact reference attribution was incomplete for target {}",
                                target.to_name
                            ),
                        ));
                    }
                    let (new_inverse_exact_by_site, vetoed_inverse_sites) =
                        exact_sites_from_reference_rows(
                            exact.edges,
                            authoritative_exact_sites_snapshot,
                        );

                    AmbiguousTargetResult {
                        ecosystem: target.ecosystem,
                        to_name: target.to_name.to_string(),
                        endpoints,
                        new_authoritative_sites,
                        new_exact_by_site,
                        new_pending_slow_path,
                        new_inverse_exact_by_site,
                        vetoed_inverse_sites,
                        incomplete_reasons,
                    }
                }))
                .collect()
        }));

        let mut endpoints_by_target: HashMap<(UsageEcosystem, String), Vec<CodeUnit>> =
            HashMap::default();
        let mut vetoed_inverse_sites = HashSet::default();
        for result in results {
            for site_key in result.new_authoritative_sites {
                authoritative_exact_sites.insert(site_key);
            }
            for (site_key, pairs) in result.new_exact_by_site {
                exact_by_site.insert(site_key, pairs);
            }
            for (file, pending) in result.new_pending_slow_path {
                pending_slow_path.entry(file).or_default().push(pending);
            }
            for (site_key, pairs) in result.new_inverse_exact_by_site {
                inverse_exact_by_site
                    .entry(site_key)
                    .or_default()
                    .extend(pairs);
            }
            vetoed_inverse_sites.extend(result.vetoed_inverse_sites);
            for reason in result.incomplete_reasons {
                incomplete.insert(reason);
            }
            endpoints_by_target.insert((result.ecosystem, result.to_name), result.endpoints);
        }
        veto_exact_sites(&mut inverse_exact_by_site, vetoed_inverse_sites);

        // Batch every deferred slow-path site, one `resolve_definition_batch_with_source`
        // call per file instead of one per edge (see the comment above
        // `pending_slow_path`'s declaration).
        for (file, pending_sites) in &pending_slow_path {
            let Some(source) = analyzer.indexed_source(file) else {
                continue;
            };
            let mut all_requests = Vec::new();
            let mut request_counts = Vec::with_capacity(pending_sites.len());
            for pending in pending_sites {
                let before = all_requests.len();
                all_requests.extend(pending.spans.iter().map(|(start, end)| {
                    brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest {
                        file: file.clone(),
                        line: None,
                        column: None,
                        start_byte: Some(*start),
                        end_byte: Some(*end),
                    }
                }));
                request_counts.push(all_requests.len() - before);
            }
            let all_outcomes =
                brokk_bifrost_analysis::analyzer::usages::get_definition::resolve_definition_batch_with_source(
                    analyzer,
                    all_requests,
                    file.clone(),
                    source.into(),
                );
            let mut offset = 0;
            for (pending, count) in pending_sites.iter().zip(&request_counts) {
                let outcomes_slice = &all_outcomes[offset..offset + count];
                offset += count;
                let mut point_pairs = BTreeSet::new();
                for ((start, end), outcome) in pending.spans.iter().zip(outcomes_slice) {
                    if outcome.status
                        != brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Resolved
                    {
                        continue;
                    }
                    let range = Range {
                        start_byte: *start,
                        end_byte: *end,
                        start_line: pending.line,
                        end_line: pending.line,
                    };
                    let Some(source_unit) = analyzer
                        .enclosing_code_unit(file, &range)
                        .filter(|unit| unit.fq_name() == pending.from_name)
                    else {
                        continue;
                    };
                    let Some(source_index) =
                        layer_catalog.index_for_id(&source_unit.declaration_id())
                    else {
                        continue;
                    };
                    let source_id = layer_catalog.nodes[source_index].key.id.clone();
                    for target in outcome
                        .definitions
                        .iter()
                        .filter(|unit| unit.fq_name() == pending.to_name)
                        .filter_map(|unit| {
                            canonical_graph_unit_for_id(
                                &pending.endpoints_snapshot,
                                &unit.declaration_id(),
                            )
                        })
                    {
                        point_pairs.insert((source_id.clone(), target.declaration_id()));
                    }
                }
                if !point_pairs.is_empty() {
                    point_exact_by_site
                        .entry(pending.site_key.clone())
                        .or_default()
                        .extend(point_pairs);
                }
            }
        }

        for ((ecosystem, from_name, to_name), sites) in legacy_edges {
            let key = (ecosystem, to_name.clone());
            let endpoints = endpoints_by_target
                .get(&key)
                .or_else(|| endpoints_by_name.get(&key))
                .cloned()
                .unwrap_or_default();
            let unique_target = std::cell::LazyCell::new(|| unique_graph_unit(&endpoints));
            for site in sites {
                let site_key = (
                    site.path.clone(),
                    site.line,
                    from_name.clone(),
                    to_name.clone(),
                );
                // Exact targets carried by the language edge pass are
                // authoritative. Otherwise prefer the bounded inverse engine,
                // then point-definition evidence, then structural occurrence
                // evidence. Keeping these evidence classes separate prevents a
                // lower-fidelity fallback from both overriding an ambiguity and
                // poisoning a stronger unique result.
                let candidate_pairs = if authoritative_exact_sites.contains(&site_key) {
                    exact_by_site.get(&site_key)
                } else if let Some(pairs) = inverse_exact_by_site.get(&site_key) {
                    pairs
                        .iter()
                        .next()
                        .filter(|(_, target_id)| {
                            inverse_target_has_unique_callable_shape(
                                analyzer, &endpoints, target_id,
                            )
                        })
                        .map(|_| pairs)
                } else {
                    point_exact_by_site
                        .get(&site_key)
                        .or_else(|| structural_exact_by_site.get(&site_key))
                };
                let mut resolved_pairs = candidate_pairs
                    .filter(|pairs| pairs.len() == 1)
                    .into_iter()
                    .flat_map(|pairs| pairs.iter().cloned())
                    .collect::<Vec<_>>();
                let has_exact_evidence = exact_by_site.contains_key(&site_key)
                    || inverse_exact_by_site.contains_key(&site_key)
                    || point_exact_by_site.contains_key(&site_key)
                    || structural_exact_by_site.contains_key(&site_key);
                let resolve_caller = || {
                    site.spans
                        .first()
                        .and_then(|(start, end)| {
                            let file = scan_files_by_path.get(&site.path)?;
                            analyzer
                                .enclosing_code_unit(
                                    file,
                                    &Range {
                                        start_byte: *start,
                                        end_byte: *end,
                                        start_line: site.line,
                                        end_line: site.line,
                                    },
                                )
                                .filter(|unit| unit.fq_name() == from_name)
                        })
                        .or_else(|| {
                            // A merged node declares in every member's file,
                            // not only in its primary's.
                            let callers = declarations
                                .iter()
                                .map(|(unit, _)| unit)
                                .filter(|unit| {
                                    UsageEcosystem::of(language_for_target(unit)) == ecosystem
                                        && unit.fq_name() == from_name
                                        && files_by_id.get(&unit.declaration_id()).is_some_and(
                                            |files| {
                                                files
                                                    .iter()
                                                    .any(|file| rel_path_string(file) == site.path)
                                            },
                                        )
                                })
                                .cloned()
                                .collect::<Vec<_>>();
                            unique_graph_unit(&callers)
                        })
                        .and_then(|caller| {
                            layer_catalog
                                .index_for_id(&caller.declaration_id())
                                .map(|index| layer_catalog.nodes[index].primary.clone())
                        })
                };
                if non_graph_keys.contains(&key)
                    && endpoints.is_empty()
                    && !has_exact_evidence
                    && !site.exact_targets.iter().any(is_graph_declaration)
                {
                    continue;
                }
                if resolved_pairs.is_empty()
                    && logical_family_edges.contains(&(
                        ecosystem,
                        from_name.clone(),
                        to_name.clone(),
                    ))
                    && let Some(caller) = resolve_caller()
                    && frontier.contains(&caller.declaration_id())
                {
                    resolved_pairs.extend(
                        endpoints
                            .iter()
                            .map(|target| (caller.declaration_id(), target.declaration_id())),
                    );
                    incomplete.insert((
                        "logical_reference_family".to_string(),
                        format!(
                            "semantic resolution selected logical family {to_name} without one physical declaration"
                        ),
                    ));
                }
                if resolved_pairs.is_empty() && !has_exact_evidence {
                    let fallback = (|| {
                        let caller = resolve_caller()?;
                        if !frontier.contains(&caller.declaration_id()) {
                            return None;
                        }
                        let target = unique_target.as_ref()?;
                        Some((caller.declaration_id(), target.declaration_id()))
                    })();
                    resolved_pairs.extend(fallback);
                }
                if resolved_pairs.is_empty() {
                    if !endpoints.is_empty() && unique_target.is_none() {
                        incomplete.insert((
                            "ambiguous_reference_target".to_string(),
                            "one or more semantic edges could not be joined to one exact declaration; ambiguous edges were omitted".to_string(),
                        ));
                    } else {
                        incomplete.insert((
                            "exact_reference_join_incomplete".to_string(),
                            "one or more semantic edges could not be joined to one exact declaration".to_string(),
                        ));
                    }
                    continue;
                }
                for (resolved_from_id, resolved_to_id) in resolved_pairs {
                    let Some(source) = layer_catalog
                        .index_for_id(&resolved_from_id)
                        .map(|index| layer_catalog.nodes[index].primary.clone())
                    else {
                        // Authoritative pairs name graph declarations, so a
                        // join miss loses an edge. Other evidence can name
                        // declarations the graph omits by design, like fields.
                        if authoritative_exact_sites.contains(&site_key) {
                            incomplete.insert((
                                "exact_reference_join_incomplete".to_string(),
                                format!(
                                    "resolved source {from_name} could not be joined to a graph node"
                                ),
                            ));
                        }
                        continue;
                    };
                    let Some(target_node) = graph_node_for_id(&endpoints, &resolved_to_id) else {
                        if authoritative_exact_sites.contains(&site_key) {
                            incomplete.insert((
                                "exact_reference_join_incomplete".to_string(),
                                format!(
                                    "resolved target {to_name} could not be joined to a graph node"
                                ),
                            ));
                        }
                        continue;
                    };
                    let target = target_node.primary;
                    let from_id = source.declaration_id();
                    let to_id = target.declaration_id();
                    if !frontier.contains(&from_id) || from_id == to_id {
                        continue;
                    }
                    if visited.insert(to_id.clone()) {
                        next.insert(to_id.clone());
                        files_by_id
                            .entry(to_id.clone())
                            .or_default()
                            .extend(target_node.declaration_files);
                        merged_members.extend(
                            target_node
                                .declaration_ids
                                .into_iter()
                                .filter(|id| *id != to_id)
                                .map(|id| (id, to_id.clone())),
                        );
                        let range = analyzer
                            .ranges(&target)
                            .into_iter()
                            .min_by_key(|range| (range.start_line, range.start_byte));
                        declarations.push((target.clone(), range));
                    }
                    let proven = !logical_family_edges.contains(&(
                        ecosystem,
                        from_name.clone(),
                        to_name.clone(),
                    ));
                    let edge = edge_sites
                        .entry((from_id, to_id))
                        .or_insert_with(|| (source, target, Vec::new(), UsageProof::Proven));
                    if !proven {
                        edge.3 = UsageProof::Unproven;
                    }
                    edge.2.push(UsageGraphCallSite {
                        path: site.path.clone(),
                        line: site.line,
                    });
                }
            }
        }
        for (key, count) in legacy_truncated {
            let endpoints = endpoints_by_name
                .get(&key)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if let Some(target) = unique_graph_unit(endpoints) {
                record_truncation(target, count);
            } else {
                incomplete.insert((
                    "callsites_truncated".to_string(),
                    format!(
                        "call sites were truncated for target {}, which was not one exact declaration",
                        key.1
                    ),
                ));
            }
        }
        frontier = next;
    }

    if cancellation.is_cancelled() {
        return cancelled();
    }
    if analyzer.project().analysis_generation() != generation {
        return unavailable_usage_graph_result(
            analyzer,
            &path_diagnostics,
            "stale_generation",
            "workspace changed during usage graph construction".into(),
        );
    }
    let withheld = native_projections
        .iter()
        .flat_map(|projection| {
            projection.withheld_references.iter().filter(|reference| {
                projection.admitted_callers().contains(&reference.site.file)
                    && test_files.as_ref().is_none_or(|filter| {
                        match filter.excludes(&reference.site.file) {
                            Ok(true) => false,
                            Ok(false) => true,
                            Err(reason) => {
                                analyzer.record_query_incomplete(reason.clone());
                                classification_failures
                                    .lock()
                                    .unwrap()
                                    .push((rel_path_string(&reference.site.file), reason));
                                false
                            }
                        }
                    })
            })
        })
        .chain(legacy_withheld.iter())
        .collect::<Vec<_>>();
    let dispatch_endpoint_ids = native_projections
        .iter()
        .flat_map(|projection| &projection.nodes)
        .flat_map(|node| {
            node.implements.iter().chain(
                node.implicit_callers
                    .as_ref()
                    .and_then(|flag| flag.self_type_id.as_ref()),
            )
        })
        .collect::<HashSet<_>>();
    declarations.extend(
        native_projections
            .iter()
            .flat_map(|projection| &projection.nodes)
            .filter(|node| dispatch_endpoint_ids.contains(&node.key.id))
            .map(|node| (node.primary.clone(), node.primary_range)),
    );
    // Caller exclusion does not exclude endpoints of rendered edges. Keep
    // referenced declarations as target-only nodes even when their files skip.
    let referenced_targets = edge_sites
        .values()
        .map(|(_, target, _, _)| target)
        .collect::<HashSet<_>>();
    declarations.retain(|(unit, _)| {
        !skipped_callers.contains_key(unit.source()) || referenced_targets.contains(unit)
    });
    // A withheld target remains an endpoint even when its file is not an
    // admitted caller file. Consumers must be able to follow every `to_id`.
    for reference in &withheld {
        if let WithheldCallee::Declaration(target) = &reference.callee
            && is_graph_declaration(target)
        {
            declarations.push((target.clone(), primary_range(analyzer, target)));
        }
    }
    // A capped header prototype can displace a selected definition as the
    // catalog primary, invalidating edges already keyed by the definition.
    // Ask the catalog itself to group just the affected names. Preserve any
    // existing representative and add only genuinely missing endpoints.
    if !capped_targets.is_empty() {
        let names = capped_targets
            .iter()
            .map(CodeUnit::fq_name_str)
            .collect::<HashSet<_>>();
        let mut present = HashSet::default();
        let mut candidates = Vec::new();
        for (unit, _) in &declarations {
            if names.contains(unit.fq_name_str()) {
                present.insert(unit.declaration_id());
                candidates.push((unit.clone(), None));
            }
        }
        candidates.extend(
            capped_targets
                .into_iter()
                .filter(keep_endpoint)
                .map(|unit| (unit, None)),
        );
        let Some(groups) =
            WorkspaceUsageCatalog::from_declarations(candidates, Default::default(), cancellation)
        else {
            return cancelled();
        };
        for group in groups.nodes {
            let Some(count) = group
                .declaration_ids
                .iter()
                .filter_map(|id| truncated_by_id.remove(id))
                .max()
            else {
                continue;
            };
            if let Some(id) = group
                .declaration_ids
                .iter()
                .find(|id| present.contains(*id))
            {
                truncated_by_id.insert(id.clone(), count);
            } else {
                truncated_by_id.insert(group.key.id, count);
                let range = primary_range(analyzer, &group.primary);
                declarations.push((group.primary, range));
            }
        }
    }
    let Some(catalog) = WorkspaceUsageCatalog::from_declarations(
        declarations,
        root_catalog.completeness.clone(),
        cancellation,
    ) else {
        return cancelled();
    };
    let public_withheld = render_usage_graph_withheld_references(&catalog, withheld);
    for (path, reason) in classification_failures.into_inner().unwrap() {
        incomplete.insert((reason.label().to_string(), format!("{path}: {reason:?}")));
    }
    let mut result = finalize_usage_graph_result(
        analyzer,
        &path_diagnostics,
        catalog,
        edge_sites,
        truncated_by_id,
        incomplete,
        &refused_ecosystems,
    );
    result.scope_obligations = native_projections
        .iter()
        .flat_map(|projection| projection.scope_obligations.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|obligation| UsageGraphScopeObligation {
            code: obligation.code,
            message: obligation.message,
        })
        .collect();
    result
        .incomplete_reasons
        .extend(missing_relative_imports.into_iter().map(|(path, gap)| {
            let (code, status) = match gap.kind {
                brokk_bifrost_core::analyzer::usages::inverted_edges::RelativeImportGapKind::Absent => ("unresolved_relative_import", "is absent"),
                brokk_bifrost_core::analyzer::usages::inverted_edges::RelativeImportGapKind::OutsideWorkspace => ("relative_import_outside_workspace", "leaves the workspace"),
            };
            UsageGraphIncompleteReason {
                refused_ecosystem: None,
                discovery_error: None,
                code: code.into(),
                message: format!("{path}: relative import target {:?} {status}", gap.target),
                path: Some(path),
                module_path: None,
            }
        }));
    if let Some(inventory) = &source_inventory
        && let brokk_bifrost_analysis::analyzer::i_analyzer::SourceInventoryCompletion::Uncertain(
            reason,
        ) = &inventory.completion
    {
        result.incomplete_reasons.push(UsageGraphIncompleteReason {
            refused_ecosystem: None,
            discovery_error: None,
            code: "source_inventory_incomplete".into(),
            message: format!("{reason:?}"),
            path: None,
            module_path: None,
        });
    } else if let Some(mut reasons) = pass_inventory_incomplete {
        reasons.sort();
        reasons.dedup();
        result.incomplete_reasons.push(UsageGraphIncompleteReason {
            refused_ecosystem: None,
            discovery_error: None,
            code: "source_inventory_incomplete".into(),
            message: format!("{reasons:?}"),
            path: None,
            module_path: None,
        });
    }
    result.complete = result.incomplete_reasons.is_empty();

    result.withheld_references = public_withheld;
    result.withheld_references_complete = legacy_withheld_complete
        && unavailable_passes.is_empty()
        && native_projections
            .iter()
            .all(|projection| projection.unresolved_names.is_some());
    let implicit = native_projections
        .iter()
        .flat_map(|projection| &projection.nodes)
        .filter_map(|node| {
            node.implicit_callers
                .as_ref()
                .map(|flag| (node.key.id.clone(), flag.clone()))
        })
        .collect::<HashMap<_, _>>();
    let implemented_members = native_projections
        .iter()
        .flat_map(|projection| &projection.nodes)
        .filter_map(|node| {
            node.implements
                .as_ref()
                .map(|member| (node.key.id.clone(), member.clone()))
        })
        .collect::<HashMap<_, _>>();
    let node_ids = result
        .nodes
        .iter()
        .map(|node| node.id.clone())
        .collect::<HashSet<_>>();
    for node in &mut result.nodes {
        node.implements = implemented_members.get(&node.id).cloned();
        assert!(
            node.implements
                .as_ref()
                .is_none_or(|member| node_ids.contains(member)),
            "implemented trait member is explicitly retained as a graph node"
        );
        node.implicit_callers = implicit.get(&node.id).cloned().map(|mut flag| {
            flag.self_type_id = flag.self_type_id.filter(|id| node_ids.contains(id));
            flag
        });
    }
    record_graph_domain_failures(&mut result, domain_discovery_failures);
    record_graph_build_selection_unavailable(&mut result, build_selection_unavailable);
    if !record_graph_skipped_callers(&mut result, skipped_callers, cancellation) {
        return cancelled();
    }
    if let Some(error) = analyzer_query.store_error() {
        return unavailable_usage_graph_result(
            analyzer,
            &path_diagnostics,
            "query_failed",
            error.to_string(),
        );
    }
    if cancellation.is_cancelled() {
        return cancelled();
    }
    if analyzer.project().analysis_generation() != generation {
        return unavailable_usage_graph_result(
            analyzer,
            &path_diagnostics,
            "stale_generation",
            "workspace changed while finalizing usage graph".into(),
        );
    }
    debug_assert_unique_usage_graph_file_notes(&result);
    result
}

fn record_graph_domain_failures(
    result: &mut UsageGraphResult,
    failures: impl IntoIterator<Item = brokk_bifrost_store::analyzer::store::resolution_operation::graph_stage::GraphDomainDiscoveryFailure>,
) {
    for failure in failures {
        let message = format!(
            "Go discovery failed for domain {:?} (GOWORK {:?}): {}",
            failure.domain_dir, failure.gowork_path, failure.discovery_error
        );
        if !result
            .incomplete_reasons
            .iter()
            .any(|reason| reason.code == "domain_discovery_failed" && reason.message == message)
        {
            result.incomplete_reasons.push(UsageGraphIncompleteReason {
                refused_ecosystem: None,
                code: "domain_discovery_failed".into(),
                message,
                discovery_error: Some(failure.discovery_error),
                path: None,
                module_path: None,
            });
        }
    }
}

fn record_graph_build_selection_unavailable(
    result: &mut UsageGraphResult,
    reason: Option<
        brokk_bifrost_store::analyzer::store::resolution_operation::graph_stage::GraphBuildSelectionUnavailable,
    >,
) {
    if let Some(reason) = reason {
        result.incomplete_reasons.push(UsageGraphIncompleteReason {
            refused_ecosystem: None,
            code: "build_selection_unavailable".into(),
            message: "Go build selection is unavailable; build directives could not be evaluated"
                .into(),
            discovery_error: Some(reason.discovery_error),
            path: None,
            module_path: None,
        });
    }
}

fn record_graph_skipped_callers(
    result: &mut UsageGraphResult,
    skipped_callers: brokk_bifrost_store::analyzer::store::resolution_operation::graph_stage::GraphSkippedCallers,
    cancellation: &CancellationToken,
) -> bool {
    let mut missing_modules = HashSet::default();
    for (file, reason) in skipped_callers {
        if cancellation.is_cancelled() {
            return false;
        }
        let path = rel_path_string(&file);
        match &reason {
            GraphFileSkipReason::ExcludedBuildSelection => {}
            GraphFileSkipReason::OutsideSelectedModules { module_path } => {
                if missing_modules.insert(module_path.clone()) {
                    result.incomplete_reasons.push(UsageGraphIncompleteReason {
                        refused_ecosystem: None,
                        discovery_error: None,
                        code: "outside_selected_modules".into(),
                        message: "module has no packages in the selected tool context (#5664)"
                            .into(),
                        path: None,
                        module_path: Some(module_path.clone()),
                    });
                }
            }
            GraphFileSkipReason::DomainDiscoveryFailed {
                domain_dir,
                gowork_path,
                message,
            } => {
                record_graph_domain_failures(
                result,
                [brokk_bifrost_store::analyzer::store::resolution_operation::graph_stage::GraphDomainDiscoveryFailure {
                    domain_dir: domain_dir.clone(),
                    gowork_path: gowork_path.clone(),
                    discovery_error: message.clone(),
                }],
            );
            }
            GraphFileSkipReason::Unplaced => {
                result.incomplete_reasons.push(UsageGraphIncompleteReason {
                    refused_ecosystem: None,
                    discovery_error: None,
                    code: "unplaced_graph_caller".into(),
                    message: "requested file has no selected graph placement".into(),
                    path: Some(path.clone()),
                    module_path: None,
                });
            }
        }
        result.file_notes.push(UsageGraphFileNote { path, reason });
    }
    result.complete = result.incomplete_reasons.is_empty();
    true
}

fn debug_assert_unique_usage_graph_file_notes(result: &UsageGraphResult) {
    if cfg!(debug_assertions) {
        let mut seen = HashSet::default();
        let duplicates: Vec<_> = result
            .file_notes
            .iter()
            .filter(|note| !seen.insert(&note.path))
            .collect();
        debug_assert!(
            duplicates.is_empty(),
            "duplicate usage graph file notes: {duplicates:?}"
        );
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct UsageGraphPathDiagnostics {
    unmatched_paths: Vec<String>,
    invalid_paths: Vec<String>,
}

fn push_unmatched_paths_reason(
    incomplete_reasons: &mut Vec<UsageGraphIncompleteReason>,
    selectors: &[String],
    prefix: &str,
) {
    if selectors.is_empty() {
        return;
    }
    let (listed, omitted) = bounded_scope_paths(selectors.iter().map(String::as_str));
    let more = omitted
        .map(|count| format!(" (+{count} more)"))
        .unwrap_or_default();
    incomplete_reasons.push(UsageGraphIncompleteReason {
        refused_ecosystem: None,
        discovery_error: None,
        path: None,
        module_path: None,
        code: "unmatched_paths".to_string(),
        message: format!("{prefix}: {}{more}", listed.join(", ")),
    });
}

fn unavailable_usage_graph_result(
    analyzer: &dyn IAnalyzer,
    path_diagnostics: &UsageGraphPathDiagnostics,
    reason_kind: &str,
    reason: String,
) -> UsageGraphResult {
    let catalog = WorkspaceUsageCatalog::from_declarations(
        Vec::new(),
        brokk_bifrost_analysis::analyzer::i_analyzer::DeclarationInventoryCompleteness::default(),
        &CancellationToken::default(),
    )
    .expect("uncancelled empty graph catalog construction");
    finalize_usage_graph_result(
        analyzer,
        path_diagnostics,
        catalog,
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeSet::from([(reason_kind.to_string(), reason)]),
        &BTreeMap::new(),
    )
}

fn finalize_usage_graph_result(
    analyzer: &dyn IAnalyzer,
    path_diagnostics: &UsageGraphPathDiagnostics,
    catalog: WorkspaceUsageCatalog,
    edge_sites: UsageGraphEdgeSites,
    mut truncated_by_id: BTreeMap<DeclarationId, usize>,
    mut incomplete: BTreeSet<(String, String)>,
    refused_ecosystems: &BTreeMap<(String, String), &'static str>,
) -> UsageGraphResult {
    let mut nodes: Vec<UsageGraphNode> = catalog
        .nodes
        .iter()
        .map(|node| UsageGraphNode {
            id: node.key.id.clone(),
            fqn: node.key.fqn.clone(),
            language: node.language_label().to_string(),
            path: rel_path_string(node.primary.source()),
            start_line: node
                .primary_range
                .map(|range| range.start_line)
                .unwrap_or(0),
            kind: code_unit_kind_name(node.primary.kind()).to_string(),
            signature: node.primary.signature().map(str::to_string),
            implements: node.implements.clone(),
            implicit_callers: node.implicit_callers.clone(),
        })
        .collect();
    let mut truncated_symbols: Vec<UsageGraphTruncatedSymbol> = Vec::new();

    // Deterministic output order, independent of ecosystem enum order: nodes and
    // the truncated list by (language, fqn), edges by (language, from, to).
    nodes.sort_by(|left, right| {
        left.language
            .cmp(&right.language)
            .then_with(|| left.fqn.cmp(&right.fqn))
            .then_with(|| left.id.cmp(&right.id))
    });
    let max_callsites = brokk_bifrost_analysis::analyzer::usages::inverted_edges::MAX_CALLSITES;
    let mut inbound_sites: HashMap<DeclarationId, HashSet<(String, usize)>> = HashMap::default();
    for ((_, to_id), (_, _, sites, _)) in &edge_sites {
        inbound_sites
            .entry(to_id.clone())
            .or_default()
            .extend(sites.iter().map(|site| (site.path.clone(), site.line)));
    }
    for (id, sites) in &inbound_sites {
        if sites.len() > max_callsites {
            truncated_by_id
                .entry(id.clone())
                .and_modify(|current| *current = (*current).max(sites.len()))
                .or_insert(sites.len());
        }
    }
    // Several declaration IDs can resolve to one public node. Use its
    // catalog index for both the reported count and inbound edge suppression.
    let mut truncated_by_node: HashMap<usize, usize> = HashMap::default();
    for (id, total_callsites) in truncated_by_id {
        // An excluded endpoint can still be absent. Keep the gap explicit.
        let Some(index) = catalog.index_for_id(&id) else {
            incomplete.insert((
                "callsites_truncated".to_string(),
                format!("call sites were truncated for {id:?}, which is not a usage-graph node"),
            ));
            continue;
        };
        truncated_by_node
            .entry(index)
            .and_modify(|current| *current = (*current).max(total_callsites))
            .or_insert(total_callsites);
    }
    for (&index, &total_callsites) in &truncated_by_node {
        let node = &catalog.nodes[index];
        truncated_symbols.push(UsageGraphTruncatedSymbol {
            node_id: node.key.id.clone(),
            fqn: node.key.fqn.clone(),
            language: node.language_label().to_string(),
            total_callsites,
            limit: max_callsites,
        });
    }
    truncated_symbols.sort_by(|left, right| {
        left.language
            .cmp(&right.language)
            .then_with(|| left.fqn.cmp(&right.fqn))
            .then_with(|| left.node_id.cmp(&right.node_id))
    });

    let mut edges = Vec::new();
    for ((from_id, to_id), (from, to, mut sites, proof)) in edge_sites {
        if !truncated_by_node.is_empty()
            && catalog
                .index_for_id(&to_id)
                .is_some_and(|index| truncated_by_node.contains_key(&index))
        {
            continue;
        }
        sites.sort();
        sites.dedup();
        edges.push(UsageGraphEdge {
            proven: proof == UsageProof::Proven,
            from_id,
            to_id,
            from: from.fq_name(),
            to: to.fq_name(),
            language: UsageEcosystem::of(language_for_target(&to))
                .as_str()
                .to_string(),
            weight: sites.len(),
            sites,
        });
    }
    edges.sort_by(|left, right| {
        left.language
            .cmp(&right.language)
            .then_with(|| left.from.cmp(&right.from))
            .then_with(|| left.to.cmp(&right.to))
            .then_with(|| left.from_id.cmp(&right.from_id))
            .then_with(|| left.to_id.cmp(&right.to_id))
    });

    let mut incomplete_reasons = incomplete
        .into_iter()
        .map(|(code, message)| UsageGraphIncompleteReason {
            discovery_error: None,
            refused_ecosystem: refused_ecosystems
                .get(&(code.clone(), message.clone()))
                .map(|ecosystem| ecosystem.to_string()),
            code,
            message,
            path: None,
            module_path: None,
        })
        .collect::<Vec<_>>();
    if !truncated_symbols.is_empty() {
        incomplete_reasons.push(UsageGraphIncompleteReason {
            refused_ecosystem: None,
            discovery_error: None,
            path: None,
            module_path: None,
            code: "callsites_truncated".to_string(),
            message: "one or more symbols exceeded the call-site enumeration limit".to_string(),
        });
    }
    // Roots come from `paths`, so a selector that names nothing in the
    // workspace, or is blank or invalid, silently removes part or all of the
    // graph the caller asked for (#3092, #6492). An explicit empty list names
    // no selector at all: it asks for zero roots, and the empty graph is the
    // exact answer, so it adds no reason. `analyze_diff` relies on this when a
    // diff changes no files.
    push_unmatched_paths_reason(
        &mut incomplete_reasons,
        &path_diagnostics.unmatched_paths,
        "these `paths` selectors name no workspace file or directory, so they contributed no graph roots",
    );
    push_unmatched_paths_reason(
        &mut incomplete_reasons,
        &path_diagnostics.invalid_paths,
        "these `paths` selectors are blank or invalid, so they contributed no graph roots",
    );
    let csharp_compilations = match usage_graph_csharp_compilations(analyzer) {
        Some(configurations) => configurations,
        None => {
            incomplete_reasons.push(UsageGraphIncompleteReason {
                refused_ecosystem: None,
                discovery_error: None,
                path: None,
                module_path: None,
                code: "csharp_selected_configuration_unavailable".to_string(),
                message: "the selected C# compilation configurations were unavailable".to_string(),
            });
            Vec::new()
        }
    };
    let result = UsageGraphResult {
        scope_obligations: Vec::new(),
        withheld_references: Vec::new(),
        withheld_references_complete: incomplete_reasons.is_empty(),
        complete: incomplete_reasons.is_empty(),
        session_subset: session_subset(analyzer),
        nodes,
        edges,
        truncated_symbols,
        incomplete_reasons,
        file_notes: Vec::new(),
        build_configurations: usage_graph_build_configurations(analyzer),
        csharp_compilations,
    };
    debug_assert_unique_usage_graph_file_notes(&result);
    result
}

/// Cancellation-polled twin of the incumbent result finalizer.
///
/// The production legacy operation remains byte-for-byte on its established
/// vector/sort path above. The selected comparison path uses ordered insertion
/// instead, which provides a deterministic poll between every node, site, and
/// edge without publishing a partially sorted public result.
#[cfg(any(test, feature = "test-support"))]
fn finalize_selected_usage_graph_result(
    catalog: WorkspaceUsageCatalog,
    edge_sites: UsageGraphEdgeSites,
    mut truncated_by_id: BTreeMap<DeclarationId, usize>,
    incomplete: BTreeSet<(String, String)>,
    cancellation: &CancellationToken,
) -> Option<UsageGraphResult> {
    let mut nodes_by_order = BTreeMap::new();
    for node in &catalog.nodes {
        if cancellation.is_cancelled() {
            return None;
        }
        let node = UsageGraphNode {
            id: node.key.id.clone(),
            fqn: node.key.fqn.clone(),
            language: node.language_label().to_string(),
            path: rel_path_string(node.primary.source()),
            start_line: node
                .primary_range
                .map(|range| range.start_line)
                .unwrap_or(0),
            kind: code_unit_kind_name(node.primary.kind()).to_string(),
            signature: node.primary.signature().map(str::to_string),
            implements: node.implements.clone(),
            implicit_callers: node.implicit_callers.clone(),
        };
        let previous = nodes_by_order.insert(
            (node.language.clone(), node.fqn.clone(), node.id.clone()),
            node,
        );
        assert!(previous.is_none(), "usage graph node ordering key is exact");
    }
    let mut nodes = Vec::with_capacity(nodes_by_order.len());
    for node in nodes_by_order.into_values() {
        if cancellation.is_cancelled() {
            return None;
        }
        nodes.push(node);
    }

    let max_callsites = brokk_bifrost_analysis::analyzer::usages::inverted_edges::MAX_CALLSITES;
    let mut inbound_sites: HashMap<DeclarationId, HashSet<(String, usize)>> = HashMap::default();
    for ((_, to_id), (_, _, sites, _)) in &edge_sites {
        if cancellation.is_cancelled() {
            return None;
        }
        let target_sites = inbound_sites.entry(to_id.clone()).or_default();
        for site in sites {
            if cancellation.is_cancelled() {
                return None;
            }
            target_sites.insert((site.path.clone(), site.line));
        }
    }
    for (id, sites) in &inbound_sites {
        if cancellation.is_cancelled() {
            return None;
        }
        if sites.len() > max_callsites {
            truncated_by_id
                .entry(id.clone())
                .and_modify(|current| *current = (*current).max(sites.len()))
                .or_insert(sites.len());
        }
    }
    let mut truncated_ids = HashSet::default();
    for id in truncated_by_id.keys() {
        if cancellation.is_cancelled() {
            return None;
        }
        truncated_ids.insert(id.clone());
    }
    let mut truncated_by_order = BTreeMap::new();
    for (id, total_callsites) in &truncated_by_id {
        if cancellation.is_cancelled() {
            return None;
        }
        let index = catalog
            .index_for_id(id)
            .expect("every exact edge endpoint is cataloged");
        let node = &catalog.nodes[index];
        let symbol = UsageGraphTruncatedSymbol {
            node_id: id.clone(),
            fqn: node.key.fqn.clone(),
            language: node.language_label().to_string(),
            total_callsites: *total_callsites,
            limit: max_callsites,
        };
        let previous = truncated_by_order.insert(
            (
                symbol.language.clone(),
                symbol.fqn.clone(),
                symbol.node_id.clone(),
            ),
            symbol,
        );
        assert!(
            previous.is_none(),
            "usage graph truncation ordering key is exact"
        );
    }
    let mut truncated_symbols = Vec::with_capacity(truncated_by_order.len());
    for symbol in truncated_by_order.into_values() {
        if cancellation.is_cancelled() {
            return None;
        }
        truncated_symbols.push(symbol);
    }

    let mut edges_by_order = BTreeMap::new();
    for ((from_id, to_id), (from, to, sites, proof)) in edge_sites {
        if cancellation.is_cancelled() {
            return None;
        }
        if truncated_ids.contains(&to_id) {
            continue;
        }
        let mut canonical_sites = BTreeSet::new();
        for site in sites {
            if cancellation.is_cancelled() {
                return None;
            }
            canonical_sites.insert(site);
        }
        let mut sites = Vec::with_capacity(canonical_sites.len());
        for site in canonical_sites {
            if cancellation.is_cancelled() {
                return None;
            }
            sites.push(site);
        }
        let edge = UsageGraphEdge {
            proven: proof == UsageProof::Proven,
            from_id,
            to_id,
            from: from.fq_name(),
            to: to.fq_name(),
            language: UsageEcosystem::of(language_for_target(&to))
                .as_str()
                .to_string(),
            weight: sites.len(),
            sites,
        };
        let previous = edges_by_order.insert(
            (
                edge.language.clone(),
                edge.from.clone(),
                edge.to.clone(),
                edge.from_id.clone(),
                edge.to_id.clone(),
            ),
            edge,
        );
        assert!(previous.is_none(), "usage graph edge ordering key is exact");
    }
    let mut edges = Vec::with_capacity(edges_by_order.len());
    for edge in edges_by_order.into_values() {
        if cancellation.is_cancelled() {
            return None;
        }
        edges.push(edge);
    }

    let mut incomplete_reasons =
        Vec::with_capacity(incomplete.len() + usize::from(!truncated_symbols.is_empty()));
    for (code, message) in incomplete {
        if cancellation.is_cancelled() {
            return None;
        }
        incomplete_reasons.push(UsageGraphIncompleteReason {
            refused_ecosystem: None,
            discovery_error: None,
            code,
            message,
            path: None,
            module_path: None,
        });
    }
    if !truncated_symbols.is_empty() {
        incomplete_reasons.push(UsageGraphIncompleteReason {
            refused_ecosystem: None,
            discovery_error: None,
            path: None,
            module_path: None,
            code: "callsites_truncated".to_string(),
            message: "one or more symbols exceeded the call-site enumeration limit".to_string(),
        });
    }
    if cancellation.is_cancelled() {
        return None;
    }
    Some(UsageGraphResult {
        scope_obligations: Vec::new(),
        withheld_references: Vec::new(),
        withheld_references_complete: incomplete_reasons.is_empty(),
        session_subset: None,
        complete: incomplete_reasons.is_empty(),
        nodes,
        edges,
        truncated_symbols,
        incomplete_reasons,
        file_notes: Vec::new(),
        build_configurations: Vec::new(),
        csharp_compilations: Vec::new(),
    })
}

fn ecosystem_languages(ecosystem: UsageEcosystem) -> &'static [Language] {
    match ecosystem {
        UsageEcosystem::JavaScriptTypeScript => &[Language::JavaScript, Language::TypeScript],
        UsageEcosystem::Python => &[Language::Python],
        UsageEcosystem::Go => &[Language::Go],
        UsageEcosystem::Rust => &[Language::Rust],
        UsageEcosystem::Jvm => &[Language::Java, Language::Scala, Language::Kotlin],
        UsageEcosystem::CSharp => &[Language::CSharp],
        UsageEcosystem::Cpp => &[Language::Cpp],
        UsageEcosystem::Php => &[Language::Php],
        UsageEcosystem::Ruby => &[Language::Ruby],
        UsageEcosystem::Unknown => &[],
    }
}

/// Fold reference rows into exact-site evidence for the usage-graph join.
/// A proven row names its target. An unproven row is only a candidate, so it
/// never names a target: its site is returned as vetoed instead.
fn exact_sites_from_reference_rows(
    rows: Vec<brokk_bifrost_analysis::analyzer::structural::reference_edges::ReferenceEdgeRow>,
    authoritative_sites: &HashSet<UsageGraphSiteKey>,
) -> (UsageGraphExactSites, HashSet<UsageGraphSiteKey>) {
    let mut sites = UsageGraphExactSites::default();
    let mut vetoed = HashSet::default();
    for row in rows {
        let Some(source) = row.site.enclosing.as_ref() else {
            continue;
        };
        let site_key = (
            rel_path_string(&row.site.file),
            row.site.range.start_line,
            source.fq_name(),
            row.target.fq_name(),
        );
        if authoritative_sites.contains(&site_key) {
            continue;
        }
        if row.proof == UsageProof::Proven {
            sites
                .entry(site_key)
                .or_default()
                .insert((source.declaration_id(), row.target_id()));
        } else {
            vetoed.insert(site_key);
        }
    }
    (sites, vetoed)
}

/// Leave each vetoed site with an entry but no pair. The final join then
/// selects no target there, and the entry still blocks the weaker evidence
/// tiers and the unique-endpoint fallback.
fn veto_exact_sites(
    sites: &mut UsageGraphExactSites,
    vetoed: impl IntoIterator<Item = UsageGraphSiteKey>,
) {
    for site_key in vetoed {
        sites.insert(site_key, BTreeSet::new());
    }
}

/// Only a nonempty lookup consisting entirely of excluded declarations
/// proves the target is outside the graph. A miss still needs attribution.
fn graph_target_candidates(units: impl Iterator<Item = CodeUnit>) -> Option<Vec<CodeUnit>> {
    let mut found = false;
    let mut candidates = Vec::new();
    for unit in units {
        found = true;
        if is_graph_declaration(&unit) {
            candidates.push(unit);
        }
    }
    (!found || !candidates.is_empty()).then_some(candidates)
}

fn unique_graph_unit(units: &[CodeUnit]) -> Option<CodeUnit> {
    let catalog = WorkspaceUsageCatalog::from_declarations(
        units.iter().cloned().map(|unit| (unit, None)).collect(),
        brokk_bifrost_analysis::analyzer::i_analyzer::DeclarationInventoryCompleteness::default(),
        &CancellationToken::default(),
    )?;
    (catalog.nodes.len() == 1).then(|| catalog.nodes[0].primary.clone())
}

fn canonical_graph_unit_for_id(units: &[CodeUnit], id: &DeclarationId) -> Option<CodeUnit> {
    graph_node_for_id(units, id).map(|node| node.primary)
}

/// The graph node among `units` that the declaration `id` belongs to.
fn graph_node_for_id(units: &[CodeUnit], id: &DeclarationId) -> Option<WorkspaceUsageNode> {
    let mut catalog = WorkspaceUsageCatalog::from_declarations(
        units.iter().cloned().map(|unit| (unit, None)).collect(),
        brokk_bifrost_analysis::analyzer::i_analyzer::DeclarationInventoryCompleteness::default(),
        &CancellationToken::default(),
    )?;
    let index = catalog.index_for_id(id)?;
    Some(catalog.nodes.swap_remove(index))
}

fn inverse_target_has_unique_callable_shape(
    analyzer: &dyn IAnalyzer,
    units: &[CodeUnit],
    target_id: &DeclarationId,
) -> bool {
    let catalog = WorkspaceUsageCatalog::from_declarations(
        units.iter().cloned().map(|unit| (unit, None)).collect(),
        brokk_bifrost_analysis::analyzer::i_analyzer::DeclarationInventoryCompleteness::default(),
        &CancellationToken::default(),
    );
    let Some(catalog) = catalog else {
        return false;
    };
    if catalog.nodes.len() == 1 {
        return true;
    }
    let Some(target_index) = catalog.index_for_id(target_id) else {
        return false;
    };
    let target_arities = analyzer
        .signature_metadata(&catalog.nodes[target_index].primary)
        .into_iter()
        .filter_map(|metadata| metadata.callable_arity())
        .collect::<Vec<_>>();
    !target_arities.is_empty()
        && catalog
            .nodes
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != target_index)
            .all(|(_, node)| {
                analyzer
                    .signature_metadata(&node.primary)
                    .into_iter()
                    .filter_map(|metadata| metadata.callable_arity())
                    .all(|other| {
                        target_arities
                            .iter()
                            .all(|target| !callable_arities_overlap(*target, other))
                    })
            })
}

fn callable_arities_overlap(
    left: brokk_bifrost_core::analyzer::model::CallableArity,
    right: brokk_bifrost_core::analyzer::model::CallableArity,
) -> bool {
    let lower = left.required().max(right.required());
    let left_upper = if left.is_repeated() {
        usize::MAX
    } else {
        left.total()
    };
    let right_upper = if right.is_repeated() {
        usize::MAX
    } else {
        right.total()
    };
    lower <= left_upper.min(right_upper)
}

#[derive(Debug, Clone)]
pub(crate) struct FilteredUsageHits {
    hits: Vec<UsageHitRow>,
    /// Same-owner usage sites (self/this receiver, own-type static) deduped like
    /// `hits` but excluded from the external usage surface. Counted always;
    /// listed only when the caller passes `include_same_owner`.
    same_owner: Vec<UsageHitRow>,
    /// Import, re-export and declared-contract sites: not external usages, but
    /// references an editor lists. Kept for consumers that list every
    /// reference; the scan tools do not show them.
    editor_only: Vec<UsageHitRow>,
    definition_sites_excluded: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct UsageHitRow {
    pub(crate) path: String,
    pub(crate) line: usize,
    pub(crate) column: Option<usize>,
    pub(crate) end_line: Option<usize>,
    pub(crate) end_column: Option<usize>,
    pub(crate) start_offset: usize,
    pub(crate) end_offset: usize,
    pub(crate) enclosing: String,
    pub(crate) kind: UsageHitKind,
    pub(crate) reason_kind: Option<String>,
    pub(crate) snippet: String,
    pub(crate) confidence: f64,
    /// What the analyzer proved about the kind of reference this site is
    /// (a call, a field read, a type reference, ...); facets it did not decide
    /// stay undecided.
    pub(crate) reference_kind: brokk_bifrost_core::analyzer::usages::model::ReferenceFacets,
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedUsageDefinition {
    fq_name: String,
    path: String,
    line: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct SummaryFileCount {
    path: String,
    hits: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct SymbolUsageRenderState {
    symbol: String,
    fq_name: Option<String>,
    definition_path: Option<String>,
    definition_line: Option<usize>,
    total_hits: usize,
    unproven_hits: usize,
    same_owner_sites: usize,
    same_owner_rows: Vec<UsageHitRow>,
    /// See [`FilteredUsageHits::editor_only`]; proven sites, and unproven
    /// sites of every kind the scan tools do not list (editor-only and
    /// same-owner).
    editor_only_rows: Vec<UsageHitRow>,
    editor_only_unproven_rows: Vec<UsageHitRow>,
    /// Unproven sites the finder counted but did not retain: its per-symbol
    /// cap keeps a sample and reports the true total.
    unproven_unlisted: usize,
    include_same_owner: bool,
    candidate_files_truncated: bool,
    definition_sites_excluded: usize,
    hits: Vec<UsageHitRow>,
    unproven_rows: Vec<UsageHitRow>,
    summary_files: Vec<SummaryFileCount>,
    top_enclosing: Vec<UsageEnclosingCount>,
    base_note: Option<String>,
    advisory_notes: Vec<String>,
    reference_only_absence_note: Option<String>,
    rendering: UsageRendering,
    file_limit: Option<usize>,
    top_enclosing_limit: usize,
}

impl SymbolUsageRenderState {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        symbol: String,
        resolved_definition: Option<ResolvedUsageDefinition>,
        candidate_files_truncated: bool,
        definition_sites_excluded: usize,
        hits: Vec<UsageHitRow>,
        unproven_hits: usize,
        unproven_rows: Vec<UsageHitRow>,
        base_note: Option<String>,
        reference_only_absence_note: Option<String>,
        same_owner_rows: Vec<UsageHitRow>,
        include_same_owner: bool,
    ) -> Self {
        let total_hits = hits.len();
        let same_owner_sites = same_owner_rows.len();
        let rendering = if total_hits <= 10 {
            UsageRendering::Full
        } else if total_hits <= 100 {
            UsageRendering::Lines
        } else {
            UsageRendering::Summary
        };
        let mut file_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut enclosing_counts: BTreeMap<String, usize> = BTreeMap::new();
        for hit in &hits {
            *file_counts.entry(hit.path.clone()).or_default() += 1;
            *enclosing_counts.entry(hit.enclosing.clone()).or_default() += 1;
        }
        let mut summary_files: Vec<SummaryFileCount> = file_counts
            .into_iter()
            .map(|(path, hits)| SummaryFileCount { path, hits })
            .collect();
        summary_files.sort_by(|left, right| {
            right
                .hits
                .cmp(&left.hits)
                .then_with(|| left.path.cmp(&right.path))
        });
        let mut top_enclosing: Vec<UsageEnclosingCount> = enclosing_counts
            .into_iter()
            .map(|(enclosing, hits)| UsageEnclosingCount { enclosing, hits })
            .collect();
        top_enclosing.sort_by(|left, right| {
            right
                .hits
                .cmp(&left.hits)
                .then_with(|| left.enclosing.cmp(&right.enclosing))
        });

        let file_limit = (rendering == UsageRendering::Summary
            && summary_files.len() > SCAN_USAGES_SUMMARY_FILE_LIMIT)
            .then_some(SCAN_USAGES_SUMMARY_FILE_LIMIT);

        Self {
            symbol,
            fq_name: resolved_definition
                .as_ref()
                .map(|definition| definition.fq_name.clone()),
            definition_path: resolved_definition
                .as_ref()
                .map(|definition| definition.path.clone()),
            definition_line: resolved_definition.map(|definition| definition.line),
            total_hits,
            unproven_hits,
            same_owner_sites,
            same_owner_rows,
            editor_only_rows: Vec::new(),
            editor_only_unproven_rows: Vec::new(),
            unproven_unlisted: 0,
            include_same_owner,
            candidate_files_truncated,
            definition_sites_excluded,
            hits,
            unproven_rows,
            summary_files,
            top_enclosing,
            base_note,
            advisory_notes: Vec::new(),
            reference_only_absence_note,
            rendering,
            file_limit,
            top_enclosing_limit: SCAN_USAGES_TOP_ENCLOSING_LIMIT,
        }
    }

    pub(crate) fn with_advisory_notes(mut self, advisory_notes: Vec<String>) -> Self {
        self.advisory_notes = advisory_notes;
        self
    }

    pub(crate) fn with_unproven_unlisted(mut self, unlisted: usize) -> Self {
        self.unproven_unlisted = unlisted;
        self
    }

    pub(crate) fn with_editor_only_rows(
        mut self,
        proven: Vec<UsageHitRow>,
        unproven: Vec<UsageHitRow>,
    ) -> Self {
        self.editor_only_rows = proven;
        self.editor_only_unproven_rows = unproven;
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn partial_summary(
        symbol: String,
        resolved_definition: Option<ResolvedUsageDefinition>,
        total_hits: usize,
        candidate_files_truncated: bool,
        definition_sites_excluded: usize,
        hits: Vec<UsageHitRow>,
        unproven_hits: usize,
        unproven_rows: Vec<UsageHitRow>,
        base_note: Option<String>,
        reference_only_absence_note: Option<String>,
        same_owner_rows: Vec<UsageHitRow>,
        include_same_owner: bool,
    ) -> Self {
        let mut state = Self::new(
            symbol,
            resolved_definition,
            candidate_files_truncated,
            definition_sites_excluded,
            hits,
            unproven_hits,
            unproven_rows,
            base_note,
            reference_only_absence_note,
            same_owner_rows,
            include_same_owner,
        );
        state.total_hits = total_hits;
        state.rendering = UsageRendering::Summary;
        state.file_limit = (state.summary_files.len() > SCAN_USAGES_SUMMARY_FILE_LIMIT)
            .then_some(SCAN_USAGES_SUMMARY_FILE_LIMIT);
        state
    }
}

pub(crate) fn filter_and_dedupe_hits(
    analyzer: &dyn IAnalyzer,
    overloads: &[CodeUnit],
    hits: Vec<UsageHit>,
) -> FilteredUsageHits {
    let mut definition_ranges: BTreeMap<ProjectFile, Vec<Range>> = BTreeMap::new();
    for overload in overloads {
        definition_ranges
            .entry(overload.source().clone())
            .or_default()
            .extend(external_usage_definition_ranges(analyzer, overload));
    }
    let mut rows: BTreeMap<(String, usize, usize, String, UsageHitKind), UsageHitRow> =
        BTreeMap::new();
    // Same-owner (self/this receiver, own-type static) sites, deduped by the same
    // key. Excluded from the external usage surface (`rows`) but counted and,
    // on request, listed — the honest-reporting half of #1014 facet B.
    let mut same_owner_rows: BTreeMap<(String, usize, usize, String, UsageHitKind), UsageHitRow> =
        BTreeMap::new();
    // Import, re-export and declared-contract sites: dropped from the external
    // usage surface, kept for consumers that list every reference.
    let mut editor_only_rows: BTreeMap<(String, usize, usize, String, UsageHitKind), UsageHitRow> =
        BTreeMap::new();
    let mut source_positions: HashMap<ProjectFile, Option<(String, Vec<usize>)>> =
        HashMap::default();
    let mut definition_sites_excluded = 0usize;
    for hit in hits {
        if hit.kind == UsageHitKind::Definition {
            definition_sites_excluded += 1;
            continue;
        }
        // Self/this receiver hits are excluded from the external surface, but
        // instead of dropping them silently we route them to `same_owner_rows`.
        // Import, re-export and declared-contract hits are not external usages
        // either; they go to `editor_only_rows`.
        let is_same_owner = hit.kind == UsageHitKind::SelfReceiver;
        let is_editor_only =
            !is_same_owner && !hit.kind.included_in(UsageHitSurface::ExternalUsages);
        if is_editor_only && !hit.is_lsp_reference_site() {
            continue;
        }
        if hit.kind == UsageHitKind::Reference
            && definition_ranges.get(&hit.file).is_some_and(|ranges| {
                ranges.iter().any(|range| {
                    brokk_bifrost_core::util::byte_ranges_overlap(
                        range.start_byte,
                        range.end_byte,
                        hit.start_offset,
                        hit.end_offset,
                    )
                })
            })
        {
            definition_sites_excluded += 1;
            continue;
        }

        let path = rel_path_string(&hit.file);
        let enclosing = hit.enclosing.fq_name();
        let exact_position = source_positions
            .entry(hit.file.clone())
            .or_insert_with(|| {
                analyzer
                    .project()
                    .read_source(&hit.file)
                    .ok()
                    .map(|source| {
                        let line_starts = compute_line_starts(&source);
                        (source, line_starts)
                    })
            })
            .as_ref()
            .and_then(|(source, line_starts)| {
                (hit.start_offset <= hit.end_offset
                    && hit.end_offset <= source.len()
                    && source.is_char_boundary(hit.start_offset)
                    && source.is_char_boundary(hit.end_offset))
                .then(|| {
                    let start = brokk_bifrost_core::text_utils::line_column_for_offset(
                        source,
                        line_starts,
                        hit.start_offset,
                    );
                    let end = brokk_bifrost_core::text_utils::line_column_for_offset(
                        source,
                        line_starts,
                        hit.end_offset,
                    );
                    (start, end)
                })
            });
        let row = UsageHitRow {
            path: path.clone(),
            line: exact_position.map_or(hit.line, |(start, _)| start.0),
            column: exact_position.map(|(start, _)| start.1),
            end_line: exact_position.map(|(_, end)| end.0),
            end_column: exact_position.map(|(_, end)| end.1),
            start_offset: hit.start_offset,
            end_offset: hit.end_offset,
            enclosing: enclosing.clone(),
            kind: hit.kind,
            reason_kind: hit.reason_kind.clone(),
            snippet: hit.snippet.trim_end().to_string(),
            confidence: hit.confidence,
            reference_kind: hit.reference_kind,
        };
        let key = (path, hit.start_offset, hit.end_offset, enclosing, hit.kind);
        let target_map = if is_same_owner {
            &mut same_owner_rows
        } else if is_editor_only {
            &mut editor_only_rows
        } else {
            &mut rows
        };
        target_map
            .entry(key)
            .and_modify(|existing| {
                if row.confidence > existing.confidence
                    || (row.confidence == existing.confidence
                        && row.snippet.len() > existing.snippet.len())
                {
                    *existing = row.clone();
                }
            })
            .or_insert(row);
    }

    let sort_rows = |rows: &mut Vec<UsageHitRow>| {
        rows.sort_by(|left, right| {
            left.path
                .cmp(&right.path)
                .then_with(|| left.line.cmp(&right.line))
                .then_with(|| left.start_offset.cmp(&right.start_offset))
                .then_with(|| left.end_offset.cmp(&right.end_offset))
                .then_with(|| left.enclosing.cmp(&right.enclosing))
        });
    };
    let mut hits: Vec<_> = rows.into_values().collect();
    sort_rows(&mut hits);
    let mut same_owner: Vec<_> = same_owner_rows.into_values().collect();
    sort_rows(&mut same_owner);
    let mut editor_only: Vec<_> = editor_only_rows.into_values().collect();
    sort_rows(&mut editor_only);

    FilteredUsageHits {
        hits,
        same_owner,
        editor_only,
        definition_sites_excluded,
    }
}

pub(crate) fn external_usage_definition_ranges(
    analyzer: &dyn IAnalyzer,
    target: &CodeUnit,
) -> Vec<Range> {
    let mut ranges = analyzer.ranges_of(target);
    if language_for_target(target) == Language::Cpp
        && target.is_callable()
        && ranges.len() > 1
        && let Some(occurrences) = declaration_navigation_occurrences(analyzer, target)
    {
        let physical_definitions: Vec<_> = occurrences
            .iter()
            .filter(|occurrence| {
                ranges.contains(&occurrence.range)
                    && matches!(
                        occurrence.role,
                        brokk_bifrost_analysis::analyzer::languages::DeclarationNavigationRole::Definition
                            | brokk_bifrost_analysis::analyzer::languages::DeclarationNavigationRole::Both
                    )
            })
            .map(|occurrence| occurrence.range)
            .collect();
        if !physical_definitions.is_empty() {
            ranges = physical_definitions;
        }
    }
    let narrow_to_name = target.is_class()
        || (language_for_file(target.source()) == Language::JavaScript
            && target.is_field()
            && analyzer.parent_of(target).is_none()
            && !analyzer.declarations(target.source()).contains(target));
    if !narrow_to_name {
        return ranges;
    }

    // `target`'s ranges above already come from the analyzer, so name-range
    // refinement must read the same analyzed snapshot to stay consistent.
    let Some(source) = analyzer.indexed_source(target.source()) else {
        return ranges;
    };
    let exact_ranges =
        DeclarationNameRangeContext::new(target.source(), source).name_ranges(analyzer, target);
    if exact_ranges.is_empty() {
        ranges
    } else {
        exact_ranges
    }
}

pub(crate) const PYTHON_USAGE_SCOPE_NOTE: &str =
    "Python usages are relative to the selected environment.";

pub(crate) fn render_scan_usages_with_budget(
    entries: Vec<ScanUsagesWorkEntry>,
    scope: ScanUsagesScope,
    surface: ScanUsagesSurface,
) -> ScanUsagesResult {
    let mut entries = entries;
    loop {
        let mut results: Vec<ScanUsagesEntry> =
            entries.iter().map(classify_scan_usages_entry).collect();
        if !scope.unmatched_paths.is_empty() {
            for entry in &mut results {
                downgrade_for_unmatched_paths(entry, surface);
            }
        }
        // State the Python scope once without changing completeness. Entry notes
        // are rendered by both MCP and CLI and do not imply a lost reference.
        if let Some(entry) = results.iter_mut().find(|entry| {
            entry.definition_path.as_deref().is_some_and(|path| {
                Language::from_path(std::path::Path::new(path)) == Language::Python
            })
        }) {
            entry.notes.push(PYTHON_USAGE_SCOPE_NOTE.into());
        }
        let summary = build_scan_usages_summary(&results);
        let result = ScanUsagesResult {
            surface,
            scope: scope.clone(),
            summary,
            results,
        };
        if serde_json::to_string(&result)
            .map(|text| text.len() <= SCAN_USAGES_RESPONSE_BUDGET_BYTES)
            .unwrap_or(true)
        {
            return result;
        }

        if !demote_largest_scan_usage_entry(&mut entries)
            && !truncate_largest_summary_scan_usage_entry(&mut entries)
        {
            return result;
        }
    }
}

/// Withdraw an entry's proof claim because part of the requested scope was
/// never searched.
///
/// A `paths` selector that selects no file leaves a hole in the scan, and a
/// hole is exactly what an absence verdict must not be built on: a request
/// scoped to a directory whose spelling matched nothing used to answer
/// `verified_absent` over zero files (#3092). Absence-shaped statuses drop to
/// `unverified_absent` with the same `scan_incomplete` caveat every other
/// short scan uses; a hit that was actually found stays found, since an
/// unsearched selector cannot unfind it.
fn withdraw_absence(entry: &mut ScanUsagesEntry) {
    if matches!(
        entry.status,
        ScanUsagesStatus::VerifiedAbsent | ScanUsagesStatus::NoExternalUsages
    ) {
        entry.status = ScanUsagesStatus::UnverifiedAbsent;
    }
    if entry.status == ScanUsagesStatus::UnverifiedAbsent
        && !entry
            .absence_caveats
            .contains(&ScanUsagesAbsenceCaveat::ScanIncomplete)
    {
        entry
            .absence_caveats
            .push(ScanUsagesAbsenceCaveat::ScanIncomplete);
    }
}

fn downgrade_for_unmatched_paths(entry: &mut ScanUsagesEntry, surface: ScanUsagesSurface) {
    withdraw_absence(entry);
    // A scan that also ran out of time or budget keeps that reason: it is the
    // more specific account of what was not searched, and the entry is already
    // incomplete either way.
    if matches!(
        entry.completion.incomplete_reason(),
        None | Some(ScanUsagesIncompleteReason::SemanticAnalysis)
    ) {
        mark_incomplete(entry, ScanUsagesIncompleteReason::UnmatchedPaths, surface);
    }
}

pub(crate) fn build_scan_usages_summary(results: &[ScanUsagesEntry]) -> ScanUsagesSummary {
    let requested = results.len();
    let found = scan_usages_status_count(results, ScanUsagesStatus::Found);
    let verified_absent = scan_usages_status_count(results, ScanUsagesStatus::VerifiedAbsent);
    let no_external_usages = scan_usages_status_count(results, ScanUsagesStatus::NoExternalUsages);
    let unverified_absent = scan_usages_status_count(results, ScanUsagesStatus::UnverifiedAbsent);
    let not_found = scan_usages_status_count(results, ScanUsagesStatus::NotFound);
    let ambiguous = scan_usages_status_count(results, ScanUsagesStatus::Ambiguous);
    let failure = scan_usages_status_count(results, ScanUsagesStatus::Failure);
    let too_many_callsites = scan_usages_status_count(results, ScanUsagesStatus::TooManyCallsites);
    let resolved = results
        .iter()
        .filter(|entry| {
            matches!(
                entry.status,
                ScanUsagesStatus::Found
                    | ScanUsagesStatus::VerifiedAbsent
                    | ScanUsagesStatus::NoExternalUsages
                    | ScanUsagesStatus::UnverifiedAbsent
                    | ScanUsagesStatus::TooManyCallsites
            )
        })
        .count();
    let total_hits = results
        .iter()
        .filter_map(|entry| match entry.status {
            ScanUsagesStatus::Found => entry.total_hits,
            ScanUsagesStatus::TooManyCallsites => entry.total_callsites,
            _ => None,
        })
        .sum();
    let partial = results.iter().any(|entry| !entry.completion.is_complete());
    ScanUsagesSummary {
        requested,
        resolved,
        total_hits,
        partial,
        found,
        verified_absent,
        no_external_usages,
        unverified_absent,
        not_found,
        ambiguous,
        failure,
        too_many_callsites,
    }
}

pub(crate) fn scan_usages_status_count(
    results: &[ScanUsagesEntry],
    status: ScanUsagesStatus,
) -> usize {
    results
        .iter()
        .filter(|entry| entry.status == status)
        .count()
}

pub(crate) fn classify_scan_usages_entry(entry: &ScanUsagesWorkEntry) -> ScanUsagesEntry {
    match entry {
        ScanUsagesWorkEntry::Usage {
            request,
            state,
            candidate_files_sample,
            target_is_method,
            incomplete_reason,
        } => {
            let usage = render_symbol_usages(state);
            classify_usage_entry(
                request,
                (usage, state.unproven_unlisted > 0),
                candidate_files_sample.clone(),
                false,
                None,
                *target_is_method,
                *incomplete_reason,
            )
        }
        ScanUsagesWorkEntry::TooManyCallsites {
            request,
            state,
            short_name,
            total_callsites,
            limit,
            target_is_method,
            candidate_files_sample,
        } => {
            let usage = render_symbol_usages(state);
            classify_usage_entry(
                request,
                (usage, state.unproven_unlisted > 0),
                candidate_files_sample.clone(),
                true,
                Some((short_name.clone(), *total_callsites, *limit)),
                *target_is_method,
                Some(ScanUsagesIncompleteReason::Callsites),
            )
        }
        ScanUsagesWorkEntry::NotFound { request, item } => {
            let mut result = scan_usages_entry_base(request, ScanUsagesStatus::NotFound);
            result.message = Some(match item.note.as_deref() {
                Some(note) => format!("{}: {note}", item.input),
                None => item.input.clone(),
            });
            result
        }
        ScanUsagesWorkEntry::Ambiguous {
            request,
            item,
            incomplete_reason,
        } => {
            let mut result = scan_usages_entry_base(request, ScanUsagesStatus::Ambiguous);
            result.symbol = Some(item.symbol.clone());
            result.short_name = Some(item.short_name.clone());
            result.candidate_targets = item.candidate_targets.clone();
            result.candidate_details = item.candidate_details.clone();
            result.candidate_details_total = item.candidate_details_total;
            result.candidate_details_truncated = item.candidate_details_truncated;
            result.candidates = item.candidates.clone();
            result.too_many_candidates = item.too_many_candidates;
            result.definition_sites_excluded = item.definition_sites_excluded;
            result.completion = Completion::from_reason(incomplete_reason.or_else(|| {
                item.candidate_files_truncated
                    .then_some(ScanUsagesIncompleteReason::CandidateFiles)
            }));
            result.message = Some(item.note.clone().unwrap_or_else(|| {
                match request.surface {
                    ScanUsagesSurface::Reference => "Ambiguous; re-call scan_usages_by_reference with one symbol from candidate_targets.".to_string(),
                    ScanUsagesSurface::Location => "Ambiguous location; refine the line/column target and re-call scan_usages_by_location.".to_string(),
                }
            }));
            result
        }
        ScanUsagesWorkEntry::Failure {
            request,
            failure,
            incomplete_reason,
        } => {
            let mut result = scan_usages_entry_base(request, ScanUsagesStatus::Failure);
            result.completion = Completion::from_reason(incomplete_reason.or_else(|| {
                failure
                    .candidate_files_truncated
                    .then_some(ScanUsagesIncompleteReason::CandidateFiles)
            }));
            result.symbol = Some(failure.symbol.clone());
            result.fq_name = Some(failure.fq_name.clone());
            result.reason_kind = Some(failure.reason_kind.clone());
            result.candidate_files_sample = failure.candidate_files_sample.clone();
            result.message = Some(match failure.hint.as_deref() {
                Some(hint) => format!("{}; {hint}", failure.reason),
                None => failure.reason.clone(),
            });
            result
        }
        ScanUsagesWorkEntry::Incomplete {
            request,
            symbol,
            reason,
            message,
        } => {
            let mut result = scan_usages_entry_base(request, ScanUsagesStatus::Failure);
            result.symbol.clone_from(symbol);
            result.completion = Completion::incomplete(*reason);
            result.reason_kind = Some(
                match reason {
                    ScanUsagesIncompleteReason::Cancelled => "cancelled",
                    ScanUsagesIncompleteReason::TimeBudget => "time_budget",
                    ScanUsagesIncompleteReason::CandidateFiles => "candidate_files_budget",
                    ScanUsagesIncompleteReason::SourceBytes => "source_bytes_budget",
                    ScanUsagesIncompleteReason::SourceUnavailable => "source_unavailable",
                    ScanUsagesIncompleteReason::SemanticAnalysis => "semantic_incomplete",
                    ScanUsagesIncompleteReason::Callsites => "callsites_budget",
                    ScanUsagesIncompleteReason::ResponseBudget => "response_budget",
                    ScanUsagesIncompleteReason::ResolutionCandidates => {
                        "resolution_candidates_budget"
                    }
                    ScanUsagesIncompleteReason::UnmatchedPaths => "unmatched_paths",
                }
                .to_string(),
            );
            result.message = Some(message.clone());
            result
        }
    }
}

pub(crate) fn classify_usage_entry(
    request: &ScanUsageRequest,
    usage: (SymbolUsages, bool),
    candidate_files_sample: Option<ScanUsagesCandidateFilesSample>,
    too_many_callsites: bool,
    callsite_cap: Option<(String, usize, usize)>,
    target_is_method: bool,
    incomplete_reason: Option<ScanUsagesIncompleteReason>,
) -> ScanUsagesEntry {
    let (usage, unproven_is_upper_bound) = usage;
    let incomplete_reason = incomplete_reason.or_else(|| {
        usage
            .candidate_files_truncated
            .then_some(ScanUsagesIncompleteReason::CandidateFiles)
    });
    let incomplete_reason = incomplete_reason.or_else(|| {
        usage
            .files_truncated
            .is_some()
            .then_some(ScanUsagesIncompleteReason::ResponseBudget)
    });

    if too_many_callsites {
        let (short_name, total_callsites, limit) =
            callsite_cap.expect("too_many_callsites entry includes cap details");
        let mut result = scan_usages_entry_base(request, ScanUsagesStatus::TooManyCallsites);
        populate_usage_payload(
            &mut result,
            usage,
            target_is_method,
            &[],
            request.surface,
            unproven_is_upper_bound,
        );
        result.candidate_files_sample = candidate_files_sample;
        result.short_name = Some(short_name);
        result.total_callsites = Some(total_callsites);
        result.limit = Some(limit);
        result.message = Some(too_many_callsites_note(limit));
        mark_incomplete(
            &mut result,
            ScanUsagesIncompleteReason::Callsites,
            request.surface,
        );
        return result;
    }

    let mut caveats = Vec::new();
    if usage.unproven_hits > 0 {
        caveats.push(ScanUsagesAbsenceCaveat::UnprovenMatches);
    }
    if usage.candidate_files_truncated {
        caveats.push(ScanUsagesAbsenceCaveat::CandidateFilesTruncated);
    }
    if usage.reference_only_siblings {
        caveats.push(ScanUsagesAbsenceCaveat::ReferenceOnlySiblings);
    }
    // A scan that stopped early never proves absence, whatever stopped it.
    if incomplete_reason.is_some() {
        caveats.push(ScanUsagesAbsenceCaveat::ScanIncomplete);
    }

    // HARD RULE (#1014 facet B): never emit `verified_absent` when same-owner
    // sites exist. Zero external hits with same-owner sites present is its own
    // status, so a consumer never reads a confident "no callers" claim when
    // internal callers exist. Same-owner presence also outranks the softer
    // unverified-absence caveats.
    let status = if usage.total_hits > 0 {
        ScanUsagesStatus::Found
    } else if matches!(
        incomplete_reason,
        Some(ScanUsagesIncompleteReason::TimeBudget | ScanUsagesIncompleteReason::SemanticAnalysis)
    ) {
        ScanUsagesStatus::UnverifiedAbsent
    } else if usage.same_owner_sites.is_some_and(|count| count > 0) {
        ScanUsagesStatus::NoExternalUsages
    } else if caveats.is_empty() {
        ScanUsagesStatus::VerifiedAbsent
    } else {
        ScanUsagesStatus::UnverifiedAbsent
    };

    let mut result = scan_usages_entry_base(request, status);
    if usage.candidate_files_truncated {
        result.candidate_files_sample = candidate_files_sample;
    }
    populate_usage_payload(
        &mut result,
        usage,
        target_is_method,
        &caveats,
        request.surface,
        unproven_is_upper_bound,
    );
    if status == ScanUsagesStatus::UnverifiedAbsent {
        result.absence_caveats = caveats;
    }
    if let Some(reason) = incomplete_reason {
        mark_incomplete(&mut result, reason, request.surface);
    }
    result
}

pub(crate) fn populate_usage_payload(
    entry: &mut ScanUsagesEntry,
    usage: SymbolUsages,
    target_is_method: bool,
    absence_caveats: &[ScanUsagesAbsenceCaveat],
    surface: ScanUsagesSurface,
    unproven_is_upper_bound: bool,
) {
    let guidance = scan_usages_absence_guidance(
        entry.status,
        target_is_method,
        &usage,
        absence_caveats,
        surface,
        unproven_is_upper_bound,
    );
    entry.symbol = Some(usage.symbol);
    entry.fq_name = usage.fq_name;
    entry.definition_path = usage.definition_path;
    entry.definition_line = usage.definition_line;
    entry.total_hits = Some(usage.total_hits);
    entry.unproven_hits = Some(usage.unproven_hits);
    entry.same_owner_sites = usage.same_owner_sites;
    entry.rendering = Some(usage.rendering);
    entry.files = usage.files;
    entry.same_owner_files = usage.same_owner_files;
    entry.unproven_files = usage.unproven_files;
    entry.model_relations = usage.model_relations;
    entry.top_enclosing = usage.top_enclosing;
    entry.definition_sites_excluded = usage.definition_sites_excluded;
    entry.files_truncated = usage.files_truncated;
    if let Some(note) = usage.note {
        entry.notes.push(note);
    }
    if usage.candidate_files_truncated && entry.status == ScanUsagesStatus::Found {
        entry.notes.push(format!(
            "Candidate file set was truncated; additional usage sites may exist. Re-call {} with narrower `paths` for exhaustive coverage.",
            surface.tool_name()
        ));
    }
    if entry.message.is_none() {
        entry.message = guidance.message;
    }
    entry.notes.extend(guidance.notes);
}

pub(crate) struct ScanUsagesAbsenceGuidance {
    message: Option<String>,
    notes: Vec<String>,
}

pub(crate) fn scan_usages_absence_guidance(
    status: ScanUsagesStatus,
    target_is_method: bool,
    usage: &SymbolUsages,
    caveats: &[ScanUsagesAbsenceCaveat],
    surface: ScanUsagesSurface,
    unproven_is_upper_bound: bool,
) -> ScanUsagesAbsenceGuidance {
    let notes = if matches!(
        status,
        ScanUsagesStatus::VerifiedAbsent
            | ScanUsagesStatus::NoExternalUsages
            | ScanUsagesStatus::UnverifiedAbsent
    ) && target_is_method
    {
        vec!["if this is a framework-invoked entrypoint (e.g. servlet filters, DI callbacks), direct callers may not exist: scan the enclosing type or search for its registration.".to_string()]
    } else {
        Vec::new()
    };
    let message = match status {
        ScanUsagesStatus::VerifiedAbsent => {
            Some("resolved symbol; no external usage sites found.".to_string())
        }
        ScanUsagesStatus::NoExternalUsages => Some(
            "resolved symbol; no external usage sites found, but same-owner (self/this receiver or own-type static) sites exist within the declaring container.".to_string(),
        ),
        ScanUsagesStatus::UnverifiedAbsent => {
            scan_usages_unverified_absence_message(usage, caveats, surface, unproven_is_upper_bound)
        }
        _ => None,
    };
    ScanUsagesAbsenceGuidance { message, notes }
}

pub(crate) fn scan_usages_unverified_absence_message(
    usage: &SymbolUsages,
    caveats: &[ScanUsagesAbsenceCaveat],
    surface: ScanUsagesSurface,
    unproven_is_upper_bound: bool,
) -> Option<String> {
    if usage.unproven_hits > 0 {
        let file_count = usage.unproven_files.len();
        let recovery = match surface {
            ScanUsagesSurface::Reference => {
                "narrow `paths` to a relevant candidate file or choose a more specific exported symbol"
            }
            ScanUsagesSurface::Location => {
                "narrow `paths` to a relevant candidate file or refine the declaration line/column"
            }
        };
        if unproven_is_upper_bound {
            return Some(format!(
                "no PROVEN usage sites; up to {} unproven candidate usage(s), with retained sites across {} file(s). Inspect these before concluding absence. Next step: {recovery} and re-call {}.",
                usage.unproven_hits,
                file_count,
                surface.tool_name()
            ));
        }
        return Some(format!(
            "no PROVEN usage sites, but {} unproven candidate usage(s) found across {} file(s); inspect these before concluding absence. Next step: {recovery} and re-call {}.",
            usage.unproven_hits,
            file_count,
            surface.tool_name()
        ));
    }
    if caveats.contains(&ScanUsagesAbsenceCaveat::CandidateFilesTruncated) {
        return Some(
            "no PROVEN usage sites in the scanned candidate sample; candidate files were truncated, so narrow paths and retry before concluding absence."
                .to_string(),
        );
    }
    None
}

pub(crate) fn scan_usages_entry_base(
    request: &ScanUsageRequest,
    status: ScanUsagesStatus,
) -> ScanUsagesEntry {
    ScanUsagesEntry {
        input: request.input.clone(),
        input_kind: request.input_kind,
        status,
        completion: Completion::COMPLETE,
        symbol: None,
        short_name: None,
        total_hits: None,
        unproven_hits: None,
        same_owner_sites: None,
        rendering: None,
        files: Vec::new(),
        same_owner_files: Vec::new(),
        unproven_files: Vec::new(),
        model_relations: Vec::new(),
        model_relations_omitted: 0,
        top_enclosing: Vec::new(),
        definition_sites_excluded: None,
        files_truncated: None,
        absence_caveats: Vec::new(),
        notes: Vec::new(),
        message: None,
        candidate_targets: Vec::new(),
        candidate_details: Vec::new(),
        candidate_details_total: None,
        candidate_details_truncated: false,
        candidates: Vec::new(),
        too_many_candidates: None,
        fq_name: None,
        definition_path: None,
        definition_line: None,
        reason_kind: None,
        candidate_files_sample: None,
        total_callsites: None,
        limit: None,
    }
}

pub(crate) fn entry_render_state(entry: &ScanUsagesWorkEntry) -> Option<&SymbolUsageRenderState> {
    match entry {
        ScanUsagesWorkEntry::Usage { state, .. }
        | ScanUsagesWorkEntry::TooManyCallsites { state, .. } => Some(state),
        _ => None,
    }
}

pub(crate) fn entry_render_state_mut(
    entry: &mut ScanUsagesWorkEntry,
) -> Option<&mut SymbolUsageRenderState> {
    match entry {
        ScanUsagesWorkEntry::Usage { state, .. }
        | ScanUsagesWorkEntry::TooManyCallsites { state, .. } => Some(state),
        _ => None,
    }
}

pub(crate) fn demote_largest_scan_usage_entry(entries: &mut [ScanUsagesWorkEntry]) -> bool {
    let any_full = entries.iter().any(|entry| {
        entry_render_state(entry).is_some_and(|state| state.rendering == UsageRendering::Full)
    });
    let mut best_index = None;
    let mut best_size = 0usize;
    for (idx, entry) in entries.iter().enumerate() {
        let Some(state) = entry_render_state(entry) else {
            continue;
        };
        let eligible = match state.rendering {
            UsageRendering::Full => true,
            UsageRendering::Lines => !any_full,
            UsageRendering::Summary => false,
        };
        if !eligible {
            continue;
        }
        let size = serialized_char_count(&render_symbol_usages(state));
        if size > best_size {
            best_size = size;
            best_index = Some(idx);
        }
    }
    let Some(idx) = best_index else {
        return false;
    };
    let state = entry_render_state_mut(&mut entries[idx]).expect("selected render state");
    state.rendering = match state.rendering {
        UsageRendering::Full => UsageRendering::Lines,
        UsageRendering::Lines => UsageRendering::Summary,
        UsageRendering::Summary => UsageRendering::Summary,
    };
    true
}

pub(crate) fn truncate_largest_summary_scan_usage_entry(
    entries: &mut [ScanUsagesWorkEntry],
) -> bool {
    let mut best_index = None;
    let mut best_size = 0usize;
    for (idx, entry) in entries.iter().enumerate() {
        let Some(state) = entry_render_state(entry) else {
            continue;
        };
        if state.rendering != UsageRendering::Summary {
            continue;
        }
        let can_limit_files =
            state.summary_files.len() > state.file_limit.unwrap_or(SCAN_USAGES_SUMMARY_FILE_LIMIT);
        let can_reduce_files = state.file_limit.is_some_and(|limit| limit > 1);
        let can_reduce_enclosing = state.top_enclosing_limit > 0;
        if !(can_limit_files || can_reduce_files || can_reduce_enclosing) {
            continue;
        }
        let size = serialized_char_count(&render_symbol_usages(state));
        if size > best_size {
            best_size = size;
            best_index = Some(idx);
        }
    }
    let Some(idx) = best_index else {
        return false;
    };
    let state = entry_render_state_mut(&mut entries[idx]).expect("selected render state");
    if state.file_limit.is_none() && state.summary_files.len() > SCAN_USAGES_SUMMARY_FILE_LIMIT {
        state.file_limit = Some(SCAN_USAGES_SUMMARY_FILE_LIMIT);
        return true;
    }
    if let Some(limit) = state.file_limit
        && limit > 1
    {
        state.file_limit = Some((limit / 2).max(1));
        return true;
    }
    if state.top_enclosing_limit > 0 {
        state.top_enclosing_limit /= 2;
        return true;
    }
    false
}

pub(crate) fn render_symbol_usages(state: &SymbolUsageRenderState) -> SymbolUsages {
    let (files, files_truncated, top_enclosing) = match state.rendering {
        UsageRendering::Full => (
            render_usage_file_groups(&state.hits, true),
            None,
            Vec::new(),
        ),
        UsageRendering::Lines => (
            render_usage_file_groups(&state.hits, false),
            None,
            Vec::new(),
        ),
        UsageRendering::Summary => {
            let limit = state.file_limit.unwrap_or(state.summary_files.len());
            let kept = state
                .summary_files
                .iter()
                .take(limit)
                .map(|item| UsageFileGroup {
                    path: item.path.clone(),
                    hits: Vec::new(),
                    hit_count: Some(item.hits),
                })
                .collect::<Vec<_>>();
            let truncated = state.summary_files.len().saturating_sub(kept.len());
            (
                kept,
                some_if_nonzero(truncated),
                state
                    .top_enclosing
                    .iter()
                    .take(state.top_enclosing_limit)
                    .cloned()
                    .collect(),
            )
        }
    };

    let mut notes = Vec::new();
    if let Some(base) = state.base_note.clone() {
        notes.push(base);
    }
    notes.extend(state.advisory_notes.iter().cloned());
    if state.unproven_unlisted > 0 {
        notes.push(
            "The unproven count is an upper bound: omitted sites may overlap between declarations."
                .to_string(),
        );
    }
    match state.rendering {
        UsageRendering::Full => {}
        UsageRendering::Lines => notes.push(format!(
            "{} hits; showing every exact location without snippets.",
            state.total_hits
        )),
        UsageRendering::Summary => notes.push(format!(
            "{} hits; showing bounded per-file counts instead of line-level callers. Re-call with narrower `paths` or a more specific symbol for line detail.",
            state.total_hits
        )),
    }
    if files_truncated.is_some() {
        notes.push("Summary file list truncated to fit the response budget.".to_string());
    }
    let reference_only_siblings = state.reference_only_absence_note.is_some();
    let absence_would_be_verified = !state.candidate_files_truncated
        && state.total_hits == 0
        && state.unproven_hits == 0
        && state.same_owner_sites == 0;
    if absence_would_be_verified && let Some(note) = &state.reference_only_absence_note {
        notes.push(note.clone());
    }
    if state.same_owner_sites > 0 {
        let sites = state.same_owner_sites;
        let plural = if sites == 1 { "site" } else { "sites" };
        if state.include_same_owner {
            notes.push(format!(
                "{sites} usage {plural} within the declaring container (self/this receiver or own-type static calls) are excluded from external usage counts and listed under same_owner_files."
            ));
        } else {
            notes.push(format!(
                "{sites} usage {plural} within the declaring container (self/this receiver or own-type static calls) are excluded from external usage counts. Re-call with include_same_owner: true to list them."
            ));
        }
    }

    let same_owner_files = if state.include_same_owner {
        render_same_owner_file_groups(&state.same_owner_rows)
    } else {
        Vec::new()
    };

    let mut usages = symbol_usages_base(state);
    usages.reference_only_siblings = reference_only_siblings;
    usages.files_truncated = files_truncated;
    usages.note = if notes.is_empty() {
        None
    } else {
        Some(notes.join(" "))
    };
    usages.top_enclosing = top_enclosing;
    usages.files = files;
    usages.same_owner_files = same_owner_files;
    usages.unproven_files = render_usage_file_groups(&state.unproven_rows, true);
    usages
}

fn attach_model_relations(analyzer: &dyn IAnalyzer, result: &mut ScanUsagesResult) {
    let Some(overlay) = analyzer.semantic_model_overlay_read().published() else {
        return;
    };
    attach_model_relations_to_entries(analyzer, &overlay, &result.scope, &mut result.results);
    fit_model_relations_to_response_budget(result);
    result.summary = build_scan_usages_summary(&result.results);
}

fn mark_model_relations_incomplete(entry: &mut ScanUsagesEntry) {
    // A model read stopped by the operation's cancellation reports the
    // cancellation, not missing semantic analysis.
    entry.completion.mark_incomplete(
        if brokk_bifrost_analysis::analyzer::semantic_model::overlay::search_cancelled(None) {
            ScanUsagesIncompleteReason::Cancelled
        } else {
            ScanUsagesIncompleteReason::SemanticAnalysis
        },
    );
    if matches!(
        entry.status,
        ScanUsagesStatus::VerifiedAbsent | ScanUsagesStatus::NoExternalUsages
    ) {
        entry.status = ScanUsagesStatus::UnverifiedAbsent;
    }
    entry
        .notes
        .push("Modeled relations are incomplete; absence could not be verified.".to_string());
}

fn attach_model_relations_to_entries(
    analyzer: &dyn IAnalyzer,
    overlay: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    scope: &ScanUsagesScope,
    entries: &mut [ScanUsagesEntry],
) {
    let tests = test_file_exclusion(analyzer, scope.include_tests);
    for entry in entries {
        let entry_scope = AnalyzerQueryScope::new(analyzer);
        let mut undecided = UndecidedModelReferences::default();
        attach_model_relations_to_entry(
            analyzer,
            overlay,
            scope,
            entry,
            &mut undecided,
            tests.as_deref(),
        );
        if undecided.inventory_incomplete
            || !undecided.files.is_empty()
            || !undecided.sites.is_empty()
            || !undecided.sources.is_empty()
        {
            let cancelled =
                brokk_bifrost_analysis::analyzer::semantic_model::overlay::search_cancelled(None)
                    || undecided.sites.iter().any(|site| match &site.reason {
                        UndecidedModelSiteReason::Lookup(reason) => {
                            *reason
                                == Some(
                                    crate::searchtools::DefinitionLookupIncompleteReason::Cancelled,
                                )
                        }
                        UndecidedModelSiteReason::TestClassification(reason) => matches!(
                            reason.base_cause(),
                            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled
                        ),
                    });
            if cancelled {
                entry.completion = crate::searchtools::Completion::incomplete(
                    ScanUsagesIncompleteReason::Cancelled,
                );
            } else {
                entry
                    .completion
                    .mark_incomplete(ScanUsagesIncompleteReason::SemanticAnalysis);
            }
            withdraw_absence(entry);
            if undecided.inventory_incomplete {
                entry.notes.push(
                    "The source file listing may omit files of this language, so model references could not all be searched; absence could not be verified."
                        .to_owned(),
                );
            }
            // Count-only, as for sites: the paths grow with the workspace and
            // the response budget cannot shed notes.
            undecided.files.sort();
            undecided.files.dedup();
            if !undecided.files.is_empty() {
                entry.notes.push(format!(
                    "Model reference candidates could not be read in {} files; absence could not be verified.",
                    undecided.files.len()
                ));
            }
            undecided
                .sites
                .sort_by(|a, b| (&a.path, a.line, a.column).cmp(&(&b.path, b.line, b.column)));
            undecided
                .sites
                .dedup_by(|a, b| (&a.path, a.line, a.column) == (&b.path, b.line, b.column));
            if !undecided.sites.is_empty() {
                entry.notes.push(format!(
                    "Model reference lookups were undecided at {} candidate sites; absence could not be verified.",
                    undecided.sites.len()
                ));
            }
            undecided.sources.sort();
            undecided.sources.dedup();
            if !undecided.sources.is_empty() {
                entry.notes.push(format!(
                    "{} model relation sources were undecided.",
                    undecided.sources.len()
                ));
            }
        }
        if let Err(reason) = entry_scope.read_completion()
            && !matches!(
                reason,
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled
            )
        {
            fold_scan_usages_entry_read_gap(entry, &reason.into());
        }
    }
}

fn attach_model_relations_to_entry(
    analyzer: &dyn IAnalyzer,
    overlay: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    scope: &ScanUsagesScope,
    entry: &mut ScanUsagesEntry,
    undecided: &mut UndecidedModelReferences,
    tests: Option<&TestFileExclusion<'_>>,
) {
    const MAX_MODEL_RELATIONS_PER_SYMBOL: usize = 256;
    let whole_workspace = scope.whole_workspace;
    let input = match &entry.input {
        ScanUsagesInput::Symbol(symbol) => symbol.as_str(),
        ScanUsagesInput::Target(_) => entry
            .fq_name
            .as_deref()
            .or(entry.symbol.as_deref())
            .unwrap_or_default(),
    };
    // A location without a declaration has no model identity to look up.
    // Preserve its existing diagnostic and completion state.
    if input.is_empty() {
        return;
    }
    let authored_target = entry.fq_name.is_some()
        && !matches!(
            entry.status,
            ScanUsagesStatus::NotFound | ScanUsagesStatus::Ambiguous | ScanUsagesStatus::Failure
        );
    // An open lookup is not a miss, so it never falls back to another
    // spelling that could answer as if it were complete.
    let is_open =
        |matched: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayMatch<
            _,
        >| {
            matches!(matched.disposition, brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_))
        };
    let mut symbol = if input.starts_with("bifrost-model://") {
        overlay.symbols_at_uri(input)
    } else {
        entry
            .fq_name
            .as_deref()
            .map(|name| overlay.symbols_named(name))
            .filter(|matched| !matched.records.is_empty() || is_open(matched))
            .unwrap_or_else(|| overlay.symbols_named(input))
    };
    if symbol.records.is_empty() && !is_open(&symbol) {
        symbol = overlay.symbols_with_id(input);
    }
    if symbol.disposition
        != brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Unique
    {
        if symbol.disposition
                == brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Empty
                && authored_target
                && whole_workspace
            {
                let authored_name = entry.fq_name.as_deref().unwrap_or_default();
                let matched = overlay.relations_to(authored_name);
                if matches!(matched.disposition, brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)) {
                    mark_model_relations_incomplete(entry);
                    return;
                }
                let mut inverse_relations = matched.records
                    .into_iter()
                    // Navigation locates a modeled declaration's authored anchor; only an
                    // explicit reference relation makes that declaration an inverse usage.
                    .filter(|relation| {
                        relation.kind == "references" && relation.to == authored_name
                    })
                    .collect::<Vec<_>>();
                inverse_relations.sort_by(|left, right| left.id.cmp(&right.id));
                if inverse_relations
                    .iter()
                    .any(|relation| relation.provenance.ambiguous)
                {
                    entry.notes.push(
                        "Conflicting modeled relations were omitted; authored usage resolution retained precedence."
                            .to_string(),
                    );
                    return;
                }
                let mut modeled_references = BTreeMap::<String, Vec<UsageLocation>>::new();
                for relation in &inverse_relations {
                    let source = overlay.symbols_with_id(&relation.from);
                    if source.disposition
                        != brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Unique
                    {
                        if !matches!(source.disposition, brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Empty) {
                            undecided.sources.push(relation.from.clone());
                        }
                        continue;
                    }
                    for file in authored_model_references(analyzer, overlay, &source.records[0], undecided, tests) {
                        modeled_references
                            .entry(file.path)
                            .or_default()
                            .extend(file.hits);
                    }
                }
                let mut modeled_references = modeled_references
                    .into_iter()
                    .map(|(path, mut hits)| {
                        hits.sort_by_key(|hit| (hit.line, hit.column));
                        hits.dedup_by(|left, right| {
                            left.line == right.line && left.column == right.column
                        });
                        UsageFileGroup {
                            path,
                            hits,
                            hit_count: None,
                        }
                    })
                    .collect::<Vec<_>>();
                let authored_hits = modeled_references
                    .iter()
                    .map(|file| file.hits.len())
                    .sum::<usize>();
                if authored_hits != 0 {
                    entry.files.append(&mut modeled_references);
                    entry
                        .files
                        .sort_by(|left, right| left.path.cmp(&right.path));
                    entry.total_hits = Some(
                        entry
                            .total_hits
                            .unwrap_or_default()
                            .saturating_add(authored_hits),
                    );
                    entry.status = ScanUsagesStatus::Found;
                    entry.notes.push(
                        "Generated declarations were matched through modeled reference relations."
                            .to_owned(),
                    );
                }
                let total_model_relations = inverse_relations.len();
                entry.model_relations = inverse_relations
                    .into_iter()
                    .take(MAX_MODEL_RELATIONS_PER_SYMBOL)
                    .collect();
                entry.model_relations_omitted =
                    total_model_relations.saturating_sub(entry.model_relations.len());
                if !entry.model_relations.is_empty() {
                    entry.total_hits = Some(
                        entry
                            .total_hits
                            .unwrap_or_default()
                            .saturating_add(entry.model_relations.len()),
                    );
                    entry.status = ScanUsagesStatus::Found;
                }
                return;
            }
        if is_open(&symbol) {
            // An open lookup proves neither the target nor its absence, so an
            // authored miss becomes an incomplete answer, as other
            // incomplete resolutions report it.
            if entry.status == ScanUsagesStatus::NotFound {
                entry.status = ScanUsagesStatus::Failure;
                entry.reason_kind = Some("semantic_incomplete".to_owned());
                entry.message = Some(
                        "the semantic-model inventory is incomplete, so the target could not be resolved"
                            .to_owned(),
                    );
            }
            mark_model_relations_incomplete(entry);
        }
        if symbol.disposition
                == brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Conflict
            {
                if authored_target {
                    entry.notes.push(
                        "Conflicting modeled declarations were omitted; authored usage resolution retained precedence."
                            .to_string(),
                    );
                } else {
                    entry.status = ScanUsagesStatus::Ambiguous;
                    entry.message = Some(
                        "conflicting active semantic-model declarations prevent an authoritative usage target"
                            .to_string(),
                    );
                }
            }
        return;
    }
    let model_symbol = &symbol.records[0];
    if whole_workspace {
        let authored_references =
            authored_model_references(analyzer, overlay, model_symbol, undecided, tests);
        let authored_hits = authored_references
            .iter()
            .map(|file| file.hits.len())
            .sum::<usize>();
        if authored_hits != 0 {
            entry.files.extend(authored_references);
            entry
                .files
                .sort_by(|left, right| left.path.cmp(&right.path));
            entry.symbol = Some(model_symbol.qualified_name.clone());
            entry.fq_name = Some(model_symbol.qualified_name.clone());
            entry.total_hits = Some(
                entry
                    .total_hits
                    .unwrap_or_default()
                    .saturating_add(authored_hits),
            );
            entry.status = ScanUsagesStatus::Found;
            entry.message = None;
            entry.notes.push(
                "Workspace references were matched through structured definition resolution."
                    .to_owned(),
            );
        }
    }
    let relations = overlay.relations_to_for(&model_symbol.id, &model_symbol.language);
    if matches!(
        relations.disposition,
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)
    ) {
        // The target resolved even though its inbound relations are open,
        // so the entry names it instead of reporting it missing.
        if entry.status == ScanUsagesStatus::NotFound {
            entry.status = ScanUsagesStatus::UnverifiedAbsent;
            entry.symbol = Some(model_symbol.qualified_name.clone());
            entry.fq_name = Some(model_symbol.qualified_name.clone());
            entry.message = Some(
                    "the semantic-model declaration resolved, but its modeled inbound relations are incomplete"
                        .to_string(),
                );
        }
        mark_model_relations_incomplete(entry);
        return;
    }
    if relations
        .records
        .iter()
        .any(|relation| relation.provenance.ambiguous)
    {
        if authored_target {
            entry.notes.push(
                    "Conflicting modeled relations were omitted; authored usage resolution retained precedence."
                        .to_string(),
                );
        } else {
            entry.status = ScanUsagesStatus::Ambiguous;
            entry.message = Some(
                "conflicting active semantic-model relations prevent an authoritative usage result"
                    .to_string(),
            );
        }
        return;
    }
    let total_model_relations = relations.records.len();
    entry.model_relations = relations
        .records
        .into_iter()
        .take(MAX_MODEL_RELATIONS_PER_SYMBOL)
        .collect();
    entry.model_relations_omitted =
        total_model_relations.saturating_sub(entry.model_relations.len());
    if !entry.model_relations.is_empty() {
        entry.symbol = Some(model_symbol.qualified_name.clone());
        entry.fq_name = Some(model_symbol.qualified_name.clone());
        entry.total_hits = Some(
            entry
                .total_hits
                .unwrap_or_default()
                .saturating_add(entry.model_relations.len()),
        );
        entry.status = ScanUsagesStatus::Found;
        entry.notes.push(
            "Model relations are semantic facts and do not claim authored source hit text."
                .to_string(),
        );
    } else if entry.status == ScanUsagesStatus::NotFound {
        entry.status = ScanUsagesStatus::UnverifiedAbsent;
        entry.symbol = Some(model_symbol.qualified_name.clone());
        entry.fq_name = Some(model_symbol.qualified_name.clone());
        entry.message = Some(
                "the semantic-model declaration resolved, but the active packs contain no modeled inbound relation"
                    .to_string(),
            );
    }
}

#[derive(Default)]
struct UndecidedModelReferences {
    /// One listing per language for the entry. Each entry lists again under
    /// its own query scope, which owns that entry's read completion.
    listings:
        HashMap<Language, brokk_bifrost_analysis::analyzer::i_analyzer::LanguageSourceListing>,
    inventory_incomplete: bool,
    files: Vec<String>,
    sites: Vec<UndecidedModelSite>,
    sources: Vec<String>,
}

struct UndecidedModelSite {
    path: String,
    line: usize,
    column: usize,
    reason: UndecidedModelSiteReason,
}

#[derive(Clone)]
enum UndecidedModelSiteReason {
    Lookup(Option<crate::searchtools::DefinitionLookupIncompleteReason>),
    TestClassification(brokk_bifrost_analysis::analyzer::QueryReadIncomplete),
}

fn authored_model_references(
    analyzer: &dyn IAnalyzer,
    overlay: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    symbol: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbol,
    undecided: &mut UndecidedModelReferences,
    tests: Option<&TestFileExclusion<'_>>,
) -> Vec<UsageFileGroup> {
    use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;

    use brokk_bifrost_core::analyzer::structural::kinds::Role;

    if !symbol.externally_visible() {
        return Vec::new();
    }
    if symbol.language == "go" {
        // The Go walker reads indexed source with its own parser, so it needs
        // no provider's analyzed-file inventory.
        let files = model_reference_files(analyzer, symbol, Vec::new(), tests, undecided);
        return go_authored_model_references(analyzer, overlay, symbol, files, undecided, tests);
    }

    let symbol_is_generated_function = is_generated_model_function(symbol);
    let mut grouped = BTreeMap::<String, Vec<UsageLocation>>::new();
    let provider = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language().config_label() == symbol.language);
    let provided = provider
        .as_ref()
        .map(|provider| provider.structural_files())
        .unwrap_or_default();
    let files = model_reference_files(analyzer, symbol, provided, tests, undecided);
    for file in files {
        let Some(facts) = provider
            .as_ref()
            .and_then(|provider| provider.structural_facts(&file))
        else {
            record_unreadable_model_reference_file(analyzer, &file, tests, undecided);
            continue;
        };
        let mut spans = Vec::new();
        for (index, node) in facts.nodes().iter().enumerate() {
            if !node.kind.satisfies(NormalizedKind::Call)
                && node.kind != NormalizedKind::FieldAccess
            {
                continue;
            }
            let node_id = u32::try_from(index).expect("structural fact IDs fit u32");
            if let Some(name) = node.name
                && (symbol_is_generated_function || name.text(facts.source()) == symbol.name)
            {
                spans.push(name);
            }
            spans.extend(
                facts
                    .roles(node_id)
                    .iter()
                    .filter(|target| target.role == Role::Kwarg)
                    .filter_map(|target| target.keyword)
                    .filter(|keyword| keyword.text(facts.source()) == symbol.name),
            );
        }
        probe_model_reference_sites(
            analyzer,
            symbol,
            &file,
            facts.source(),
            spans,
            tests,
            undecided,
            &mut grouped,
        );
    }
    model_reference_groups(grouped)
}

/// The files a model-reference walk over `symbol`'s language reads: the
/// language's listed sources plus `provided`, the files the walk's provider
/// holds facts for (C++ adopts headers by include). Listing omissions that may
/// hide a source of the language are recorded as gaps rather than skipped.
/// Files the read-free path rule excludes are left out, so they record no gap.
fn model_reference_files(
    analyzer: &dyn IAnalyzer,
    symbol: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbol,
    mut files: Vec<ProjectFile>,
    tests: Option<&TestFileExclusion<'_>>,
    undecided: &mut UndecidedModelReferences,
) -> Vec<ProjectFile> {
    if let Some(language) = Language::from_config_label(&symbol.language)
        .filter(|language| language.config_label() == symbol.language)
    {
        let listing = undecided.listings.entry(language).or_insert_with(|| {
            brokk_bifrost_analysis::analyzer::i_analyzer::language_source_listing(
                analyzer, language,
            )
        });
        files.extend(listing.files.iter().cloned());
        // A provider can read a path the extension-classified listing left
        // out (C++ adopts a linked header by include), so that path is read.
        let read = files
            .iter()
            .map(|file| file.rel_path())
            .collect::<HashSet<_>>();
        let unread = listing
            .unavailable_paths
            .iter()
            .filter(|path| !read.contains(path.as_path()))
            .cloned()
            .collect::<Vec<_>>();
        undecided.inventory_incomplete |= listing.domain_open;
        let root = analyzer.project().root();
        for path in unread {
            let file = ProjectFile::new(root.to_path_buf(), path);
            if !path_excludes_model_reference_file(&file, tests) {
                record_unreadable_model_reference_file(analyzer, &file, tests, undecided);
            }
        }
    }
    files.sort();
    files.dedup();
    files.retain(|file| !path_excludes_model_reference_file(file, tests));
    files
}

// An unreadable file has no candidate set, but a test-excluded file is outside
// the requested scope whatever it holds. An unknown verdict keeps it.
fn record_unreadable_model_reference_file(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    tests: Option<&TestFileExclusion<'_>>,
    undecided: &mut UndecidedModelReferences,
) {
    match tests.map(|tests| tests.excludes(file)) {
        Some(Ok(true)) => return,
        Some(Err(reason)) => analyzer.record_query_incomplete(reason),
        Some(Ok(false)) | None => {}
    }
    undecided.files.push(rel_path_string(file));
}

fn model_reference_groups(grouped: BTreeMap<String, Vec<UsageLocation>>) -> Vec<UsageFileGroup> {
    grouped
        .into_iter()
        .map(|(path, mut hits)| {
            hits.sort_by_key(|hit| (hit.line, hit.column));
            UsageFileGroup {
                path,
                hits,
                hit_count: None,
            }
        })
        .collect()
}

/// Whether the read-free path rule alone excludes `file` from a non-test
/// scan. A walker checks it before reading the file, so a failed read of an
/// excluded file records no gap. Other verdicts wait for the candidate set.
fn path_excludes_model_reference_file(
    file: &ProjectFile,
    tests: Option<&TestFileExclusion<'_>>,
) -> bool {
    tests.is_some()
        && test_paths::is_test_like_path(&rel_path_string(file), language_for_file(file))
}

fn is_generated_model_function(
    symbol: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbol,
) -> bool {
    // Only Rust activates model-generated functions; its support owns the test.
    symbol.language == "rust"
        && brokk_bifrost_analysis::analyzer::languages::language_support_for_hook(
            Language::Rust,
            "is_generated_function",
        )
        .is_some_and(|support| support.is_generated_function(symbol))
}

#[allow(clippy::too_many_arguments)]
fn probe_model_reference_sites(
    analyzer: &dyn IAnalyzer,
    symbol: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbol,
    file: &ProjectFile,
    source: &str,
    mut spans: Vec<brokk_bifrost_core::analyzer::structural::facts::Span>,
    tests: Option<&TestFileExclusion<'_>>,
    undecided: &mut UndecidedModelReferences,
    grouped: &mut BTreeMap<String, Vec<UsageLocation>>,
) {
    use crate::searchtools::navigation::{
        DefinitionReferenceQuery, GetDefinitionParams, get_definitions_by_location,
    };
    use brokk_bifrost_core::text_utils::{
        LineColumnCursor, compute_line_starts, line_column_for_offset,
    };

    if spans.is_empty() {
        return;
    }
    let classification_error = match tests.map(|tests| tests.excludes(file)) {
        Some(Ok(true)) => return,
        Some(Err(reason)) => {
            analyzer.record_query_incomplete(reason.clone());
            Some(reason)
        }
        _ => None,
    };
    spans.sort_by_key(|span| (span.start_byte, span.end_byte));
    spans.dedup();
    let path = brokk_bifrost_core::path_utils::rel_path_string(file);
    let starts = compute_line_starts(source);
    let mut cursor = LineColumnCursor::new(source, &starts);
    // Navigation resolves the query path with this resolver, which trims and
    // normalizes it. A path that names another file cannot answer for this one.
    let path_reason = match classification_error {
        Some(reason) => Some(UndecidedModelSiteReason::TestClassification(reason)),
        None => match WorkspaceFileResolver::for_analyzer(analyzer).resolve_literal(&path) {
            ResolvedFileInput::File(resolved) if resolved == *file => None,
            _ => Some(UndecidedModelSiteReason::Lookup(None)),
        },
    };
    if let Some(reason) = path_reason {
        for span in spans {
            let (line, column) = cursor.position(span.start_byte);
            undecided.sites.push(UndecidedModelSite {
                path: path.clone(),
                line,
                column,
                reason: reason.clone(),
            });
        }
        return;
    }
    let symbol_is_generated_function = is_generated_model_function(symbol);
    let lines = source.lines().collect::<Vec<_>>();
    for chunk in spans.chunks(crate::searchtools::DEFINITION_LOOKUP_MAX_REFERENCES) {
        let positions = chunk
            .iter()
            .map(|span| cursor.position(span.start_byte))
            .collect::<Vec<_>>();
        let references = positions
            .iter()
            .map(|&(line, column)| DefinitionReferenceQuery {
                path: path.clone(),
                line: Some(line),
                column: Some(column),
            })
            .collect();
        let lookup = get_definitions_by_location(analyzer, GetDefinitionParams { references });
        assert_eq!(
            lookup.results.len(),
            chunk.len(),
            "one result per uncancelled definition query"
        );
        for ((span, (line, column)), result) in chunk.iter().zip(positions).zip(lookup.results) {
            // Generated-function site decisions are resolver-owned; tracked in #22354.
            if !(symbol_is_generated_function
                || (result.completion.is_complete()
                    && crate::searchtools::definitions::definition_status_proves_targets(
                        &result.status,
                    )))
            {
                undecided.sites.push(UndecidedModelSite {
                    path: path.clone(),
                    line,
                    column,
                    reason: UndecidedModelSiteReason::Lookup(result.completion.incomplete_reason()),
                });
            }
            if !result.definitions.iter().any(|candidate| {
                candidate
                    .semantic_model
                    .as_ref()
                    .is_some_and(|provenance| provenance.record_id == symbol.id)
            }) {
                continue;
            }
            // Counting from the start position keeps many hits on one line linear.
            let text = &source[span.start_byte..span.end_byte];
            let (end_line, end_column) = if text.contains('\n') {
                line_column_for_offset(source, &starts, span.end_byte)
            } else {
                (line, column + text.chars().count())
            };
            let range = brokk_bifrost_core::analyzer::model::Range {
                start_byte: span.start_byte,
                end_byte: span.end_byte,
                start_line: line,
                end_line,
            };
            let enclosing = analyzer
                .enclosing_code_unit(file, &range)
                .map(|unit| unit.fq_name())
                .unwrap_or_default();
            grouped
                .entry(path.clone())
                .or_default()
                .push(UsageLocation {
                    line,
                    column: Some(column),
                    end_line: Some(range.end_line),
                    end_column: Some(end_column),
                    enclosing,
                    kind: None,
                    reason_kind: None,
                    snippet: lines
                        .get(line.saturating_sub(1))
                        .map(|line| (*line).to_owned()),
                    confidence: 1.0,
                });
        }
    }
}

fn go_authored_model_references(
    analyzer: &dyn IAnalyzer,
    _overlay: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    symbol: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbol,
    files: Vec<ProjectFile>,
    undecided: &mut UndecidedModelReferences,
    tests: Option<&TestFileExclusion<'_>>,
) -> Vec<UsageFileGroup> {
    use brokk_bifrost_core::analyzer::tree_walk::WalkControl;

    use brokk_bifrost_core::analyzer::tree_walk::walk_named_tree_preorder;

    use brokk_bifrost_core::analyzer::structural::facts::Span;

    if symbol.language != "go" || !symbol.externally_visible() {
        return Vec::new();
    }
    let mut grouped = BTreeMap::<String, Vec<UsageLocation>>::new();
    for file in files {
        let Some(source) = analyzer.indexed_source(&file) else {
            record_unreadable_model_reference_file(analyzer, &file, tests, undecided);
            continue;
        };
        let Some(tree) = brokk_bifrost_go::parse::parse_go(&source) else {
            record_unreadable_model_reference_file(analyzer, &file, tests, undecided);
            continue;
        };
        let mut candidates = Vec::new();
        walk_named_tree_preorder(tree.root_node(), true, |node| {
            if matches!(
                node.kind(),
                "identifier" | "field_identifier" | "type_identifier"
            ) && source.get(node.byte_range()) == Some(symbol.name.as_str())
            {
                candidates.push(Span {
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                });
            }
            WalkControl::Continue
        });
        probe_model_reference_sites(
            analyzer,
            symbol,
            &file,
            &source,
            candidates,
            tests,
            undecided,
            &mut grouped,
        );
    }
    model_reference_groups(grouped)
}

fn fit_model_relations_to_response_budget(result: &mut ScanUsagesResult) {
    let mut relation_sizes = result
        .results
        .iter()
        .map(|entry| {
            entry
                .model_relations
                .iter()
                .map(|relation| {
                    serde_json::to_vec(relation)
                        .expect("semantic-model relations are serializable")
                        .len()
                })
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let surface = result.surface;
    loop {
        trim_model_relations_to_serialized_budget(
            result,
            &mut relation_sizes,
            SCAN_USAGES_RESPONSE_BUDGET_BYTES,
        );
        let mut guidance_changed = false;
        for entry in result
            .results
            .iter_mut()
            .filter(|entry| entry.model_relations_omitted != 0)
        {
            guidance_changed |=
                mark_incomplete(entry, ScanUsagesIncompleteReason::ResponseBudget, surface);
        }
        if !guidance_changed {
            break;
        }
    }
}

fn trim_model_relations_to_serialized_budget(
    result: &mut ScanUsagesResult,
    relation_sizes: &mut [Vec<usize>],
    budget: usize,
) {
    let mut serialized_bytes = serde_json::to_vec(result)
        .expect("scan-usages results are serializable")
        .len();
    while serialized_bytes > budget {
        let Some((entry_index, _)) = result
            .results
            .iter()
            .enumerate()
            .filter(|(_, entry)| !entry.model_relations.is_empty())
            .max_by_key(|(_, entry)| entry.model_relations.len())
        else {
            break;
        };
        let entry = &mut result.results[entry_index];
        let relation_count = entry.model_relations.len();
        let relation_bytes = relation_sizes[entry_index]
            .pop()
            .expect("serialized relation sizes track retained relations");
        let old_omitted_digits = decimal_digits(entry.model_relations_omitted);
        entry.model_relations.pop();
        entry.model_relations_omitted = entry.model_relations_omitted.saturating_add(1);
        let new_omitted_digits = decimal_digits(entry.model_relations_omitted);
        serialized_bytes = serialized_bytes
            .saturating_sub(relation_bytes)
            .saturating_sub(usize::from(relation_count > 1))
            .saturating_add(new_omitted_digits.saturating_sub(old_omitted_digits));
    }
}

fn decimal_digits(value: usize) -> usize {
    value.checked_ilog10().unwrap_or(0) as usize + 1
}

/// Render same-owner usage sites as file groups, kind-tagged (`self_receiver`)
/// so a consumer can distinguish them from external hits. Unlike
/// [`render_usage_file_groups`], which omits the label for internal kinds, this
/// always emits the kind so the excluded-but-listed sites are unambiguous.
pub(crate) fn render_same_owner_file_groups(hits: &[UsageHitRow]) -> Vec<UsageFileGroup> {
    render_grouped_usage_locations(hits.iter().map(|hit| {
        (
            hit.path.clone(),
            UsageLocation {
                line: hit.line,
                column: hit.column,
                end_line: hit.end_line,
                end_column: hit.end_column,
                enclosing: hit.enclosing.clone(),
                kind: Some(hit.kind.wire_label().to_string()),
                reason_kind: hit.reason_kind.clone(),
                snippet: Some(hit.snippet.clone()),
                confidence: hit.confidence,
            },
        )
    }))
}

fn render_grouped_usage_locations(
    locations: impl IntoIterator<Item = (String, UsageLocation)>,
) -> Vec<UsageFileGroup> {
    let mut grouped: BTreeMap<String, Vec<UsageLocation>> = BTreeMap::new();
    for (path, location) in locations {
        grouped.entry(path).or_default().push(location);
    }
    grouped
        .into_iter()
        .map(|(path, mut hits)| {
            hits.sort_by(|left, right| {
                left.line
                    .cmp(&right.line)
                    .then_with(|| left.enclosing.cmp(&right.enclosing))
            });
            UsageFileGroup {
                path,
                hits,
                hit_count: None,
            }
        })
        .collect()
}

pub(crate) fn render_usage_file_groups(
    hits: &[UsageHitRow],
    include_snippets: bool,
) -> Vec<UsageFileGroup> {
    render_grouped_usage_locations(hits.iter().map(|hit| {
        (
            hit.path.clone(),
            UsageLocation {
                line: hit.line,
                column: hit.column,
                end_line: hit.end_line,
                end_column: hit.end_column,
                enclosing: hit.enclosing.clone(),
                kind: hit.kind.external_label().map(str::to_string),
                reason_kind: hit.reason_kind.clone(),
                snippet: include_snippets.then(|| hit.snippet.clone()),
                confidence: hit.confidence,
            },
        )
    }))
}

#[derive(Debug, Clone)]
pub(crate) struct ScanUsagesPathFilter {
    rules: Vec<ScanUsagesPathRule>,
}

pub(crate) struct BuiltScanUsagesPathFilter {
    filter: Option<Arc<ScanUsagesPathFilter>>,
    ignored_paths: usize,
    /// Selectors that name no workspace file and no workspace directory. They
    /// select nothing, so an absence they "prove" is an absence over zero
    /// files (#3092).
    unmatched_paths: Vec<String>,
    /// Selectors that were blank, whitespace-only, or syntactically invalid
    /// (for example uncompilable globs), so they contributed no graph roots
    /// (#6492).
    invalid_paths: Vec<String>,
}

/// One `paths` entry: what the caller wrote, and what this workspace makes of
/// it. The spelling is kept so a selector that selects nothing can be named
/// back to the caller as the caller wrote it.
#[derive(Debug, Clone)]
pub(crate) struct ScanUsagesPathRule {
    selector: String,
    matcher: WorkspacePathSelector,
}

impl ScanUsagesPathFilter {
    fn matches(&self, file: &ProjectFile) -> bool {
        let rel = rel_path_string(file);
        self.rules.iter().any(|rule| rule.matcher.matches(&rel))
    }

    fn summarized_paths(&self) -> (Vec<String>, Option<usize>) {
        let mut seen = HashSet::default();
        // A selector that resolved to nothing still names the scope the caller
        // asked for, so it stays listed here as written; `unmatched_paths`
        // is what says it selected no file.
        bounded_scope_paths(
            self.rules
                .iter()
                .flat_map(|rule| {
                    let paths: Vec<&str> = rule
                        .matcher
                        .scope_paths()
                        .into_iter()
                        .filter(|path| !path.is_empty())
                        .collect();
                    // Nothing displayable: an unmatched selector, or the
                    // workspace root, whose prefix is the empty string. Either
                    // way the caller's own spelling is the honest answer.
                    if paths.is_empty() {
                        vec![rule.selector.as_str()]
                    } else {
                        paths
                    }
                })
                .filter(|path| seen.insert(*path)),
        )
    }
}

/// Fit a reported selector list into the response: every entry truncated to
/// the scope path budget, the list capped, and the count left out returned
/// alongside.
///
/// A request may name hundreds of selectors, each of any length, so any list
/// echoed back has to be bounded the same way or one request's `paths` becomes
/// the whole response.
pub(crate) fn bounded_scope_paths<'a>(
    paths: impl Iterator<Item = &'a str>,
) -> (Vec<String>, Option<usize>) {
    let mut bounded = Vec::new();
    let mut total = 0usize;
    for path in paths {
        total += 1;
        if bounded.len() < SCAN_USAGES_SCOPE_PATH_LIMIT {
            bounded.push(truncate_scan_usages_scope_path(path));
        }
    }
    let omitted = total.checked_sub(bounded.len()).and_then(some_if_nonzero);
    (bounded, omitted)
}

pub(crate) fn truncate_scan_usages_scope_path(path: &str) -> String {
    if path.len() <= SCAN_USAGES_SCOPE_PATH_MAX_BYTES {
        return path.to_string();
    }
    let mut cut = SCAN_USAGES_SCOPE_PATH_MAX_BYTES;
    while !path.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &path[..cut])
}

pub(crate) fn format_invalid_path_selector(raw: &str, trimmed: &str) -> String {
    // Quote blank or whitespace-only entries so diagnostics preserve "" vs "   "
    // rather than collapsing to an invisible entry (#6492).
    if trimmed.is_empty() {
        format!("{raw:?}")
    } else {
        trimmed.to_string()
    }
}

pub(crate) fn build_scan_usages_path_filter(
    analyzer: &dyn IAnalyzer,
    paths: Option<&[String]>,
) -> BuiltScanUsagesPathFilter {
    let Some(paths) = paths else {
        return BuiltScanUsagesPathFilter {
            filter: None,
            ignored_paths: 0,
            unmatched_paths: Vec::new(),
            invalid_paths: Vec::new(),
        };
    };
    let resolver = WorkspaceFileResolver::for_analyzer(analyzer);
    let mut rules = Vec::new();
    let mut ignored_paths = 0;
    let mut unmatched_paths = Vec::new();
    let mut invalid_paths = Vec::new();
    for raw in paths {
        let selector = raw.trim().to_string();
        let matcher = resolver.classify_selector(&selector);
        match matcher {
            // Invalid entries do not widen scan_usages (reported via ignored_paths),
            // and must remain visible as failed root selectors in usage_graph (#6492).
            WorkspacePathSelector::Invalid => {
                ignored_paths += 1;
                invalid_paths.push(format_invalid_path_selector(raw, &selector));
                continue;
            }
            // Kept as a rule even though it selects nothing: dropping it would
            // widen the scope to the whole workspace, which is the opposite of
            // what the caller asked for. Refused and indeterminate selectors
            // are incomplete, not confidently empty.
            WorkspacePathSelector::Unmatched
            | WorkspacePathSelector::Refused
            | WorkspacePathSelector::Indeterminate => unmatched_paths.push(selector.clone()),
            WorkspacePathSelector::AnalyzerOwned(class) => {
                unmatched_paths.push(format!("{selector} (analyzer-owned {class} path)"))
            }
            WorkspacePathSelector::Glob(_)
            | WorkspacePathSelector::Files(_)
            | WorkspacePathSelector::Directory(_) => {}
        }
        rules.push(ScanUsagesPathRule { selector, matcher });
    }
    unmatched_paths.extend(unmatched_globs(analyzer, &rules));
    BuiltScanUsagesPathFilter {
        filter: (!rules.is_empty()).then(|| Arc::new(ScanUsagesPathFilter { rules })),
        ignored_paths,
        unmatched_paths,
        invalid_paths,
    }
}

/// The glob selectors in `rules` that no workspace path matches.
///
/// A file or directory selector proves itself while it is classified, but a
/// glob is well formed whatever it names, so the only way to learn that it
/// selects nothing is to try it against the workspace. That costs one pass
/// over the session's already-cached listing, and only when the request
/// carries a glob at all. The universe is the workspace listing rather than
/// the analyzed set on purpose: a glob that matches a file this analyzer does
/// not analyze still selected what the caller named, and absence in a file no
/// language frontend reads is not in doubt.
fn unmatched_globs(analyzer: &dyn IAnalyzer, rules: &[ScanUsagesPathRule]) -> Vec<String> {
    let mut pending: Vec<usize> = rules
        .iter()
        .enumerate()
        .filter(|(_, rule)| matches!(rule.matcher, WorkspacePathSelector::Glob(_)))
        .map(|(index, _)| index)
        .collect();
    if pending.is_empty() {
        return Vec::new();
    }
    let Ok(listing) = analyzer.project().all_files_shared() else {
        // A workspace whose listing failed cannot say what a glob matches.
        // `resolve_literal` records that failure on the request boundary; do
        // not turn it into an invented "this selector names nothing".
        return Vec::new();
    };
    for file in listing.iter() {
        if pending.is_empty() {
            break;
        }
        let rel = rel_path_string(file);
        pending.retain(|index| !rules[*index].matcher.matches(&rel));
    }
    pending
        .into_iter()
        .map(|index| rules[index].selector.clone())
        .collect()
}

pub(crate) fn serialized_char_count<T: Serialize>(value: &T) -> usize {
    serde_json::to_string(value)
        .map(|text| text.chars().count())
        .unwrap_or(0)
}

pub(crate) fn some_if_nonzero(value: usize) -> Option<usize> {
    (value > 0).then_some(value)
}

pub(crate) fn too_many_callsites_note(limit: usize) -> String {
    format!(
        "Stopped after the {limit}-callsite cap for this high-fanout symbol. Re-call with narrower `paths` or a more specific declaration; exhaustive output is intentionally suppressed for this query."
    )
}

pub(crate) fn too_many_callsites_summary_note(limit: usize) -> String {
    format!(
        "Callsite cap exceeded for this high-fanout symbol (limit {limit}); this is an incomplete summary of observed hits before stopping. Re-call with `paths` from the files list for line-level detail."
    )
}

pub(crate) fn is_full_confidence(confidence: &f64) -> bool {
    (*confidence - 1.0).abs() < f64::EPSILON
}

#[derive(Debug, Clone, Deserialize)]
pub struct ClassifyTestFilesParams {
    pub file_paths: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TestFileKind {
    Test,
    TestSupport,
    Production,
    Ambiguous,
}

impl TestFileKind {
    /// The serialized spelling, for text renderings that carry the same verdict
    /// as the JSON payload.
    pub fn label(self) -> &'static str {
        match self {
            Self::Test => "test",
            Self::TestSupport => "test_support",
            Self::Production => "production",
            Self::Ambiguous => "ambiguous",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TestFileClassification {
    pub kind: TestFileKind,
    /// Semantic runnable-test detection for the same file, reported so callers
    /// can separate file-level test surface from files that contain test code.
    pub contains_test_code: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClassifyTestFilesResult {
    pub classifications: BTreeMap<String, TestFileClassification>,
    /// Inputs that could not be resolved or classified due to incomplete evidence.
    pub unresolved: Vec<String>,
    /// Always serialized. `false` when a read behind the classification
    /// failed or was refused; `incomplete_reason` names the first recorded
    /// cause (#15918).
    pub complete: bool,
    pub incomplete_reason: Option<crate::searchtools::summaries::SummaryIncompleteReason>,
}

impl crate::searchtools::summaries::ReadCompleted for ClassifyTestFilesResult {
    fn reports_complete(&self) -> bool {
        self.complete
    }

    fn mark_read_incomplete(
        &mut self,
        reason: crate::searchtools::summaries::SummaryIncompleteReason,
    ) {
        self.complete = false;
        self.incomplete_reason.get_or_insert(reason);
    }
}

pub fn classify_test_files(
    analyzer: &dyn IAnalyzer,
    params: ClassifyTestFilesParams,
) -> Result<ClassifyTestFilesResult, String> {
    crate::result_incomplete::retry_rust_placement(
        analyzer,
        None,
        || classify_test_files_once(analyzer, params.clone()),
        |answer, detail| {
            if answer.is_ok() {
                *answer = Err(detail);
            }
        },
    )
}

fn classify_test_files_once(
    analyzer: &dyn IAnalyzer,
    params: ClassifyTestFilesParams,
) -> Result<ClassifyTestFilesResult, String> {
    use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
    let analyzer_query = AnalyzerQueryScope::new(analyzer);
    let resolver = WorkspaceFileResolver::for_analyzer(analyzer);
    let mut classifications = BTreeMap::new();
    let mut unresolved = Vec::new();
    for input in params.file_paths.iter() {
        match resolver.resolve_literal(input) {
            ResolvedFileInput::File(file)
                if brokk_bifrost_analysis::path_utils::project_path_present(
                    analyzer.project(),
                    file.rel_path(),
                ) =>
            {
                let file_scope = AnalyzerQueryScope::new(analyzer);
                let contains_test_code = analyzer.contains_tests(&file);
                if file_scope.read_completion().is_err() {
                    unresolved.push(input.clone());
                    continue;
                }
                match classify_with_test_presence(analyzer, &file, contains_test_code) {
                    Ok(classification) => {
                        classifications.insert(rel_path_string(&file), classification);
                    }
                    // Evidence gaps leave this file unclassified; other files
                    // still classify and the result reports incomplete.
                    Err(
                        reason @ (QueryReadIncomplete::SemanticEvidenceGap(_)
                        | QueryReadIncomplete::RouteEvidenceGap(_)),
                    ) => {
                        analyzer.record_query_incomplete(reason);
                        unresolved.push(input.clone());
                    }
                    Err(reason) => {
                        analyzer.record_query_incomplete(reason.clone());
                        return Err(format!("test-file classification unavailable: {reason:?}"));
                    }
                }
            }
            ResolvedFileInput::File(_)
            | ResolvedFileInput::Ambiguous(_)
            | ResolvedFileInput::NotFound(_)
            | ResolvedFileInput::AnalyzerOwned(_)
            | ResolvedFileInput::Blocked { .. } => unresolved.push(input.clone()),
        }
    }
    let mut incomplete_reason = None;
    let complete = crate::searchtools::summaries::fold_read_completion(
        &mut incomplete_reason,
        &analyzer_query,
        None,
    );
    Ok(ClassifyTestFilesResult {
        classifications,
        unresolved,
        complete,
        incomplete_reason,
    })
}

pub(crate) fn classify_resolved_test_file(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
) -> Result<TestFileClassification, String> {
    try_classify_resolved_test_file(analyzer, file).map_err(|reason| {
        analyzer.record_query_incomplete(reason.clone());
        format!("test-file classification unavailable: {reason:?}")
    })
}

fn try_classify_resolved_test_file(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
) -> Result<TestFileClassification, brokk_bifrost_analysis::analyzer::QueryReadIncomplete> {
    let contains_test_code = analyzer.contains_tests(file);
    classify_with_test_presence(analyzer, file, contains_test_code)
}

fn classify_with_test_presence(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    contains_test_code: bool,
) -> Result<TestFileClassification, brokk_bifrost_analysis::analyzer::QueryReadIncomplete> {
    let path = rel_path_string(file);
    let language = language_for_file(file);
    let path_verdict = test_paths::path_test_verdict(&path);
    let test_like =
        test_paths::is_test_like_path(&path, language) || analyzer.file_is_test_only(file)?;
    let kind = if test_like && contains_test_code {
        TestFileKind::Test
    } else if test_like {
        TestFileKind::TestSupport
    } else if path_verdict == test_paths::PathTestVerdict::ProductionRoot {
        TestFileKind::Production
    } else {
        TestFileKind::Ambiguous
    };
    Ok(TestFileClassification {
        kind,
        contains_test_code,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn selected_site_gap_message_bounds_the_listed_lines() {
        let lines = |values: &[usize]| values.iter().copied().collect::<BTreeSet<_>>();
        let message = super::selected_site_gap_message;
        assert_eq!(
            message("a.rs", "Incomplete", 1, &lines(&[7])),
            "a.rs: Incomplete (1 site at line 7)"
        );
        assert_eq!(
            message("a.rs", "Incomplete", 3, &lines(&[7])),
            "a.rs: Incomplete (3 sites at line 7)"
        );
        assert_eq!(
            message("a.rs", "Incomplete", 4, &lines(&[80, 73, 75, 73])),
            "a.rs: Incomplete (4 sites at lines 73, 75, 80)"
        );
        let ten = (1..=10).collect::<Vec<_>>();
        assert_eq!(
            message("a.rs", "Incomplete", 10, &lines(&ten)),
            "a.rs: Incomplete (10 sites at lines 1, 2, 3, 4, 5, 6, 7, 8, 9, 10)"
        );
        let twelve = (1..=12).map(|line| line * 3).collect::<Vec<_>>();
        assert_eq!(
            message("a.rs", "Incomplete", 15, &lines(&twelve)),
            "a.rs: Incomplete (15 sites across 12 lines, 3..=36; first 10: 3, 6, 9, 12, 15, 18, 21, 24, 27, 30)"
        );
    }

    mod incomplete_absence_render;

    #[path = "tests_boundary_coverage.rs"]
    mod boundary_coverage;

    use crate::searchtools::scan_usages::*;

    use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeCompleteness;

    use brokk_bifrost_analysis::analyzer::usages::inverted_edges::MAX_CALLSITES;

    use brokk_bifrost_core::analyzer::usages::inverted_edges::UsageReferenceCounts;

    use brokk_bifrost_analysis::analyzer::usages::workspace_graph::canonical_workspace_graph::CanonicalWorkspaceUsageProjectedEdge;

    use brokk_bifrost_analysis::analyzer::usages::workspace_graph::canonical_workspace_graph::SelectedWorkspaceUsageGraphProjection;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_rust_analysis::analyzer::rust::RustAnalyzer;

    use brokk_bifrost_core::analyzer::project::TestProject;

    use brokk_bifrost_analysis::test_support::AnalyzerFixture;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#5234: thread spawn failure permanently poisoned the scan pool")]
    fn usage_pool_retries_after_spawn_failure() {
        let cache = Mutex::new(None);
        let failure = get_or_build_scan_pool(&cache, || {
            rayon::ThreadPoolBuilder::new()
                .num_threads(1)
                .spawn_handler(|_| Err(std::io::ErrorKind::WouldBlock.into()))
                .build()
        });
        assert!(matches!(
            failure,
            Err(ResolutionPrepStop::Unavailable(message)) if message.contains("usage-scan thread pool")
        ));

        let pool = get_or_build_scan_pool(&cache, || {
            rayon::ThreadPoolBuilder::new().num_threads(1).build()
        })
        .expect("retry should build the pool");
        assert_eq!(pool.install(rayon::current_thread_index), Some(0));

        let reused = get_or_build_scan_pool(&cache, || panic!("cached pool should be reused"))
            .expect("cached pool");
        assert!(Arc::ptr_eq(&pool, &reused));
    }

    const MODEL_19795: &str = r#"
schema_version: 2
pack_id: bifrost.fixture.15765b
version: 1.0.0
producer: { name: engine-test-fixture, version: 1.0.0 }
language: rust
ecosystem: cargo
compatibility: { bifrost: ">=0.8.21, <1.0.0", toolchains: [] }
provenance: { source: "Original test-only model for issue 15765 location binding", revision: fixture-1 }
license: Apache-2.0
completeness: partial
safety: { generated_code_only: true, review_required: false }
shards:
  - id: locator
    activation:
      - configurations: [bifrost.fixture.15765b]
    payload:
      kind: declaration_facts
      types:
        - id: type.harness
          name: gap_probe.harness.Marker
          type_kind: struct
          visibility: public
          aliases: []
          locator: { kind: source, path: src/lib.rs, symbol: gap_probe.harness.Marker }
      members: []
      relations: []
"#;

    #[test]
    #[hardwon("#19795: a call-site location passed an empty ID to the row overlay")]
    fn call_site_location_with_model_overlay_is_not_found() {
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::semantic_model::*;
        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"gap_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "pub fn target() {}\npub fn call() { target(); }\n",
            )
            .file(".bifrost/semantic-models/locator.yaml", MODEL_19795)
            .build();
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
        let registration = register_workspace_semantic_models(
            fixture.root(),
            &catalog,
            WorkspaceSemanticModelOptions::default(),
        )
        .unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            evidence: registration.evidence,
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let ready = acquire_active_semantic_models(
            workspace.analyzer(),
            &catalog,
            None,
            &request,
            &CancellationToken::new(),
        );
        assert!(
            matches!(ready, SemanticModelRuntimeOutcome::Ready { .. }),
            "{ready:?}"
        );
        let result = scan_usages_by_location(
            workspace.analyzer(),
            ScanUsagesByLocationParams {
                targets: vec![ScanUsagesTarget {
                    path: "src/lib.rs".into(),
                    line: 2,
                    column: Some(17),
                    symbol: None,
                }],
                include_tests: false,
                paths: Some(vec!["src/lib.rs".into()]),
                include_same_owner: false,
            },
        );
        assert_eq!(
            result.results[0].status,
            ScanUsagesStatus::NotFound,
            "{result:#?}"
        );
        assert!(result.results[0].message.is_some(), "{result:#?}");
    }

    #[test]
    #[hardwon("#11385: search_symbols listed a Rust sibling test module as production")]
    fn search_symbols_excludes_a_rust_sibling_test_module() {
        use crate::inline_project::InlineTestProject;
        use crate::searchtools::navigation::{SearchSymbolsParams, search_symbols};
        use brokk_bifrost_analysis::analyzer::{SearchSymbolPatternBatch, SearchSymbolTestVerdict};

        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"sibling\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file(
                "src/lib.rs",
                "pub fn production_helper() {}\npub mod child;\n#[cfg(test)] mod inline { pub fn inline_helper() {} }\n#[cfg(test)] mod tests;\n",
            )
            .file("src/child.rs", "pub fn child_helper() {}\n")
            .file("src/tests.rs", "pub fn sibling_helper() {}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::engine_tests::ensure_test_analyzer_resolution(&analyzer);
        let patterns = SearchSymbolPatternBatch::compile(vec!["helper".into()], false, None);
        let candidates = analyzer.search_symbol_candidates(&patterns, None);
        for (name, expected) in [
            (
                "production_helper",
                SearchSymbolTestVerdict::LocalProductionNeedsFileCheck,
            ),
            (
                "child_helper",
                SearchSymbolTestVerdict::LocalProductionNeedsFileCheck,
            ),
            (
                "sibling_helper",
                SearchSymbolTestVerdict::LocalProductionNeedsFileCheck,
            ),
            ("inline_helper", SearchSymbolTestVerdict::Test),
        ] {
            let candidate = candidates
                .rows
                .iter()
                .find(|candidate| candidate.code_unit.fq_name().ends_with(&format!(".{name}")))
                .unwrap_or_else(|| panic!("missing {name}: {:?}", candidates.rows));
            assert_eq!(candidate.test_verdict, expected, "{name}");
        }
        let names = |include_tests| {
            let mut names = search_symbols(
                &analyzer,
                SearchSymbolsParams {
                    patterns: vec!["helper".to_owned()],
                    include_tests,
                    limit: 50,
                },
            )
            .files
            .into_iter()
            .flat_map(|file| file.functions)
            .map(|hit| hit.symbol.rsplit('.').next().unwrap().to_owned())
            .collect::<Vec<_>>();
            names.sort();
            names
        };
        assert_eq!(names(false), vec!["child_helper", "production_helper"]);
        assert_eq!(
            names(true),
            vec![
                "child_helper",
                "inline_helper",
                "production_helper",
                "sibling_helper"
            ]
        );
    }

    #[test]
    #[hardwon("#11385: unavailable test-file routes were classified as production")]
    fn classify_test_files_rejects_unavailable_rust_routes() {
        use crate::inline_project::InlineTestProject;

        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"classification\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", "mod part;\npub fn production() {}\n")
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

        let scope = AnalyzerQueryScope::new(&analyzer);
        let route_error = analyzer
            .file_is_test_only(&fixture.file("src/lib.rs"))
            .unwrap_err();
        assert!(matches!(route_error, brokk_bifrost_analysis::analyzer::QueryReadIncomplete::ProofStopped {
            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(
                brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustSelectedInventoryUnavailable
            ), ..
        }), "route error variant: {route_error:?}");
        drop(scope);
        let result = classify_test_files(
            &analyzer,
            ClassifyTestFilesParams {
                file_paths: vec!["src/lib.rs".to_owned()],
            },
        );
        assert!(
            result.is_err(),
            "unavailable routes must not classify a production file: {result:?}"
        );
    }

    #[test]
    #[hardwon("#11507: a Cargo [[test]] target at a custom path was classified as production")]
    fn custom_path_cargo_test_target_is_test_only() {
        use crate::inline_project::InlineTestProject;

        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"custom\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
                 [[test]]\nname = \"integration\"\npath = \"checks/integration.rs\"\n\n\
                 [[bench]]\nname = \"speed\"\npath = \"perf/speed.rs\"\nharness = false\n",
            )
            .file("src/lib.rs", "mod shared;\npub fn production() {}\n")
            .file("src/shared.rs", "pub fn shared() {}\n")
            .file(
                "checks/integration.rs",
                "mod helper;\n#[path = \"../src/shared.rs\"]\nmod shared;\nfn main() {}\n",
            )
            .file("checks/helper.rs", "pub fn helper() {}\n")
            .file("perf/speed.rs", "fn main() {}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::engine_tests::ensure_test_analyzer_resolution(&analyzer);
        let test_only = |path: &str| {
            analyzer
                .file_is_test_only(&fixture.file(path))
                .expect("complete routes")
        };
        assert!(test_only("checks/integration.rs"));
        assert!(test_only("checks/helper.rs"));
        assert!(!test_only("src/shared.rs"));
        assert!(!test_only("src/lib.rs"));
        assert!(!test_only("perf/speed.rs"));

        let result = classify_test_files(
            &analyzer,
            ClassifyTestFilesParams {
                file_paths: [
                    "checks/integration.rs",
                    "checks/helper.rs",
                    "src/shared.rs",
                    "perf/speed.rs",
                ]
                .map(str::to_owned)
                .to_vec(),
            },
        )
        .expect("classification");
        let kinds = result
            .classifications
            .iter()
            .map(|(path, classification)| (path.as_str(), classification.kind))
            .collect::<Vec<_>>();
        assert_eq!(
            kinds,
            vec![
                ("checks/helper.rs", TestFileKind::TestSupport),
                ("checks/integration.rs", TestFileKind::TestSupport),
                ("perf/speed.rs", TestFileKind::Ambiguous),
                ("src/shared.rs", TestFileKind::Ambiguous),
            ]
        );
    }

    /// A rooted `usage_graph` naming only Rust files must not make the Rust
    /// provider demand canonical Rust facts for a file the Rust adapter does
    /// not own.
    ///
    /// The native preflight walks the live mounts. A mixed-language workspace
    /// puts C++ and Python paths in the same snapshot, and reaching one of
    /// them records "canonical Rust source is absent from the live snapshot"
    /// and fails the whole request.
    #[test]
    fn rooted_rust_usage_graph_ignores_other_languages_in_a_mixed_workspace() {
        let (_temp, workspace) =
            brokk_bifrost_analysis::test_support::mixed_language_rust_workspace();
        let analyzer = workspace.analyzer();

        let graph = usage_graph(
            analyzer,
            UsageGraphParams {
                include_same_owner: false,
                include_tests: true,
                paths: Some(vec!["src/lib.rs".to_string()]),
                depth: 1,
            },
        );

        assert!(graph.complete, "{graph:#?}");
        assert!(
            graph
                .edges
                .iter()
                .any(|edge| edge.from.ends_with("caller") && edge.to.ends_with("target")),
            "{graph:#?}"
        );
        assert!(
            graph.incomplete_reasons.is_empty(),
            "a Rust-rooted request must not read a non-Rust file as a Rust source: {:?}",
            graph.incomplete_reasons
        );
    }

    #[test]
    #[hardwon(
        "8b8dd8e00072: #2772 raw semantic incompleteness discarded named resolver diagnostics"
    )]
    fn semantic_incomplete_scan_retains_hits_and_never_verifies_absence() {
        let hit = UsageHitRow {
            path: "src/lib.rs".to_string(),
            line: 2,
            column: None,
            end_line: None,
            end_column: None,
            start_offset: 10,
            end_offset: 16,
            enclosing: "caller".to_string(),
            kind: UsageHitKind::Reference,
            reason_kind: None,
            snippet: "target()".to_string(),
            confidence: 1.0,
            reference_kind: brokk_bifrost_core::analyzer::usages::model::facets_from_classified(
                None,
            ),
        };
        for (hits, status) in [
            (Vec::new(), ScanUsagesStatus::UnverifiedAbsent),
            (vec![hit], ScanUsagesStatus::Found),
        ] {
            let count = hits.len();
            let state = SymbolUsageRenderState::new(
                "target".to_string(),
                None,
                false,
                0,
                hits,
                0,
                Vec::new(),
                Some("Unresolved structured reference in another file".to_string()),
                None,
                Vec::new(),
                false,
            );
            let entry = classify_scan_usages_entry(&ScanUsagesWorkEntry::Usage {
                request: ScanUsageRequest::symbol(0, "target".to_string()),
                state,
                candidate_files_sample: None,
                target_is_method: false,
                incomplete_reason: Some(ScanUsagesIncompleteReason::SemanticAnalysis),
            });
            assert_eq!(entry.status, status);
            assert!(
                raw_reference_incomplete_reason(&entry)
                    .unwrap()
                    .contains("Unresolved structured reference"),
                "raw scans must preserve the cause of semantic incompleteness: {entry:?}"
            );
            assert_eq!(entry.total_hits, Some(count));
            assert!(!entry.completion.is_complete());
            assert_eq!(
                entry.completion.incomplete_reason(),
                Some(ScanUsagesIncompleteReason::SemanticAnalysis)
            );
            assert!(
                entry
                    .notes
                    .iter()
                    .any(|note| note.contains("Unresolved structured reference"))
            );
        }
    }

    fn selected_usage_graph_projection(
        site_lines: impl IntoIterator<Item = usize>,
        raw_truncated_inbound: Option<usize>,
        unproven_inbound: usize,
    ) -> SelectedWorkspaceUsageGraphProjection {
        let root = std::env::current_dir().expect("the test working directory must exist");
        let caller_file = ProjectFile::new(root.clone(), "src/Caller.java");
        let target_file = ProjectFile::new(root, "src/Target.java");
        let caller = CodeUnit::new(
            caller_file.clone(),
            CodeUnitType::Function,
            "fixture",
            "Caller.run",
        );
        let target = CodeUnit::new(target_file, CodeUnitType::Function, "fixture", "Target.run");
        let range = Range {
            start_byte: 0,
            end_byte: 80,
            start_line: 1,
            end_line: 3,
        };
        let catalog = WorkspaceUsageCatalog::from_declarations(
            vec![(caller.clone(), Some(range)), (target.clone(), Some(range))],
            brokk_bifrost_analysis::analyzer::i_analyzer::DeclarationInventoryCompleteness::default(
            ),
            &CancellationToken::default(),
        )
        .expect("the selected public-result fixture catalog must build");
        let mut nodes = catalog.nodes;
        let caller_index = nodes
            .iter()
            .position(|node| node.declaration_ids.contains(&caller.declaration_id()))
            .expect("the caller must be cataloged");
        let target_index = nodes
            .iter()
            .position(|node| node.declaration_ids.contains(&target.declaration_id()))
            .expect("the target must be cataloged");
        nodes[target_index].truncated_inbound = raw_truncated_inbound;
        nodes[target_index].unproven_inbound = unproven_inbound;
        let sites = site_lines
            .into_iter()
            .map(|line| (caller_file.clone(), line))
            .collect::<Vec<_>>();
        let mut raw_proven_inbound = vec![0; nodes.len()];
        raw_proven_inbound[target_index] = raw_truncated_inbound.unwrap_or(sites.len());
        SelectedWorkspaceUsageGraphProjection {
            incomplete_inventory: None,
            completeness: brokk_bifrost_analysis::analyzer::i_analyzer::DeclarationInventoryCompleteness::default(),
            relative_import_routes: Vec::new(),
            scope_obligations: Vec::new(),
            nodes,
            raw_proven_inbound,
            admitted_callers: HashSet::from_iter([caller_file]),
            skipped_callers: Default::default(),
            build_selection_unavailable: None,
            domain_discovery_failures: Vec::new(),
            unresolved_names: Some(std::collections::BTreeSet::new()),
            withheld_references: Vec::new(),
            same_owner_edges: Vec::new(),
            edges: vec![CanonicalWorkspaceUsageProjectedEdge {
                same_owner_sites: Vec::new(),
                unproven_same_owner_sites: Vec::new(),
                unproven_sites: if unproven_inbound > 0 {
                    sites.first().cloned().into_iter().collect()
                } else {
                    Vec::new()
                },
                from: caller_index,
                to: target_index,
                counts: UsageReferenceCounts {
                    calls: 1,
                    ..UsageReferenceCounts::default()
                },
                sites,
            }],
            forward_completeness: EdgeCompleteness::Complete,
            kind_projection_complete: true,
            generation: 11,
            reference_count: 1,
            projected_edge_count: 1,
            batch_count: 1,
            root_binding_metrics: ResolutionBatchMetrics::default(),
            resolved_ecosystems: vec![UsageEcosystem::Jvm],
        }
    }

    #[test]
    fn selected_public_graph_caps_exactly_after_max_distinct_lines_and_cancels_atomically() {
        let at_cap = selected_usage_graph_result(
            selected_usage_graph_projection(1..=MAX_CALLSITES, None, 0),
            true,
            &CancellationToken::default(),
        )
        .expect("the exact-cap selected public result must finish");
        assert!(at_cap.complete);
        assert_eq!(1, at_cap.edges.len());
        assert_eq!(MAX_CALLSITES, at_cap.edges[0].weight);
        assert!(at_cap.truncated_symbols.is_empty());

        let past_cap = selected_usage_graph_result(
            selected_usage_graph_projection(1..=MAX_CALLSITES + 1, None, 0),
            true,
            &CancellationToken::default(),
        )
        .expect("the over-cap selected public result must finish");
        assert!(!past_cap.complete);
        assert!(past_cap.edges.is_empty());
        assert_eq!(1, past_cap.truncated_symbols.len());
        assert_eq!(
            MAX_CALLSITES + 1,
            past_cap.truncated_symbols[0].total_callsites
        );
        assert_eq!(
            vec!["callsites_truncated"],
            past_cap
                .incomplete_reasons
                .iter()
                .map(|reason| reason.code.as_str())
                .collect::<Vec<_>>()
        );

        let cancellation = CancellationToken::default();
        cancellation.cancel();
        assert!(
            selected_usage_graph_result(
                selected_usage_graph_projection([7], None, 0),
                true,
                &cancellation,
            )
            .is_none(),
            "cancellation publishes no public graph prefix"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "924f2b098379+#23693: capping all Java calls lost the target outside the graph roots"
    )]
    fn usage_graph_reports_a_truncated_target_outside_the_roots() {
        // Java uses the FQN edge arm. The cap drops every edge to the target.
        let callsites = brokk_bifrost_analysis::analyzer::usages::inverted_edges::MAX_CALLSITES + 1;
        let mut body = String::new();
        for _ in 0..callsites {
            body.push_str("    new Target().call();\n");
        }
        let root = format!("package app; class Root {{ void run() {{\n{body}  }} }}\n");
        let fixture = AnalyzerFixture::new_for_language(
            Language::Java,
            &[
                ("app/Root.java", root.as_str()),
                (
                    "app/Target.java",
                    "package app; class Target { void call() {} }\n",
                ),
            ],
        );

        let graph = usage_graph(
            fixture.analyzer.analyzer(),
            UsageGraphParams {
                include_same_owner: false,
                include_tests: false,
                paths: Some(vec!["app/Root.java".to_string()]),
                depth: 1,
            },
        );

        assert!(
            !graph.complete,
            "a target past MAX_CALLSITES must be reported as incomplete"
        );
        assert!(
            graph
                .incomplete_reasons
                .iter()
                .any(|reason| reason.code == "callsites_truncated"),
            "the truncated target must retain its incompleteness signal: {graph:?}"
        );
        let symbol = graph
            .truncated_symbols
            .iter()
            .find(|symbol| symbol.fqn == "app.Target.call")
            .expect("capped method");
        assert_eq!(symbol.total_callsites, callsites);
        assert!(
            graph
                .nodes
                .iter()
                .any(|node| node.id == symbol.node_id && node.path == "app/Target.java")
        );
    }

    #[test]
    fn rooted_rust_usage_graph_preserves_exact_edge_sites_on_caller_thread() {
        use crate::inline_project::InlineTestProject;

        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"rooted_shadow\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file(
                "src/lib.rs",
                "pub fn left() -> usize { 1 }\npub fn right() -> usize { 2 }\npub fn caller() -> usize { left() }\n",
            )
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());

        let graph = usage_graph(
            &analyzer,
            UsageGraphParams {
                include_same_owner: false,
                include_tests: true,
                paths: Some(vec!["src/lib.rs".to_string()]),
                depth: 1,
            },
        );

        assert!(graph.complete, "rooted Rust usage graph: {graph:#?}");
        let edge = graph
            .edges
            .iter()
            .find(|edge| edge.from.ends_with(".caller") && edge.to.ends_with(".left"))
            .expect("rooted Rust graph must retain the exact caller-to-left edge");
        assert_eq!(edge.weight, 1);
        assert_eq!(
            edge.sites,
            vec![UsageGraphCallSite {
                path: "src/lib.rs".to_string(),
                line: 3,
            }]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2428: Selects a Go method by its indexed declaration start line and verifies the location query resolves the intended FQN"
    )]
    fn exact_location_selector_accepts_the_indexed_declaration_range_start() {
        let source = "package repro\n\ntype Error struct{}\n\nfunc (e *Error) Error() string { return \"\" }\n";
        let fixture = AnalyzerFixture::new_for_language(
            Language::Go,
            &[
                ("go.mod", "module example.com/repro\n"),
                ("errors.go", source),
            ],
        );

        let result = scan_usages_by_location(
            fixture.analyzer.analyzer(),
            ScanUsagesByLocationParams {
                targets: vec![ScanUsagesTarget {
                    path: "errors.go".to_string(),
                    line: 5,
                    column: Some(10),
                    symbol: Some("example.com/repro.Error.Error".to_string()),
                }],
                include_tests: false,
                paths: None,
                include_same_owner: false,
            },
        );

        assert_ne!(
            ScanUsagesStatus::NotFound,
            result.results[0].status,
            "{result:#?}"
        );
        assert_eq!(
            result.results[0].fq_name.as_deref(),
            Some("example.com/repro.Error.Error"),
            "{result:#?}"
        );
    }

    /// #2709: `analyzer.location_ranges()` returns the analyzer's 1-based
    /// stored ranges while the derived declaration-name ranges are 0-based
    /// tree-sitter rows. Before the families were normalized where they meet,
    /// an exact-selector probe at an annotated declaration's own reported
    /// start line (the annotation line) was rejected, and one line past the
    /// declaration's end was wrongly accepted.
    fn scan_location(
        fixture: &AnalyzerFixture,
        path: &str,
        line: usize,
        symbol: &str,
    ) -> ScanUsagesResult {
        scan_usages_by_location(
            fixture.analyzer.analyzer(),
            ScanUsagesByLocationParams {
                targets: vec![ScanUsagesTarget {
                    path: path.to_string(),
                    line,
                    column: None,
                    symbol: Some(symbol.to_string()),
                }],
                include_tests: false,
                paths: None,
                include_same_owner: false,
            },
        )
    }

    fn assert_annotated_declaration_range(language: Language, path: &str, source: &str) {
        let fixture = AnalyzerFixture::new_for_language(language, &[(path, source)]);
        let result = scan_location(&fixture, path, 4, "repro.Service.call");
        assert_ne!(
            ScanUsagesStatus::NotFound,
            result.results[0].status,
            "{result:#?}"
        );
        assert_eq!(
            result.results[0].fq_name.as_deref(),
            Some("repro.Service.call"),
            "{result:#?}"
        );

        let past_end = scan_location(&fixture, path, 6, "repro.Service.call");
        assert_eq!(
            ScanUsagesStatus::NotFound,
            past_end.results[0].status,
            "{past_end:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2709: Fix regression #2709: Kotlin annotated method selection accepts the reported annotation line and rejects the line beyond the declaration end"
    )]
    fn issue_2709_annotated_kotlin_declaration_resolves_at_its_reported_start_line() {
        assert_annotated_declaration_range(
            Language::Kotlin,
            "Service.kt",
            "package repro\n\nclass Service {\n    @Deprecated(\"use other\")\n    fun call() {}\n}\n",
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2709: Fix regression #2709: Java annotated method selection accepts the annotation start line and rejects a line past its declaration range"
    )]
    fn issue_2709_annotated_java_declaration_resolves_at_its_reported_start_line() {
        assert_annotated_declaration_range(
            Language::Java,
            "Service.java",
            "package repro;\n\nclass Service {\n    @Deprecated\n    void call() {}\n}\n",
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2709: Fix regression #2709: an unnamed Kotlin companion resolves at its reported declaration line despite lacking a name token"
    )]
    fn issue_2709_companion_object_resolves_at_its_declaration_line() {
        let fixture = AnalyzerFixture::new_for_language(
            Language::Kotlin,
            &[(
                "WithCompanion.kt",
                "package repro\n\nclass WithCompanion {\n    companion object {\n        fun create() {}\n    }\n}\n",
            )],
        );

        // An unnamed companion has no name token, so the declaration-range
        // fallback is the only acceptance path; its reported start line is the
        // `companion object {` line (4).
        let result = scan_location(
            &fixture,
            "WithCompanion.kt",
            4,
            "repro.WithCompanion.Companion",
        );
        assert_ne!(
            ScanUsagesStatus::NotFound,
            result.results[0].status,
            "{result:#?}"
        );
        assert_eq!(
            result.results[0].fq_name.as_deref(),
            Some("repro.WithCompanion.Companion"),
            "{result:#?}"
        );
    }

    /// The text rendering of a ranked file spells its verdict out by hand, so
    /// the two spellings must not drift from the JSON contract.
    #[test]
    #[hardwon("#1575: rendered test-file verdict diverged from its serialized value")]
    fn test_file_kind_label_matches_its_serialized_spelling() {
        for kind in [
            TestFileKind::Test,
            TestFileKind::TestSupport,
            TestFileKind::Production,
            TestFileKind::Ambiguous,
        ] {
            assert_eq!(
                serde_json::Value::String(kind.label().to_string()),
                serde_json::to_value(kind).unwrap(),
                "{kind:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#10594: a read gap left no_external_usages and verified_absent without the scan_incomplete caveat"
    )]
    fn read_gap_withdraws_same_owner_absence() {
        use crate::inline_project::InlineTestProject;
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname = \"gap\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
            .file("src/lib.rs", "#[path = \"unproven.inc\"] mod missing;\npub struct Worker;\nimpl Worker { pub fn collect_it(&self) {}\npub fn caller(&self) { self.collect_it(); } }\npub fn unused() {}\n")
            .build();
        let workspace = fixture.certified_workspace_analyzer(Default::default());
        let result = scan_usages_by_reference(
            workspace.analyzer(),
            ScanUsagesByReferenceParams {
                symbols: vec!["collect_it".into(), "unused".into()],
                include_tests: false,
                include_same_owner: false,
                paths: None,
            },
        );
        assert_eq!(result.results.len(), 2, "{result:#?}");
        for entry in &result.results {
            assert_eq!(
                entry.status,
                ScanUsagesStatus::UnverifiedAbsent,
                "{result:#?}"
            );
            assert!(
                entry
                    .absence_caveats
                    .contains(&ScanUsagesAbsenceCaveat::ScanIncomplete),
                "{result:#?}"
            );
        }
        assert!(result.summary.partial, "{result:#?}");
        assert_eq!(result.summary.no_external_usages, 0);
        assert_eq!(result.summary.verified_absent, 0);
    }

    #[test]
    #[hardwon("#10594: an outer read gap contaminated independently completed reference entries")]
    fn raw_reference_entries_ignore_unowned_outer_read_gaps() {
        let (_fixture, analyzer) = soft_deadline_partial_fixture();
        let params = ScanUsagesByLocationParams {
            targets: vec![ScanUsagesTarget {
                path: "src/target.rs".into(),
                line: 1,
                column: None,
                symbol: None,
            }],
            include_tests: true,
            paths: None,
            include_same_owner: false,
        };
        let complete = scan_usage_reference_sites_by_location(
            &analyzer,
            params.clone(),
            CancellationToken::default(),
        );
        assert!(complete[0].incomplete_reason.is_none(), "{complete:#?}");
        let query = AnalyzerQueryScope::new(&analyzer);
        let context = ScanUsagesExecutionContext::with_cancellation(CancellationToken::default());
        let (entries, scope) = scan_usages_backend_on_pool(
            &analyzer,
            query.token(),
            true,
            None,
            Vec::new(),
            vec![ScanUsageRequest::target(0, params.targets[0].clone())],
            false,
            &context,
        );
        analyzer.record_query_incomplete(
            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceGap(
                "unread external references".into(),
            ),
        );
        let raw = collect_scan_usages_reference_sites(&analyzer, entries, scope, &context);
        assert_eq!(raw.len(), 1);
        assert!(raw[0].incomplete_reason.is_none(), "{raw:#?}");
    }

    /// A crate whose caller module holds enough proved sites that a mid-scan
    /// cancellation can land after some of them are recorded.
    fn partial_scan_fixture() -> (tempfile::TempDir, RustAnalyzer) {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonicalize temp dir");
        std::fs::create_dir_all(root.join("src")).expect("create src");
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"partial\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\npath = \"src/lib.rs\"\n",
        )
        .expect("write manifest");
        std::fs::write(
            root.join("src/lib.rs"),
            "pub mod target;\npub mod caller;\n",
        )
        .expect("write lib");
        std::fs::write(
            root.join("src/target.rs"),
            "pub fn collect_it() -> i32 {\n    1\n}\n",
        )
        .expect("write target");
        let mut caller = String::from("use crate::target::collect_it;\n");
        for index in 0..60 {
            caller.push_str(&format!(
                "pub fn call_{index}() -> i32 {{\n    collect_it()\n}}\n"
            ));
        }
        std::fs::write(root.join("src/caller.rs"), caller).expect("write caller");

        let analyzer = RustAnalyzer::from_project(TestProject::new(root, Language::Rust));
        (temp, analyzer)
    }

    fn soft_deadline_partial_fixture()
    -> (crate::inline_project::BuiltInlineTestProject, RustAnalyzer) {
        use crate::inline_project::InlineTestProject;

        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"soft_budget\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file(
                "src/lib.rs",
                "pub mod target;\npub mod caller_a;\npub mod caller_b;\n",
            )
            .file("src/target.rs", "pub fn collect_it() -> i32 { 1 }\n")
            .file(
                "src/caller_a.rs",
                "use crate::target::collect_it;\npub fn call_a() -> i32 { collect_it() }\n",
            )
            .file(
                "src/caller_b.rs",
                "use crate::target::collect_it;\npub fn call_b() -> i32 { collect_it() }\n",
            )
            .build();
        // Complete usage answers require a certified Rust source listing.
        let workspace = fixture.certified_workspace_analyzer(Default::default());
        let analyzer = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
            RustAnalyzer,
        >(workspace.analyzer())
        .expect("fixture contains Rust")
        .clone();
        (fixture, analyzer)
    }

    fn scan_with(analyzer: &RustAnalyzer, cancellation: CancellationToken) -> ScanUsagesResult {
        // Interrupted scans pin a deterministic proven set at one worker.
        rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .unwrap()
            .install(|| {
                scan_usages_by_reference_with_cancellation(
                    analyzer,
                    ScanUsagesByReferenceParams {
                        symbols: vec!["collect_it".to_string()],
                        include_tests: true,
                        paths: None,
                        include_same_owner: false,
                    },
                    cancellation,
                )
            })
    }

    fn scan_location_with(
        analyzer: &RustAnalyzer,
        cancellation: CancellationToken,
    ) -> ScanUsagesResult {
        // Interrupted scans pin a deterministic proven set at one worker.
        rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .unwrap()
            .install(|| {
                scan_usages_by_location_with_cancellation(
                    analyzer,
                    ScanUsagesByLocationParams {
                        targets: vec![ScanUsagesTarget {
                            path: "src/target.rs".to_string(),
                            line: 1,
                            column: None,
                            symbol: None,
                        }],
                        include_tests: true,
                        paths: None,
                        include_same_owner: false,
                    },
                    cancellation,
                )
            })
    }

    fn assert_partial_scan_retains_proven_hits(
        complete: &ScanUsagesResult,
        partial: &ScanUsagesResult,
    ) {
        let complete_entry = &complete.results[0];
        assert_eq!(ScanUsagesStatus::Found, complete_entry.status);
        assert!(complete_entry.completion.is_complete());
        let complete_hits = complete_entry
            .total_hits
            .expect("complete scan counts hits");
        assert!(complete_hits > 0, "fixture must produce hits");

        let entry = &partial.results[0];
        assert_eq!(ScanUsagesStatus::Found, entry.status);
        assert!(!entry.completion.is_complete());
        assert_eq!(
            Some(ScanUsagesIncompleteReason::TimeBudget),
            entry.completion.incomplete_reason()
        );
        assert!(
            entry.total_hits.is_some_and(|hits| hits <= complete_hits),
            "a partial hit list cannot exceed the complete one"
        );
    }

    /// A request budget returns the first complete caller blob and marks later
    /// blobs incomplete, preserving its proven call site and retry guidance.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#1416: Runs complete and soft-deadline Rust reference scans, ensuring a partial result retains proven hits, a time-budget reason, and retry guidance"
    )]
    fn issue_1416_interrupted_scan_reports_the_sites_it_proved() {
        let (_fixture, analyzer) = soft_deadline_partial_fixture();

        let complete = scan_with(&analyzer, CancellationToken::default());
        let partial = scan_with(
            &analyzer,
            CancellationToken::soft_deadline_after_checks_for_test(7),
        );
        assert_partial_scan_retains_proven_hits(&complete, &partial);

        let entry = &partial.results[0];
        assert_eq!(
            ScanUsagesStatus::Found,
            entry.status,
            "a scan holding proved sites is not a failure"
        );
        assert!(
            entry
                .message
                .iter()
                .chain(&entry.notes)
                .any(|guidance| guidance.contains("scan_usages_by_reference")),
            "a partial result must give structured recovery guidance"
        );
        assert!(
            partial.summary.partial,
            "summary must mark the batch partial"
        );
    }

    /// Location scans follow the same budget contract and retain recovery
    /// guidance for a partial result.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#1634: Compares complete and soft-deadline location scans and verifies retained hit counts and location-specific recovery guidance"
    )]
    fn issue_1630_location_partial_scan_gives_structured_recovery_guidance() {
        let (_fixture, analyzer) = soft_deadline_partial_fixture();
        let complete = scan_location_with(&analyzer, CancellationToken::default());
        let partial = scan_location_with(
            &analyzer,
            CancellationToken::soft_deadline_after_checks_for_test(7),
        );
        assert_partial_scan_retains_proven_hits(&complete, &partial);

        let entry = &partial.results[0];
        assert!(
            entry
                .message
                .iter()
                .chain(&entry.notes)
                .any(|guidance| guidance.contains("scan_usages_by_location")),
            "a partial location result must give structured recovery guidance"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3761: Cancels before any source blob is scanned and verifies empty evidence is explicitly unverified with time-budget caveats and retry guidance"
    )]
    fn issue_3761_time_budget_before_any_blob_is_unverified_absent() {
        let (_fixture, analyzer) = soft_deadline_partial_fixture();
        let result = scan_with(
            &analyzer,
            CancellationToken::soft_deadline_after_checks_for_test(0),
        );
        let entry = &result.results[0];

        assert_eq!(
            ScanUsagesStatus::UnverifiedAbsent,
            entry.status,
            "{result:#?}"
        );
        assert!(!entry.completion.is_complete());
        assert_eq!(
            Some(ScanUsagesIncompleteReason::TimeBudget),
            entry.completion.incomplete_reason()
        );
        assert!(result.summary.partial);
        assert!(!entry.absence_caveats.is_empty());
        assert!(
            entry.message.iter().chain(&entry.notes).any(|guidance| {
                guidance.contains("wall-clock time budget")
                    && guidance.contains("scan_usages_by_reference")
            }),
            "an empty partial result must include time-budget recovery guidance: {entry:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#1416: Sweeps many cancellation points in a real Rust scan and ensures no incomplete execution can report VerifiedAbsent"
    )]
    fn issue_1416_an_incomplete_scan_never_claims_proven_absence() {
        let (_temp, analyzer) = partial_scan_fixture();

        // Whatever an interrupted scan reports, it must never be the status that
        // asserts the symbol has no callers.
        for checks in 1..=600 {
            let result = scan_with(
                &analyzer,
                CancellationToken::cancel_after_checks_for_test(checks),
            );
            let entry = &result.results[0];
            if entry.completion.is_complete() {
                continue;
            }
            assert_ne!(
                ScanUsagesStatus::VerifiedAbsent,
                entry.status,
                "an incomplete scan claimed proven absence at checks={checks}"
            );
            if entry.status == ScanUsagesStatus::UnverifiedAbsent {
                assert!(
                    entry
                        .absence_caveats
                        .contains(&ScanUsagesAbsenceCaveat::ScanIncomplete),
                    "an incomplete absence must carry the scan_incomplete caveat at checks={checks}"
                );
            }
        }
    }

    #[test]
    fn usage_graph_observes_request_cancellation_during_native_projection() {
        use brokk_bifrost_jvm_analysis::analyzer::java::JavaAnalyzer;

        use brokk_bifrost_analysis::analyzer::languages::EdgePassEntry;

        use brokk_bifrost_analysis::analyzer::languages::EdgePassId;

        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::languages::NativeWorkspaceGraphProvider;
        use std::sync::Mutex;

        struct CancellingProvider;
        static REQUEST: Mutex<Option<CancellationToken>> = Mutex::new(None);
        impl NativeWorkspaceGraphProvider for CancellingProvider {
            // This fake has no source admission.
            fn excluded_sources(
                &self,
                _analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
            ) -> brokk_bifrost_store::analyzer::store::Result<
                Vec<(brokk_bifrost_core::analyzer::model::ProjectFile, String)>,
            > {
                Ok(Vec::new())
            }
            fn id(&self) -> EdgePassId {
                EdgePassId::Java
            }
            fn project(
                &self,
                _analyzer: &dyn IAnalyzer,
                _admitted_callers: &[ProjectFile],
                cancellation: &CancellationToken,
            ) -> brokk_bifrost_store::analyzer::store::Result<
                SelectedWorkspaceUsageGraphProjectionOutcome,
            > {
                REQUEST.lock().unwrap().as_ref().unwrap().cancel();
                Ok(if cancellation.is_cancelled() {
                    SelectedWorkspaceUsageGraphProjectionOutcome::Cancelled
                } else {
                    SelectedWorkspaceUsageGraphProjectionOutcome::Unavailable(
                        "native provider received an unrelated request token".into(),
                    )
                })
            }
        }
        static PROVIDER: CancellingProvider = CancellingProvider;
        let fixture = InlineTestProject::with_language(Language::Java)
            .file("A.java", "class A { static void call() {} }")
            .build();
        let analyzer = JavaAnalyzer::new(fixture.project_dyn());
        let cancellation = CancellationToken::new();
        *REQUEST.lock().unwrap() = Some(cancellation.clone());
        let result = usage_graph_with_passes(
            &analyzer,
            UsageGraphParams {
                include_same_owner: false,
                paths: None,
                include_tests: true,
                depth: 1,
            },
            &[EdgePassEntry {
                id: EdgePassId::Java,
                ecosystem: UsageEcosystem::Jvm,
                languages: vec![Language::Java],
                backend: LanguageGraphBackend::Native(&PROVIDER),
            }],
            &cancellation,
        );
        assert!(cancellation.is_cancelled());
        assert!(!result.complete);
        assert!(result.nodes.is_empty() && result.edges.is_empty());
        assert!(
            result
                .incomplete_reasons
                .iter()
                .any(|reason| reason.code == "cancelled"),
            "{result:?}"
        );
        *REQUEST.lock().unwrap() = None;
    }

    #[test]
    fn native_graph_dispatch_reuses_files_across_depth_and_preserves_ranking_edges() {
        use brokk_bifrost_jvm_analysis::analyzer::java::JavaAnalyzer;

        use brokk_bifrost_analysis::analyzer::languages::EdgePassEntry;

        use brokk_bifrost_analysis::analyzer::languages::EdgePassId;

        use brokk_bifrost_analysis::analyzer::languages::NativeWorkspaceGraphProvider;

        use brokk_bifrost_analysis::analyzer::usages::workspace_graph::WorkspaceUsageGraphBuildOutcome;

        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::usages::workspace_graph::build_workspace_usage_graph_with_passes;
        use std::sync::Mutex;

        struct NativeChain {
            calls: Mutex<Vec<Vec<String>>>,
        }
        impl NativeWorkspaceGraphProvider for NativeChain {
            // This fake has no source admission.
            fn excluded_sources(
                &self,
                _analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
            ) -> brokk_bifrost_store::analyzer::store::Result<
                Vec<(brokk_bifrost_core::analyzer::model::ProjectFile, String)>,
            > {
                Ok(Vec::new())
            }
            fn id(&self) -> EdgePassId {
                EdgePassId::Java
            }

            fn project(
                &self,
                analyzer: &dyn IAnalyzer,
                admitted_callers: &[ProjectFile],
                cancellation: &CancellationToken,
            ) -> brokk_bifrost_store::analyzer::store::Result<
                SelectedWorkspaceUsageGraphProjectionOutcome,
            > {
                let mut files = admitted_callers
                    .iter()
                    .map(rel_path_string)
                    .collect::<Vec<_>>();
                files.sort();
                self.calls.lock().unwrap().push(files);
                let catalog = WorkspaceUsageCatalog::from_declarations(
                    analyzer
                        .all_declarations()
                        .filter(|unit| unit.is_function())
                        .map(|unit| {
                            let range = analyzer.ranges(&unit).first().copied();
                            (unit, range)
                        })
                        .collect(), brokk_bifrost_analysis::analyzer::i_analyzer::DeclarationInventoryCompleteness::default(),
                    cancellation,
                )
                .unwrap();
                let index = |name: &str| {
                    catalog
                        .nodes
                        .iter()
                        .position(|node| node.primary.identifier() == name)
                        .unwrap()
                };
                let mut edges = Vec::new();
                let mut raw_proven_inbound = vec![0; catalog.nodes.len()];
                for (caller, target) in [("start", "mid"), ("mid", "late"), ("late", "end")] {
                    let from = index(caller);
                    let to = index(target);
                    let source = catalog.nodes[from].primary.source();
                    if !admitted_callers.contains(source) {
                        continue;
                    }
                    raw_proven_inbound[to] += 1;
                    edges.push(CanonicalWorkspaceUsageProjectedEdge {
                        same_owner_sites: Vec::new(),
                        unproven_same_owner_sites: Vec::new(),
                        unproven_sites: Vec::new(),
                        from,
                        to,
                        counts: UsageReferenceCounts {
                            calls: 1,
                            ..Default::default()
                        },
                        sites: vec![(source.clone(), 1)],
                    });
                }
                let edge_count = edges.len();
                Ok(SelectedWorkspaceUsageGraphProjectionOutcome::Complete(
                    SelectedWorkspaceUsageGraphProjection {
                        incomplete_inventory: None,
                        completeness: brokk_bifrost_analysis::analyzer::i_analyzer::DeclarationInventoryCompleteness::default(),
                        relative_import_routes: Vec::new(),
                        scope_obligations: Vec::new(),
                        nodes: catalog.nodes,
                        edges,
                        same_owner_edges: Vec::new(),
                        raw_proven_inbound,
                        admitted_callers: HashSet::from_iter(admitted_callers.iter().cloned()),
                        skipped_callers: Default::default(),
                        build_selection_unavailable: None,
                        domain_discovery_failures: Vec::new(),
                        unresolved_names: Some(std::collections::BTreeSet::new()),
                        withheld_references: Vec::new(),
                        forward_completeness: EdgeCompleteness::Complete,
                        kind_projection_complete: true,
                        generation: analyzer.project().analysis_generation(),
                        reference_count: edge_count,
                        projected_edge_count: edge_count,
                        batch_count: 1,
                        root_binding_metrics: ResolutionBatchMetrics::default(),
                        resolved_ecosystems: vec![UsageEcosystem::Jvm],
                    },
                ))
            }
        }
        static PROVIDER: NativeChain = NativeChain {
            calls: Mutex::new(Vec::new()),
        };
        struct UnavailableDependency;
        impl NativeWorkspaceGraphProvider for UnavailableDependency {
            // This fake has no source admission.
            fn excluded_sources(
                &self,
                _analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
            ) -> brokk_bifrost_store::analyzer::store::Result<
                Vec<(brokk_bifrost_core::analyzer::model::ProjectFile, String)>,
            > {
                Ok(Vec::new())
            }
            fn id(&self) -> EdgePassId {
                EdgePassId::Java
            }

            fn project(
                &self,
                analyzer: &dyn IAnalyzer,
                admitted_callers: &[ProjectFile],
                cancellation: &CancellationToken,
            ) -> brokk_bifrost_store::analyzer::store::Result<
                SelectedWorkspaceUsageGraphProjectionOutcome,
            > {
                if admitted_callers
                    .iter()
                    .any(|file| file.rel_path() == std::path::Path::new("B.java"))
                {
                    Ok(SelectedWorkspaceUsageGraphProjectionOutcome::Unavailable(
                        "fixture dependency unavailable".into(),
                    ))
                } else {
                    PROVIDER.project(analyzer, admitted_callers, cancellation)
                }
            }
        }
        static UNAVAILABLE: UnavailableDependency = UnavailableDependency;
        let fixture = InlineTestProject::with_language(Language::Java)
            .file("A.java", "class A { static void start() { B.mid(); } }\n")
            .file(
                "B.java",
                "class B { static void mid() { late(); } static void late() { C.end(); } }\n",
            )
            .file("C.java", "class C { static void end() {} }\n")
            .build();
        let analyzer = JavaAnalyzer::new(fixture.project_dyn());
        let passes = [EdgePassEntry {
            id: EdgePassId::Java,
            ecosystem: UsageEcosystem::Jvm,
            languages: vec![Language::Java],
            backend: LanguageGraphBackend::Native(&PROVIDER),
        }];
        PROVIDER.calls.lock().unwrap().clear();
        let public = usage_graph_with_passes(
            &analyzer,
            UsageGraphParams {
                include_same_owner: false,
                paths: Some(vec!["A.java".into()]),
                include_tests: true,
                depth: 3,
            },
            &passes,
            &CancellationToken::default(),
        );
        assert!(public.complete, "{:?}", public.incomplete_reasons);
        assert_eq!(public.edges.len(), 3);
        assert_eq!(
            *PROVIDER.calls.lock().unwrap(),
            vec![vec!["A.java".to_string()], vec!["B.java".to_string()]]
        );

        PROVIDER.calls.lock().unwrap().clear();
        let WorkspaceUsageGraphBuildOutcome::Complete(ranking) =
            build_workspace_usage_graph_with_passes(
                &analyzer,
                WorkspaceUsageCatalog::build(&analyzer),
                &BTreeSet::from([UsageEcosystem::Jvm]),
                &CancellationToken::default(),
                &passes,
            )
        else {
            panic!("complete native inventory must build a ranking graph");
        };
        assert_eq!(ranking.edges.len(), 3);
        assert_eq!(
            *PROVIDER.calls.lock().unwrap(),
            vec![vec![
                "A.java".to_string(),
                "B.java".to_string(),
                "C.java".to_string()
            ]]
        );
        let ranked_pairs = ranking
            .edges
            .iter()
            .map(|edge| {
                (
                    &ranking.nodes[edge.from].key.id,
                    &ranking.nodes[edge.to].key.id,
                )
            })
            .collect::<BTreeSet<_>>();
        let public_pairs = public
            .edges
            .iter()
            .map(|edge| (&edge.from_id, &edge.to_id))
            .collect::<BTreeSet<_>>();
        assert_eq!(ranked_pairs, public_pairs);

        let cancellation = CancellationToken::default();
        cancellation.cancel();
        assert!(matches!(
            build_workspace_usage_graph_with_passes(
                &analyzer,
                WorkspaceUsageCatalog::build(&analyzer),
                &BTreeSet::from([UsageEcosystem::Jvm]),
                &cancellation,
                &passes,
            ),
            WorkspaceUsageGraphBuildOutcome::Cancelled
        ));
        assert_eq!(
            PROVIDER.calls.lock().unwrap().len(),
            1,
            "cancelled admission never invokes a provider"
        );

        let failed = usage_graph_with_passes(
            &analyzer,
            UsageGraphParams {
                include_same_owner: false,
                paths: Some(vec!["A.java".into()]),
                include_tests: true,
                depth: 3,
            },
            &[EdgePassEntry {
                id: EdgePassId::Java,
                ecosystem: UsageEcosystem::Jvm,
                languages: vec![Language::Java],
                backend: LanguageGraphBackend::Native(&UNAVAILABLE),
            }],
            &CancellationToken::default(),
        );
        assert!(!failed.complete);
        assert!(
            failed.nodes.is_empty() && failed.edges.is_empty(),
            "operational failure discards the earlier successful layer"
        );
        assert!(
            failed
                .incomplete_reasons
                .iter()
                .any(|reason| reason.message.contains("fixture dependency unavailable"))
        );
    }

    #[test]
    fn selected_public_graph_preserves_sites_and_ignores_the_raw_ranking_cap() {
        let projection = selected_usage_graph_projection([9, 7, 7], Some(MAX_CALLSITES + 1), 1);
        let result = selected_usage_graph_result(projection, true, &CancellationToken::default())
            .expect("an uncancelled selected public result must finish");

        assert!(!result.complete, "unproven rows make absence inconclusive");
        assert!(
            !result.edges[0].proven,
            "a proven site cannot hide an unproven site on the same edge"
        );
        assert_eq!(1, result.edges.len());
        assert_eq!(2, result.edges[0].weight);
        assert_eq!(
            vec![
                UsageGraphCallSite {
                    path: "src/Caller.java".to_string(),
                    line: 7,
                },
                UsageGraphCallSite {
                    path: "src/Caller.java".to_string(),
                    line: 9,
                },
            ],
            result.edges[0].sites
        );
        assert!(result.truncated_symbols.is_empty());
        assert_eq!(
            vec!["unproven_reference_edges"],
            result
                .incomplete_reasons
                .iter()
                .map(|reason| reason.code.as_str())
                .collect::<Vec<_>>()
        );
        assert!(result.nodes.windows(2).all(|nodes| {
            (&nodes[0].language, &nodes[0].fqn, &nodes[0].id)
                < (&nodes[1].language, &nodes[1].fqn, &nodes[1].id)
        }));
    }

    #[test]
    #[hardwon("556c42b478b1: #7272 native Python point budget discarded later caller files")]
    fn batch_reference_sites_preserve_files_beyond_interactive_limit() {
        let mut sources = vec![(
            "app.py".to_string(),
            "def target():\n    pass\n".to_string(),
        )];
        for index in 0..25 {
            sources.push((
                format!("caller_{index:02}.py"),
                "from app import target\n\ndef call():\n".to_string() + &"    target()\n".repeat(5),
            ));
        }
        let files: Vec<_> = sources
            .iter()
            .map(|(path, source)| (path.as_str(), source.as_str()))
            .collect();
        let fixture = AnalyzerFixture::new_for_language(Language::Python, &files);
        let analyzer = fixture.analyzer.analyzer();
        let params = ScanUsagesByLocationParams {
            targets: vec![ScanUsagesTarget {
                path: "app.py".to_string(),
                line: 1,
                column: None,
                symbol: None,
            }],
            include_tests: true,
            paths: None,
            include_same_owner: false,
        };
        let interactive = scan_usages_by_location(analyzer, params.clone());
        assert_eq!(
            interactive.results[0].rendering,
            Some(UsageRendering::Summary)
        );
        assert!(
            interactive.results[0].files_truncated.is_some(),
            "{interactive:?}"
        );
        let raw =
            scan_usage_reference_sites_by_location(analyzer, params, CancellationToken::default());
        assert_eq!(raw.len(), 1);
        // Scope is not a reference loss. Preserve independent losses and keep
        // this scan's budget checks separate from its complete positive sites.
        let reason = raw[0].incomplete_reason.as_deref().unwrap_or_default();
        assert!(!reason.contains("python_environment_open"), "{raw:?}");
        assert!(!reason.contains("budget_exceeded"), "{raw:?}");
        assert!(!reason.contains("session_stopped"), "{raw:?}");
        assert!(!reason.contains("scan_limit"), "{raw:?}");
        assert_eq!(raw[0].files.len(), 25, "{raw:?}");
        for (index, file) in raw[0].files.iter().enumerate() {
            assert_eq!(file.path, format!("caller_{index:02}.py"));
            assert_eq!(file.hits, file.lines.len());
            assert!((4..=8).all(|line| file.lines.contains(&line)), "{file:?}");
        }
    }

    #[test]
    fn rooted_usage_graph_never_scans_the_workspace_declaration_inventory() {
        let fixture = AnalyzerFixture::new_for_language(
            Language::Java,
            &[
                (
                    "app/Root.java",
                    "package app; class Root { void run() { new Target().call(); } }\n",
                ),
                (
                    "app/Target.java",
                    "package app; class Target { void call() {} }\n",
                ),
                (
                    "app/Unrelated.java",
                    "package app; class Unrelated { void unused() {} }\n",
                ),
            ],
        );
        let analyzer = fixture.analyzer.analyzer();
        analyzer
            .test_hooks()
            .reset_full_declaration_scan_count_for_test();

        let graph = usage_graph(
            analyzer,
            UsageGraphParams {
                include_same_owner: false,
                include_tests: false,
                paths: Some(vec!["app/Root.java".to_string()]),
                depth: 1,
            },
        );

        assert!(
            graph
                .edges
                .iter()
                .any(|edge| edge.from == "app.Root.run" && edge.to == "app.Target.call"),
            "the bounded graph must still resolve its direct endpoint"
        );
        assert_eq!(
            analyzer.test_hooks().full_declaration_scan_count_for_test(),
            0,
            "a rooted usage graph must not hydrate the workspace declaration inventory"
        );
    }

    #[test]
    fn go_import_infos_for_files_batches_instead_of_defaulting_to_none() {
        let fixture = AnalyzerFixture::new_for_language(
            Language::Go,
            &[
                ("go.mod", "module example.com/repro\n"),
                ("helpers/alpha.go", "package helpers\n\nfunc Alpha() {}\n"),
                (
                    "caller/main.go",
                    "package caller\n\nimport \"example.com/repro/helpers\"\n\nfunc Run() {\n\thelpers.Alpha()\n}\n",
                ),
            ],
        );
        let analyzer = fixture.analyzer.analyzer();
        let files: Vec<ProjectFile> = analyzer
            .analyzed_files()
            .into_iter()
            .filter(|file| {
                let path = rel_path_string(file);
                path == "helpers/alpha.go" || path == "caller/main.go"
            })
            .collect();
        assert_eq!(
            files.len(),
            2,
            "the fixture's two Go files must both be analyzed"
        );

        let provider = analyzer
            .import_analysis_provider()
            .expect("GoAnalyzer must expose an ImportAnalysisProvider");

        // Before this fix, Go fell through to the trait's `None` default here,
        // forcing find_direct_importers_with_cancellation to call
        // `import_info_of` once per file inside its per-candidate parallel
        // loop instead of one batched store read (bifrost#15).
        let batched = provider
            .import_infos_for_files(&files)
            .expect("Go must implement the batched import-facts read, not fall back to None");
        assert_eq!(
            batched.len(),
            2,
            "the batch must return an entry for every requested file"
        );

        let caller = files
            .iter()
            .find(|file| rel_path_string(file) == "caller/main.go")
            .expect("caller/main.go must be in the fixture");
        let caller_imports = batched
            .get(caller)
            .expect("caller/main.go must have a batched entry");
        assert!(
            caller_imports
                .iter()
                .any(|info| info.raw_snippet.contains("example.com/repro/helpers")),
            "the batched import facts for caller/main.go must include its real import, got {caller_imports:?}"
        );

        let helpers = files
            .iter()
            .find(|file| rel_path_string(file) == "helpers/alpha.go")
            .expect("helpers/alpha.go must be in the fixture");
        assert!(
            batched
                .get(helpers)
                .expect("helpers/alpha.go must have a batched entry")
                .is_empty(),
            "helpers/alpha.go declares no imports of its own"
        );
    }

    #[test]
    fn native_graph_retains_ambiguous_candidates_without_incumbent_fallback() {
        let fixture = AnalyzerFixture::new_for_language(
            Language::Go,
            &[
                ("go.mod", "module example.com/repro\n"),
                // Duplicate declarations make each target genuinely
                // ambiguous. Native projection must retain both exact target
                // identities for every imported call.
                ("dup/a.go", "package dup\n\nfunc Widget() {}\n"),
                ("dup/b.go", "package dup\n\nfunc Widget() {}\n"),
                ("dup2/a.go", "package dup2\n\nfunc Gadget() {}\n"),
                ("dup2/b.go", "package dup2\n\nfunc Gadget() {}\n"),
                ("dup3/a.go", "package dup3\n\nfunc Sprocket() {}\n"),
                ("dup3/b.go", "package dup3\n\nfunc Sprocket() {}\n"),
                (
                    "caller/main.go",
                    "package caller\n\nimport (\n\t\"example.com/repro/dup\"\n\t\"example.com/repro/dup2\"\n\t\"example.com/repro/dup3\"\n)\n\nfunc RunMany() {\n\tdup.Widget()\n\tdup.Widget()\n\tdup2.Gadget()\n\tdup2.Gadget()\n\tdup3.Sprocket()\n\tdup3.Sprocket()\n}\n",
                ),
            ],
        );
        let analyzer = fixture.analyzer.analyzer();

        // Read through this exact analyzer instance's own test-hook counter,
        // not a process-wide static: a static here was inflated by any other
        // test calling resolve_definition_batch_with_source concurrently
        // (issue #3010).
        analyzer
            .test_hooks()
            .reset_resolve_definition_batch_with_source_call_count_for_test();
        // This is a native-provider control, independent of the production
        // backend selected for Go's staged graph rollout.
        let graph = usage_graph_with_passes(
            analyzer,
            UsageGraphParams {
                include_same_owner: false,
                include_tests: false,
                paths: None,
                depth: 1,
            },
            &[brokk_bifrost_analysis::analyzer::languages::EdgePassEntry {
                id: brokk_bifrost_analysis::analyzer::languages::EdgePassId::Go,
                ecosystem: UsageEcosystem::Go,
                languages: vec![Language::Go],
                backend: brokk_bifrost_analysis::analyzer::languages::LanguageGraphBackend::Native(
                    &brokk_bifrost_go_analysis::analyzer::go::native_graph::GoNativeWorkspaceGraphProvider,
                ),
            }],
            &CancellationToken::default(),
        );
        let calls = analyzer
            .test_hooks()
            .resolve_definition_batch_with_source_call_count_for_test();

        // The native graph route resolves each ambiguous reference to both
        // exact declarations without invoking the incumbent source fallback.
        assert_eq!(
            calls, 0,
            "native graph projection must not call resolve_definition_batch_with_source"
        );
        for (target, first_path, second_path) in [
            ("example.com/repro/dup.Widget", "dup/a.go", "dup/b.go"),
            ("example.com/repro/dup2.Gadget", "dup2/a.go", "dup2/b.go"),
            ("example.com/repro/dup3.Sprocket", "dup3/a.go", "dup3/b.go"),
        ] {
            let edges = graph
                .edges
                .iter()
                .filter(|edge| edge.from == "example.com/repro/caller.RunMany" && edge.to == target)
                .collect::<Vec<_>>();
            assert_eq!(
                edges.len(),
                2,
                "both {target} candidates must be edges: {graph:#?}"
            );
            let mut paths = edges
                .iter()
                .map(|edge| {
                    graph
                        .nodes
                        .iter()
                        .find(|node| node.id == edge.to_id)
                        .expect("edge target has a graph node")
                        .path
                        .clone()
                })
                .collect::<Vec<_>>();
            paths.sort_unstable();
            assert_eq!(paths, [first_path, second_path], "{target}: {graph:#?}");
        }
    }

    #[test]
    fn prefetch_definitions_reaches_the_go_analyzer_through_the_ianalyzer_trait() {
        let fixture = AnalyzerFixture::new_for_language(
            Language::Go,
            &[
                ("go.mod", "module example.com/repro\n"),
                ("helpers/alpha.go", "package helpers\n\nfunc Alpha() {}\n"),
                ("helpers/beta.go", "package helpers\n\nfunc Beta() {}\n"),
            ],
        );
        let analyzer = fixture.analyzer.analyzer();
        let names = ["Alpha", "Beta"]
            .map(|name| format!("example.com/repro/helpers.{name}"))
            .to_vec();

        let scope = std::sync::Arc::new(
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryContext::default(),
        );
        let scope_attribution = scope.enter();
        analyzer.begin_query(&scope);
        analyzer
            .test_hooks()
            .reset_definition_candidates_query_count_for_test();
        analyzer
            .test_hooks()
            .reset_definition_prefetch_batch_count_for_test();

        // usage_graph() only has `&dyn IAnalyzer`, so the batched prefetch it
        // calls before resolving structural-exact sites must actually reach
        // GoAnalyzer's inner analyzer through the trait, not silently no-op
        // against the trait's own default (bifrost#15).
        IAnalyzer::prefetch_definitions(analyzer, &names);
        assert_eq!(
            analyzer
                .test_hooks()
                .definition_prefetch_batch_count_for_test(),
            1,
            "one batched prefetch call through the IAnalyzer trait must reach \
             GoAnalyzer's inner analyzer"
        );

        for name in &names {
            assert_eq!(
                analyzer.definitions(name).count(),
                1,
                "{name} must resolve to its declaration after the trait-level prefetch"
            );
        }
        assert_eq!(
            analyzer
                .test_hooks()
                .definition_candidates_query_count_for_test(),
            0,
            "a name warmed by prefetch_definitions must not fall back to a point lookup"
        );
        analyzer.end_query(&scope);
        drop(scope_attribution);
    }

    #[test]
    fn prefetch_fqn_in_language_resolves_many_names_in_one_relational_store_call() {
        let fixture = AnalyzerFixture::new_for_language(
            Language::Go,
            &[
                ("go.mod", "module example.com/repro\n"),
                ("helpers/alpha.go", "package helpers\n\nfunc Alpha() {}\n"),
                ("helpers/beta.go", "package helpers\n\nfunc Beta() {}\n"),
                ("helpers/gamma.go", "package helpers\n\nfunc Gamma() {}\n"),
                ("helpers/delta.go", "package helpers\n\nfunc Delta() {}\n"),
            ],
        );
        let analyzer = fixture.analyzer.analyzer();
        let names = ["Alpha", "Beta", "Gamma", "Delta"]
            .map(|name| format!("example.com/repro/helpers.{name}"))
            .to_vec();
        let definitions = AnalyzerDefinitionLookup::new(analyzer, Language::None);

        analyzer
            .test_hooks()
            .reset_relational_definition_batch_call_count_for_test();
        definitions.prefetch_fqn_in_language(Language::Go, &names);

        // Four distinct cross-package names in one language: resolving them
        // one at a time takes 8 round trips (an exact-name attempt plus an
        // identifier-candidate fallback per name, since a package-qualified
        // reference like this misses the exact-name store index). Batching
        // both phases collapses that to one round trip per phase regardless
        // of how many distinct names a `usage_graph` request resolves
        // (bifrost#15).
        assert_eq!(
            analyzer
                .test_hooks()
                .relational_definition_batch_call_count_for_test(),
            2,
            "prefetching four names in one language must batch both the exact-name attempt \
             and the identifier-candidate fallback into one round trip each"
        );

        for name in &names {
            assert_eq!(
                definitions.fqn_in_language(name, Language::Go).len(),
                1,
                "{name} must resolve to its declaration after the prefetch populated the cache"
            );
        }
        assert_eq!(
            analyzer
                .test_hooks()
                .relational_definition_batch_call_count_for_test(),
            2,
            "a cache hit after the prefetch must not issue another store round trip"
        );
    }

    #[test]
    #[hardwon(
        "#6492: build_scan_usages_path_filter dropped blank and invalid selectors without a trace"
    )]
    fn build_scan_usages_path_filter_tracks_invalid_unmatched_and_empty_selectors() {
        let (_temp, workspace) =
            brokk_bifrost_analysis::test_support::mixed_language_rust_workspace();
        let analyzer = workspace.analyzer();

        let omitted = build_scan_usages_path_filter(analyzer, None);
        assert!(omitted.filter.is_none());
        assert_eq!(omitted.ignored_paths, 0);
        assert!(omitted.unmatched_paths.is_empty());
        assert!(omitted.invalid_paths.is_empty());

        let empty = build_scan_usages_path_filter(analyzer, Some(&[]));
        assert!(empty.filter.is_none());
        assert_eq!(empty.ignored_paths, 0);
        assert!(empty.unmatched_paths.is_empty());
        assert!(empty.invalid_paths.is_empty());

        let invalid_input = vec!["".to_string(), "   ".to_string(), "[".to_string()];
        let invalid_only = build_scan_usages_path_filter(analyzer, Some(&invalid_input));
        assert!(invalid_only.filter.is_none());
        assert_eq!(invalid_only.ignored_paths, 3);
        assert!(invalid_only.unmatched_paths.is_empty());
        assert_eq!(
            invalid_only.invalid_paths,
            vec!["\"\"".to_string(), "\"   \"".to_string(), "[".to_string()]
        );

        let mixed_input = vec![
            "src/lib.rs".to_string(),
            "".to_string(),
            "[".to_string(),
            "missing.rs".to_string(),
        ];
        let mixed = build_scan_usages_path_filter(analyzer, Some(&mixed_input));
        let filter = mixed
            .filter
            .as_ref()
            .expect("valid selector should remain active in mixed filter");
        assert!(filter.matches(&ProjectFile::new(analyzer.project().root(), "src/lib.rs")));
        assert!(!filter.matches(&ProjectFile::new(
            analyzer.project().root(),
            "scripts/build.py"
        )));
        assert_eq!(mixed.ignored_paths, 2);
        assert_eq!(mixed.unmatched_paths, vec!["missing.rs".to_string()]);
        assert_eq!(
            mixed.invalid_paths,
            vec!["\"\"".to_string(), "[".to_string()]
        );
    }

    #[test]
    #[hardwon("#6492: unavailable_usage_graph_result must keep blank and invalid path diagnostics")]
    fn unavailable_usage_graph_result_preserves_path_diagnostics() {
        let (_temp, workspace) =
            brokk_bifrost_analysis::test_support::mixed_language_rust_workspace();
        let analyzer = workspace.analyzer();

        let mixed = unavailable_usage_graph_result(
            analyzer,
            &UsageGraphPathDiagnostics {
                unmatched_paths: vec!["missing.rs".to_string()],
                invalid_paths: vec!["\"\"".to_string(), "[".to_string()],
            },
            "cancelled",
            "usage graph was cancelled".to_string(),
        );
        assert!(!mixed.complete);
        assert!(
            mixed
                .incomplete_reasons
                .iter()
                .any(|reason| reason.code == "cancelled")
        );
        let unmatched_messages: Vec<&str> = mixed
            .incomplete_reasons
            .iter()
            .filter(|reason| reason.code == "unmatched_paths")
            .map(|reason| reason.message.as_str())
            .collect();
        assert_eq!(unmatched_messages.len(), 2, "{unmatched_messages:?}");
        assert!(unmatched_messages[0].contains("missing.rs"));
        assert!(unmatched_messages[1].contains("\"\", ["));
    }
    #[cfg(unix)]
    #[test]
    #[hardwon("#22312: rooted Go graphs carry hiding listing omissions into public reasons")]
    fn rooted_go_usage_graph_reports_live_listing_omission() {
        use brokk_bifrost_core::analyzer::project::{FilesystemProject, Project};
        use std::sync::Arc;
        for (name, hides) in [("hidden.go", true), ("README.md", false)] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path();
            std::fs::create_dir(root.join("real")).unwrap();
            std::fs::write(root.join("go.mod"), "module example.com/app\n\ngo 1.22\n").unwrap();
            std::fs::write(
                root.join("main.go"),
                "package app\nfunc Main() { Helper() }\nfunc Helper() {}\n",
            )
            .unwrap();
            std::fs::write(
                root.join("real").join(name),
                if hides { "package hidden\n" } else { "docs\n" },
            )
            .unwrap();
            std::os::unix::fs::symlink("real", root.join("linked")).unwrap();
            assert!(
                std::process::Command::new("git")
                    .args(["init", "--quiet"])
                    .current_dir(root)
                    .status()
                    .unwrap()
                    .success()
            );
            let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root).unwrap());
            let go = brokk_bifrost_go_analysis::analyzer::go::GoAnalyzer::new(Arc::clone(&project));
            brokk_bifrost_go_analysis::analyzer::persist_live_go_sources_for_test(&go);
            let discovery = brokk_bifrost_go_analysis::analyzer::go::dependency_discovery::discover_go_packages(
                &brokk_bifrost_core::analyzer::config::AnalyzerConfig::default().go,
                project.as_ref(),
                &brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits::default(),
                None,
            );
            go.record_build_selection(&discovery).unwrap();
            let graph = usage_graph(
                &go,
                UsageGraphParams {
                    include_same_owner: false,
                    include_tests: true,
                    paths: Some(vec!["main.go".into()]),
                    depth: 1,
                },
            );
            assert!(!graph.edges.is_empty(), "{graph:#?}");
            let reason = graph
                .incomplete_reasons
                .iter()
                .find(|reason| reason.code == "source_inventory_incomplete");
            if hides {
                assert!(!graph.complete, "{graph:#?}");
                assert!(
                    reason.is_some_and(|reason| reason.message.contains("linked")),
                    "{graph:#?}"
                );
            } else {
                assert!(graph.complete, "{graph:#?}");
                assert!(reason.is_none(), "{graph:#?}");
            }
        }
    }
    #[test]
    #[hardwon("#22312: bounded Go listings do not invent a live inventory omission reason")]
    fn rooted_go_usage_graph_bounded_listing_has_no_opaque_reason() {
        use brokk_bifrost_analysis::revision_input::image::{
            RevisionImageProject, RevisionObjectDatabase,
            bounded_listing::{BoundedSets, GitTreeResolver},
        };
        use brokk_bifrost_core::analyzer::project::{
            BoundedTreeOmission, Project, WorkspaceFileOmission, WorkspaceFileOmissionReason,
        };
        use brokk_bifrost_core::analyzer::tree_identity::HostExternalContext;
        use std::sync::Arc;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::write(root.join("go.mod"), "module example.com/app\n\ngo 1.22\n").unwrap();
        std::fs::write(
            root.join("main.go"),
            "package app\nfunc Main() { Helper() }\nfunc Helper() {}\n",
        )
        .unwrap();
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let manifest = db
            .write_blob(b"module example.com/app\n\ngo 1.22\n")
            .unwrap();
        let main = db
            .write_blob(b"package app\nfunc Main() { Helper() }\nfunc Helper() {}\n")
            .unwrap();
        let omitted = db.write_blob(b"package extra\n").unwrap();
        let mut tree = Vec::new();
        for (name, oid) in [
            ("extra.go", omitted),
            ("go.mod", manifest),
            ("main.go", main),
        ] {
            tree.extend_from_slice(format!("100644 {name}\0").as_bytes());
            tree.extend_from_slice(oid.as_bytes());
        }
        let tree_oid = db.write_object(git2::ObjectType::Tree, &tree).unwrap();
        // A resolver over the tree certifies the bounded listing, as the diff
        // image builder does.
        let record =
            BoundedTreeOmission::new(tree_oid, ["go.mod".to_owned(), "main.go".to_owned()]);
        let resolver = GitTreeResolver::open(
            Arc::clone(&db),
            BoundedSets {
                tree: tree_oid,
                materialized: Arc::clone(record.materialized()),
                overlay_present: Arc::clone(record.overlay_present()),
                overlay_absent: Arc::clone(record.overlay_absent()),
                digest: record.digest(),
            },
        )
        .unwrap();
        let project: Arc<dyn Project> = Arc::new(
            RevisionImageProject::from_bounded_tree(
                db,
                tree_oid.into(),
                root.to_path_buf(),
                vec![("go.mod".into(), manifest), ("main.go".into(), main)],
                vec![WorkspaceFileOmission {
                    path: Default::default(),
                    reason: WorkspaceFileOmissionReason::BoundedTree,
                    link_target: None,
                    bounded: Some(Arc::new(record.with_resolver(Arc::new(resolver)))),
                    directory_entries: None,
                }],
                HostExternalContext::default(),
                None,
            )
            .unwrap(),
        );
        assert!(project.configuration_listing_omissions_complete());
        let go = brokk_bifrost_go_analysis::analyzer::go::GoAnalyzer::new(Arc::clone(&project));
        brokk_bifrost_go_analysis::analyzer::persist_live_go_sources_for_test(&go);
        let discovery =
            brokk_bifrost_go_analysis::analyzer::go::dependency_discovery::discover_go_packages(
                &brokk_bifrost_core::analyzer::config::AnalyzerConfig::default().go,
                project.as_ref(),
                &brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits::default(),
                None,
            );
        go.record_build_selection(&discovery).unwrap();
        let graph = usage_graph(
            &go,
            UsageGraphParams {
                include_same_owner: false,
                include_tests: true,
                paths: Some(vec!["main.go".into()]),
                depth: 1,
            },
        );
        assert!(!graph.edges.is_empty(), "{graph:#?}");
        assert!(
            graph
                .incomplete_reasons
                .iter()
                .all(|reason| reason.code != "source_inventory_incomplete"),
            "{graph:#?}"
        );
    }

    /// One Go workspace for the selected-line tests. `use.go` holds one probe
    /// per line, so a test selects a probe by the text on its line.
    fn selected_go_lines_fixture() -> AnalyzerFixture {
        let fixture = AnalyzerFixture::new(&[
            ("go.mod", "module example.test/calls\n\ngo 1.22\n"),
            ("lib/lib.go", SELECTED_GO_LIB),
            (
                "app/helper.go",
                "package app\n\nfunc helper() int { return 1 }\n",
            ),
            ("app/use.go", SELECTED_GO_USE),
        ]);
        let analyzer = fixture.analyzer.analyzer();
        let go = selected_go(analyzer);
        brokk_bifrost_go_analysis::analyzer::persist_live_go_sources_for_test(go);
        let discovery =
            brokk_bifrost_go_analysis::analyzer::go::dependency_discovery::discover_go_packages(
                &AnalyzerConfig::default().go,
                analyzer.project(),
                &brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits::default(),
                None,
            );
        go.record_build_selection(&discovery).unwrap();
        fixture
    }

    fn selected_go(
        analyzer: &dyn IAnalyzer,
    ) -> &brokk_bifrost_go_analysis::analyzer::go::GoAnalyzer {
        brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer(analyzer)
            .expect("Go delegate")
    }

    const SELECTED_GO_LIB: &str = r#"package lib

type Inner struct{}

func (Inner) Promoted() {}

type Widget struct {
	Inner
	Fn func()
}

func (Widget) Method()     {}
func (w Widget) Self() Widget { return w }

type Doer interface{ Do() }
type MyType int

var Fn = func() {}
var Fns []func(int)

func Target()             {}
func Make() func()        { return nil }
func Gen[T any](value T)  {}
"#;

    const SELECTED_GO_USE: &str = r#"package app

import (
	"fmt"
	"io"
	"os"
	"sync"

	"example.test/calls/lib"
)

type Alias = lib.Widget

type Holder struct {
	lib.Doer
	once sync.Once
}

type Runner struct{}

func (Runner) Caller(w lib.Widget, d lib.Doer, h *Holder, fns []func(), idx []func(int), i int, f *os.File, c io.Closer, cb func(), err error) {
	helper()
	lib.Target()
	w.Method()
	w.Promoted()
	w.Self().Method()
	lib.Gen[int](1)
	(/* note */ lib.Target)()
	_ = len(append([]int{}, i))
	func() { helper() }()
	defer func() { lib.Target() }()
	go func() { w.Method() }()
	_ = lib.MyType(i)
	_ = (*lib.Widget)(nil)
	_ = []byte("text")
	_ = int64(i)
	_ = Alias(w)
	h.once.Do(helperOnce)
	f.Close()
	lib.Fn()
	cb()
	w.Fn()
	d.Do()
	h.Do()
	lib.Doer.Do(d)
	(/* note */ fns[1])()
	(*&cb)()
	idx[i](1)
	lib.Fns[i](1)
	lib.Make()()
	fmt.Println("text")
	fmt.NoSuchMethod()
	w.NoSuchMethod()
	lib.NoSuchFunction()
	_ = err.Error()
	c.Close()
	func() { fmt.Print() }()
	defer func() { cb() }()
}

func helperOnce() {}
"#;

    /// The graph of the one `use.go` line that contains `text`.
    fn selected_go_line(analyzer: &dyn IAnalyzer, text: &str) -> UsageGraphResult {
        let lines = SELECTED_GO_USE
            .lines()
            .enumerate()
            .filter(|(_, line)| line.trim() == text)
            .map(|(index, _)| index + 1)
            .collect::<BTreeSet<_>>();
        assert_eq!(lines.len(), 1, "one probe line reads {text:?}");
        let demanded = BTreeMap::from([("app/use.go".to_owned(), lines.clone())]);
        let graph = usage_graph_at_lines(analyzer, &demanded, &CancellationToken::default());
        for edge in &graph.edges {
            assert!(edge.proven, "{text}: {edge:?}");
            for site in &edge.sites {
                assert!(
                    site.path == "app/use.go" && lines.contains(&site.line),
                    "{text}: an edge outside the selected line: {edge:?}"
                );
            }
        }
        graph
    }

    fn selected_go_edges(graph: &UsageGraphResult) -> Vec<&str> {
        let mut targets = graph
            .edges
            .iter()
            .map(|edge| {
                assert!(edge.from.ends_with(".Caller"), "{edge:?}");
                edge.to
                    .strip_prefix("example.test/calls/")
                    .expect("workspace target")
            })
            .collect::<Vec<_>>();
        targets.sort();
        targets
    }

    #[test]
    fn selected_go_lines_are_complete_only_when_every_call_target_is_proven() {
        let fixture = selected_go_lines_fixture();
        let analyzer = fixture.analyzer.analyzer();
        let go = selected_go(analyzer);
        let hierarchy_reads = (
            go.workspace_indexes_build_count_for_test(),
            go.workspace_source_fact_load_count_for_test(),
        );
        for (text, expected) in [
            ("helper()", vec!["app.helper"]),
            ("lib.Target()", vec!["lib.Target"]),
            ("w.Method()", vec!["lib.Widget.Method"]),
            ("w.Promoted()", vec!["lib.Inner.Promoted"]),
            (
                "w.Self().Method()",
                vec!["lib.Widget.Method", "lib.Widget.Self"],
            ),
            ("lib.Gen[int](1)", vec!["lib.Gen"]),
            ("(/* note */ lib.Target)()", vec!["lib.Target"]),
            ("_ = len(append([]int{}, i))", vec![]),
            ("func() { helper() }()", vec!["app.helper"]),
            ("defer func() { lib.Target() }()", vec!["lib.Target"]),
            ("go func() { w.Method() }()", vec!["lib.Widget.Method"]),
            ("_ = lib.MyType(i)", vec!["lib.MyType"]),
            ("_ = (*lib.Widget)(nil)", vec!["lib.Widget"]),
            ("_ = []byte(\"text\")", vec![]),
            ("_ = int64(i)", vec![]),
            ("_ = Alias(w)", vec![]),
        ] {
            let graph = selected_go_line(analyzer, text);
            assert!(graph.complete, "{text}: {:#?}", graph.incomplete_reasons);
            assert_eq!(selected_go_edges(&graph), expected, "{text}");
        }
        // An edge may still name the declared target, such as an interface
        // method; the open call keeps the graph incomplete.
        for (text, expected) in [
            ("h.once.Do(helperOnce)", vec!["app.helperOnce"]),
            ("f.Close()", vec![]),
            ("lib.Fn()", vec![]),
            ("cb()", vec![]),
            ("w.Fn()", vec![]),
            ("d.Do()", vec!["lib.Doer.Do"]),
            ("h.Do()", vec!["lib.Doer.Do"]),
            ("lib.Doer.Do(d)", vec!["lib.Doer", "lib.Doer.Do"]),
            ("(/* note */ fns[1])()", vec![]),
            ("(*&cb)()", vec![]),
            ("idx[i](1)", vec![]),
            ("lib.Fns[i](1)", vec![]),
            ("lib.Make()()", vec!["lib.Make"]),
            ("fmt.Println(\"text\")", vec![]),
            ("fmt.NoSuchMethod()", vec![]),
            ("w.NoSuchMethod()", vec![]),
            ("lib.NoSuchFunction()", vec![]),
            ("_ = err.Error()", vec![]),
            ("c.Close()", vec![]),
            ("func() { fmt.Print() }()", vec![]),
            ("defer func() { cb() }()", vec![]),
        ] {
            let graph = selected_go_line(analyzer, text);
            assert!(!graph.complete, "{text}: {graph:#?}");
            let codes = graph
                .incomplete_reasons
                .iter()
                .map(|reason| reason.code.as_str())
                .collect::<Vec<_>>();
            assert_eq!(codes, ["unproven_call_targets"], "{text}: {graph:#?}");
            assert_eq!(selected_go_edges(&graph), expected, "{text}");
        }
        assert_eq!(
            (
                go.workspace_indexes_build_count_for_test(),
                go.workspace_source_fact_load_count_for_test(),
            ),
            hierarchy_reads,
            "selected lines read no workspace type hierarchy"
        );
        // The same calls do read it when the whole file is projected.
        let whole = usage_graph(
            analyzer,
            UsageGraphParams {
                include_same_owner: false,
                include_tests: true,
                paths: Some(vec!["app/use.go".into()]),
                depth: 1,
            },
        );
        assert!(!whole.edges.is_empty(), "{whole:#?}");
        assert!(go.workspace_indexes_build_count_for_test() > hierarchy_reads.0);

        let none = BTreeMap::from([("app/use.go".to_owned(), BTreeSet::new())]);
        let empty = usage_graph_at_lines(analyzer, &none, &CancellationToken::default());
        assert!(empty.complete && empty.nodes.is_empty(), "{empty:#?}");
        let cancelled = CancellationToken::default();
        cancelled.cancel();
        let stopped = usage_graph_at_lines(analyzer, &none, &cancelled);
        assert!(!stopped.complete, "{stopped:#?}");
        assert_eq!(stopped.incomplete_reasons[0].code, "cancelled");
    }

    #[test]
    fn selected_go_lines_close_a_modeled_external_call() {
        let fixture = selected_go_lines_fixture();
        let analyzer = fixture.analyzer.analyzer();
        let _catalog =
            brokk_bifrost_go_analysis::analyzer::go::native_points::activate_receiver_models_for_test(
                analyzer,
            );
        for (text, expected) in [
            ("h.once.Do(helperOnce)", vec!["app.helperOnce"]),
            ("f.Close()", vec![]),
        ] {
            let graph = selected_go_line(analyzer, text);
            assert!(graph.complete, "{text}: {:#?}", graph.incomplete_reasons);
            assert_eq!(selected_go_edges(&graph), expected, "{text}");
        }
        for text in ["c.Close()", "cb()", "fmt.Println(\"text\")"] {
            assert!(!selected_go_line(analyzer, text).complete, "{text}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#23492: the usage-graph ambiguity join promoted a lone unproven reference row to a proven edge"
    )]
    fn usage_graph_unproven_reference_row_vetoes_instead_of_naming_an_overload() {
        // `Lib.m` has one unary overload, but the call on line 4 passes a String
        // that only the inherited `Base.m(String)` accepts. The reference
        // evidence offers `m(int)` there only as an unproven candidate, which
        // must not become a proven edge. Line 5 is the arity-selected control.
        let fixture = AnalyzerFixture::new_for_language(
            Language::Java,
            &[
                (
                    "app/Root.java",
                    "package app;\nclass Root {\n    void run(Lib lib) {\n        lib.m(\"x\");\n        lib.m(1, 2);\n    }\n}\n",
                ),
                (
                    "app/Lib.java",
                    "package app;\nclass Base {\n    void m(String s) {}\n}\nclass Lib extends Base {\n    void m(int a) {}\n    void m(int a, int b) {}\n}\n",
                ),
            ],
        );

        let graph = usage_graph(
            fixture.analyzer.analyzer(),
            UsageGraphParams {
                include_same_owner: false,
                include_tests: false,
                paths: Some(vec!["app/Root.java".to_string()]),
                depth: 1,
            },
        );
        assert!(
            graph
                .incomplete_reasons
                .iter()
                .any(|reason| reason.code == "ambiguous_reference_target"),
            "{graph:#?}"
        );
        let binary_overload = graph
            .nodes
            .iter()
            .find(|node| node.fqn == "app.Lib.m" && node.signature.as_deref() == Some("(int, int)"))
            .unwrap_or_else(|| panic!("m(int, int) node: {graph:#?}"));
        let edges = graph
            .edges
            .iter()
            .filter(|edge| edge.to == "app.Lib.m")
            .collect::<Vec<_>>();
        assert_eq!(1, edges.len(), "{graph:#?}");
        assert_eq!(binary_overload.id, edges[0].to_id, "{graph:#?}");
        assert!(edges[0].proven, "{graph:#?}");
        assert_eq!(
            vec![("app/Root.java", 5)],
            edges[0]
                .sites
                .iter()
                .map(|site| (site.path.as_str(), site.line))
                .collect::<Vec<_>>(),
            "{graph:#?}"
        );
    }
}
