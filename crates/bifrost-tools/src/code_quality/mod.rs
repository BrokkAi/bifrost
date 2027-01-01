//! MCP code-quality tools (cyclomatic + cognitive complexity, comment
//! density, exception-handling smells, long-method / god-object). Each
//! tool lives in its own submodule; shared helpers (file resolution,
//! markdown line buffer, weights formatter, sentinel weight pickers,
//! cyclomatic primitive) sit here in `mod.rs`.
//!
//! All public handler functions and their `*Params` / `*Result` types
//! are re-exported at this module's surface so the import paths in
//! `searchtools_service.rs` (and any future caller) stay flat:
//! `crate::code_quality::compute_cyclomatic_complexity` etc.

use brokk_bifrost_core::analyzer::model::{CodeUnit, Range};

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::model::SummaryFileProjection;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_analysis::path_utils::AmbiguousPathInput;

use brokk_bifrost_analysis::path_utils::ResolvedFileInput;

use brokk_bifrost_analysis::path_utils::WorkspaceFileResolver;
use regex::Regex;

pub(crate) const fn default_weight_sentinel() -> i32 {
    -1
}
use std::collections::{BTreeSet, VecDeque};
use std::sync::LazyLock;

// Bound MCP-supplied path lists so a single call cannot allocate an
// unbounded `Vec<String>` of report lines or pin the analyzer scanning
// thousands of files. Mirrors the per-tool caps already used in
// `file_tools.rs`.
pub(crate) const MAX_FILE_PATHS: usize = 200;

// Hard cap on report lines (one line per flagged function). Protects the
// JSON-RPC transport from megabyte-scale responses on pathological input.
pub(crate) const MAX_REPORT_LINES: usize = 500;

// Per-function source-text size cap before the regex scan. Beyond this,
// the function's complexity defaults to the base of 1 — treating an
// unanalyzably large body as opaque rather than spinning the regex engine
// over multiple megabytes per code unit.
pub(crate) const MAX_SOURCE_BYTES: usize = 1_000_000;

// Heuristic cyclomatic-complexity decision points. Mirrors brokk-shared
// `IAnalyzer.COMPLEXITY_KEYWORDS` / `COMPLEXITY_OPERATORS` exactly so the
// scores produced here match the brokk-core MCP byte-for-byte.
static COMPLEXITY_KEYWORDS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(if|while|for|switch|case|catch)\b").expect("valid regex"));
static COMPLEXITY_OPERATORS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"&&|\|\||\?").expect("valid regex"));

/// Outcome of resolving a list of caller-supplied file paths against the
/// project. Shared across the per-tool handlers in this module that follow
/// the same trim → workspace_rel_path → file_by_rel_path → exists pipeline.
///
/// Note: `report_comment_density_for_files` deliberately doesn't use this
/// helper — it emits per-input "Missing file (skipped)" inline lines and
/// has its own cap accounting that wouldn't fit the silent-skip contract.
pub(crate) struct ResolvedFiles {
    pub files: Vec<ProjectFile>,
    /// Count of inputs that were silently dropped (empty / unresolvable /
    /// not in the project / missing on disk). Duplicates that pass all
    /// checks are NOT counted here — callers that want dedup can apply
    /// it after.
    pub skipped_inputs: usize,
    /// `true` when the caller supplied more than [`MAX_FILE_PATHS`] inputs.
    /// The tail beyond the cap is dropped without further inspection.
    pub input_truncated: bool,
    /// Non-empty when a bare filename matched multiple project files and the
    /// helper refused to guess.
    pub ambiguous_paths: Vec<AmbiguousPathInput>,
}

/// Resolve a flat list of caller-supplied paths to [`ProjectFile`]s. Trims
/// each input, rejects empty strings, runs them through
/// [`workspace_rel_path`] (workspace-escape guard), looks them up in the
/// project, and requires `exists()` to be true. Inputs beyond
/// [`MAX_FILE_PATHS`] are dropped (sets `input_truncated`).
///
/// Caller is responsible for any further filtering (dedup, file-cap,
/// language gating).
pub(crate) fn resolve_project_files(
    analyzer: &dyn IAnalyzer,
    inputs: Vec<String>,
) -> ResolvedFiles {
    let input_truncated = inputs.len() > MAX_FILE_PATHS;
    let resolver = WorkspaceFileResolver::for_analyzer(analyzer);
    let mut files: Vec<ProjectFile> = Vec::new();
    let mut skipped_inputs: usize = 0;
    let mut ambiguous_paths: Vec<AmbiguousPathInput> = Vec::new();
    for input in inputs.into_iter().take(MAX_FILE_PATHS) {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            skipped_inputs += 1;
            continue;
        }
        match resolver.resolve_literal(trimmed) {
            ResolvedFileInput::File(file)
                if brokk_bifrost_analysis::path_utils::project_path_present(
                    analyzer.project(),
                    file.rel_path(),
                ) =>
            {
                files.push(file)
            }
            ResolvedFileInput::File(_)
            | ResolvedFileInput::AnalyzerOwned(_)
            | ResolvedFileInput::NotFound(_)
            | ResolvedFileInput::Blocked { .. } => skipped_inputs += 1,
            ResolvedFileInput::Ambiguous(item) => ambiguous_paths.push(item),
        }
    }
    ResolvedFiles {
        files,
        skipped_inputs,
        input_truncated,
        ambiguous_paths,
    }
}

/// Resolve explicit paths, or select every file already indexed by `analyzer`
/// when the caller requests workspace discovery with an empty list.
///
/// Most code-quality tools are deliberately file-bounded and should keep using
/// [`resolve_project_files`]. Discovery-oriented tools opt into this helper so
/// an empty list has one explicit meaning without changing those tools' API.
pub(crate) fn resolve_project_files_or_all_analyzed(
    analyzer: &dyn IAnalyzer,
    inputs: Vec<String>,
) -> ResolvedFiles {
    if !inputs.is_empty() {
        return resolve_project_files(analyzer, inputs);
    }

    ResolvedFiles {
        files: analyzer.get_analyzed_files().into_iter().collect(),
        skipped_inputs: 0,
        input_truncated: false,
        ambiguous_paths: Vec::new(),
    }
}

pub(crate) fn append_ambiguous_path_notes(
    lines: &mut ReportLines,
    ambiguous: &[AmbiguousPathInput],
) {
    for item in ambiguous {
        lines.line(format!(
            "- Note: ambiguous input `{}`; matches: {}",
            item.input,
            item.matches.join(", ")
        ));
    }
}

/// Run a code-quality report under one request scope and fold the scope's read
/// completion into the result: every placement-backed `Vec` traversal behind
/// the report (`top_level_declarations`, `direct_children`, `parent_of`, ...)
/// collapses a refused read into an empty answer, and only the scope sees it
/// (#12929). The one entry every public report function goes through, so the
/// service and library callers report completion alike.
///
/// A live request keeps partial rows even on local budget exhaustion or a refused read.
/// A stopped request discards all analysis output because interrupted loops may
/// have left counters or absence claims based on only a prefix of the input.
pub(crate) fn with_read_completion<R: StopDiscardableReport>(
    analyzer: &dyn IAnalyzer,
    run: impl FnOnce() -> R,
) -> R {
    let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(analyzer);
    let mut result = run();
    let mut reason = None;
    if !crate::searchtools::summaries::fold_read_completion(&mut reason, &scope, None)
        && let Some(reason) = reason
    {
        result.mark_read_incomplete(reason);
    }
    let token = analyzer
        .active_query_cancellation()
        .or_else(brokk_bifrost_analysis::analyzer::i_analyzer::current_query_cancellation);
    if let Some(stop) = stop_reason(token.as_ref()) {
        result.discard_for_stop(if reason == Some(SummaryIncompleteReason::TimeBudget) {
            SummaryIncompleteReason::TimeBudget
        } else {
            stop
        });
    }
    result
}

use crate::searchtools::summaries::SummaryIncompleteReason;
use brokk_bifrost_core::cancellation::CancellationToken;

pub(crate) trait StopDiscardableReport:
    crate::searchtools::summaries::ReadCompleted
{
    fn discard_for_stop(&mut self, reason: SummaryIncompleteReason);
}

pub(crate) fn stop_reason(
    cancellation: Option<&CancellationToken>,
) -> Option<SummaryIncompleteReason> {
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

/// `ReadCompleted` for a report result with `report`, `complete` and
/// `incomplete_reason` fields. Marking it incomplete also says so in the text,
/// so a reader of `report` alone never takes a refused read for a clean one.
macro_rules! impl_read_completed_report {
    ($result:ty $(, $cap:ident $(, $list:ident)*)?) => {
        impl crate::code_quality::StopDiscardableReport for $result {
            fn discard_for_stop(
                &mut self,
                reason: crate::searchtools::summaries::SummaryIncompleteReason,
            ) {
                self.report = crate::searchtools::summaries::read_incomplete_notice(Some(reason));
                self.complete = false;
                self.incomplete_reason = Some(reason);
                $(
                    self.$cap = false;
                    $(self.$list.clear();)*
                )?
            }
        }
        crate::code_quality::impl_read_completed_report!(@read $result);
    };
    (@read $result:ty) => {
        impl crate::searchtools::summaries::ReadCompleted for $result {
            fn reports_complete(&self) -> bool {
                self.complete
            }

            fn mark_read_incomplete(
                &mut self,
                reason: crate::searchtools::summaries::SummaryIncompleteReason,
            ) {
                if self.complete {
                    self.report.push('\n');
                    self.report
                        .push_str(&crate::searchtools::summaries::read_incomplete_notice(
                            Some(reason),
                        ));
                }
                self.complete = false;
                self.incomplete_reason.get_or_insert(reason);
            }
        }
    };
}
pub(crate) use impl_read_completed_report;

/// `ReadCompleted` for a structured quality report (`report`, `truncated`,
/// `structured`). A refused read behind the analysis is an incomplete
/// analysis: it clears `structured.completion.analysis_complete`, names the
/// reason there, and says so in the report text (#12929).
macro_rules! impl_read_completed_quality_report {
    ($result:ty) => {
        impl crate::code_quality::StopDiscardableReport for $result {
            fn discard_for_stop(
                &mut self,
                reason: crate::searchtools::summaries::SummaryIncompleteReason,
            ) {
                self.report = crate::searchtools::summaries::read_incomplete_notice(Some(reason));
                let structured = &mut self.structured;
                structured.findings.clear();
                structured.completion =
                    crate::code_quality::structured_quality::QualityCompletion {
                        input_complete: false,
                        analysis_complete: false,
                        retention_complete: true,
                        incomplete_reason: Some(reason),
                    };
                structured.truncation.retained_findings = 0;
                structured.truncation.omitted_findings = 0;
                self.ambiguous_paths.clear();
                self.truncated = true;
            }
        }

        impl crate::searchtools::summaries::ReadCompleted for $result {
            fn reports_complete(&self) -> bool {
                self.structured.completion.analysis_complete
            }

            fn mark_read_incomplete(
                &mut self,
                reason: crate::searchtools::summaries::SummaryIncompleteReason,
            ) {
                let completion = &mut self.structured.completion;
                if completion.analysis_complete {
                    self.report.push('\n');
                    self.report
                        .push_str(&crate::searchtools::summaries::read_incomplete_notice(
                            Some(reason),
                        ));
                }
                completion.analysis_complete = false;
                completion.incomplete_reason.get_or_insert(reason);
                self.truncated = true;
            }
        }
    };
}
pub(crate) use impl_read_completed_quality_report;

/// Thin wrapper around `Vec<String>` for handlers that build markdown
/// reports line-by-line. Saves the per-handler boilerplate of forgetting
/// `String::new()` for blank lines and joining with `\n` at the end.
/// Doesn't try to be smart about structure — handlers vary too much
/// (flat lists, markdown tables, multi-line findings) for a richer
/// abstraction to pay off.
pub(crate) struct ReportLines {
    buf: Vec<String>,
}

impl ReportLines {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }
    pub fn line(&mut self, line: impl Into<String>) -> &mut Self {
        self.buf.push(line.into());
        self
    }
    pub fn blank(&mut self) -> &mut Self {
        self.buf.push(String::new());
        self
    }
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    pub fn build(self) -> String {
        self.buf.join("\n")
    }
}

/// Render a list of (label, value) pairs as `label1=value1, label2=value2,
/// ...`. Used by the per-tool weights-line renderers. The labels are
/// literal strings (NOT Rust field names) because they need to match the
/// brokk-core MCP wire format verbatim — pulling them from `stringify!`
/// would silently desync if a Rust field is later renamed.
macro_rules! format_weights {
    ($($label:literal => $value:expr),+ $(,)?) => {{
        let parts: Vec<String> = vec![
            $(format!("{}={}", $label, $value)),+
        ];
        parts.join(", ")
    }};
}
// Make the macro callable as `format_weights!` from child modules. Modern
// Rust resolves macro_rules via textual scope, but the `pub(crate) use`
// hop is required for `format_weights!(...)` to be reachable from
// `super::*` imports without a per-file `use super::format_weights;`.
#[allow(unused_imports)]
pub(crate) use format_weights;

/// Heuristic cyclomatic complexity for a single function-like code unit.
/// Returns 0 for non-function units. Counts a base of 1 plus each
/// occurrence of `if/while/for/switch/case/catch` keywords and each
/// `&&`/`||`/`?` operator in the unit's source. Source bodies above
/// `MAX_SOURCE_BYTES` are treated as opaque (returns the base of 1).
pub fn cyclomatic_complexity_for(analyzer: &dyn IAnalyzer, code_unit: &CodeUnit) -> u32 {
    if !code_unit.is_function() {
        return 0;
    }
    let source = analyzer.get_source(code_unit, false).unwrap_or_default();
    cyclomatic_complexity_for_sources(std::iter::once(source.as_str()))
}

/// One function's cyclomatic score and, when the score is not a faithful scan
/// of its body, why.
pub(crate) struct CyclomaticScore {
    pub unit: CodeUnit,
    pub score: u32,
    pub issue: Option<ComplexitySkipReason>,
}

/// Compute every function's cyclomatic complexity from one lightweight file
/// projection and one source read. The fallback preserves support for analyzer
/// implementations that do not expose summary projections.
pub(crate) fn cyclomatic_complexities_for_file(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
) -> Vec<(CodeUnit, u32)> {
    match (
        analyzer.summary_file_projection(file),
        analyzer.indexed_source(file),
    ) {
        (Some(projection), Some(source)) => {
            cyclomatic_complexities_from_projection(&projection, &source)
        }
        _ => cyclomatic_complexities_from_analyzer(analyzer, file),
    }
}

pub(crate) fn cyclomatic_scores_for_file(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    projection: Option<&SummaryFileProjection>,
) -> Vec<CyclomaticScore> {
    match projection.zip(projection.and_then(|_| analyzer.indexed_source(file))) {
        Some((projection, source)) => cyclomatic_scores_from_projection(file, projection, &source),
        None => cyclomatic_scores_from_analyzer(analyzer, file),
    }
}

/// The non-synthetic functions `file` declares, in `CodeUnit` order.
///
/// This is the file's declaration inventory, not a walk of its rendering
/// hierarchy. A hierarchy is wrong for a per-file scorer in both directions:
/// `direct_children` can cross files (Java package modules, Rust `impl`
/// blocks for a type declared elsewhere), while the file-local hierarchy
/// cannot reach a method whose owner is declared in another file. The
/// inventory has each function exactly once, under the file that contains it.
pub(crate) fn declared_functions_in_file(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    projection: Option<&SummaryFileProjection>,
) -> Vec<CodeUnit> {
    fn functions<'a>(units: impl Iterator<Item = &'a CodeUnit>) -> Vec<CodeUnit> {
        units
            .filter(|unit| !unit.is_file_scope() && unit.is_function() && !unit.is_synthetic())
            .cloned()
            .collect()
    }
    match projection {
        Some(projection) => functions(projection.declarations.iter()),
        None => functions(analyzer.declarations(file).iter()),
    }
}

pub(crate) fn cyclomatic_complexities_from_projection(
    projection: &SummaryFileProjection,
    source: &str,
) -> Vec<(CodeUnit, u32)> {
    // `get_source` groups same-file overload ranges by fully-qualified name.
    // Build those groups once so this batch preserves the existing scores
    // without repeating a definition lookup for every function.
    let mut sources_by_fq_name: HashMap<String, BTreeSet<&str>> = HashMap::default();
    for (code_unit, ranges) in &projection.ranges {
        if !code_unit.is_function() {
            continue;
        }
        let sources = sources_by_fq_name.entry(code_unit.fq_name()).or_default();
        for range in ranges {
            if let Some(fragment) = source.get(range.start_byte..range.end_byte) {
                sources.insert(fragment);
            }
        }
    }

    let mut result = Vec::new();
    let mut work: VecDeque<CodeUnit> = projection
        .top_level_declarations
        .iter()
        .filter(|code_unit| !code_unit.is_file_scope())
        .cloned()
        .collect();
    while let Some(code_unit) = work.pop_front() {
        if code_unit.is_function() {
            let complexity = sources_by_fq_name
                .get(&code_unit.fq_name())
                .map(|sources| cyclomatic_complexity_for_sources(sources.iter().copied()))
                .unwrap_or(1);
            result.push((code_unit.clone(), complexity));
        }
        if let Some(children) = projection.children.get(&code_unit) {
            work.extend(children.iter().cloned());
        }
    }
    result
}

/// Each function is scored from its own declaration ranges. Same-file
/// overloads share an `fq_name` but not a body, so they must not share a
/// score.
fn cyclomatic_scores_from_projection(
    file: &ProjectFile,
    projection: &SummaryFileProjection,
    source: &str,
) -> Vec<CyclomaticScore> {
    projection
        .declarations
        .iter()
        .filter(|unit| !unit.is_file_scope() && unit.is_function() && !unit.is_synthetic())
        .map(|code_unit| {
            // The ranges are sliced from `file`'s source, so they must be
            // `file`'s own: a unit from another file would be scored from the
            // wrong text.
            assert_eq!(
                code_unit.source(),
                file,
                "cyclomatic scoring slices one file's source with that file's units"
            );
            let (score, issue) = score_unit_ranges(
                source,
                projection
                    .ranges
                    .get(code_unit)
                    .map(|ranges| ranges.as_slice()),
            );
            CyclomaticScore {
                issue,
                unit: code_unit.clone(),
                score,
            }
        })
        .collect()
}

/// Score one function from its declaration `ranges` in `source`. Same-file
/// overloads share an `fq_name` but not a body, so each is scored from its own
/// ranges. Missing ranges, or a range outside `source`, are unreadable.
fn score_unit_ranges(
    source: &str,
    ranges: Option<&[Range]>,
) -> (u32, Option<ComplexitySkipReason>) {
    let mut fragments: BTreeSet<&str> = BTreeSet::new();
    let mut unreadable = ranges.is_none_or(<[Range]>::is_empty);
    for range in ranges.unwrap_or_default() {
        match source.get(range.start_byte..range.end_byte) {
            Some(fragment) => {
                fragments.insert(fragment);
            }
            None => unreadable = true,
        }
    }
    let (score, oversized) = scan_cyclomatic_sources(fragments.iter().copied());
    let issue = if unreadable {
        Some(ComplexitySkipReason::SourceUnavailable)
    } else if oversized {
        Some(ComplexitySkipReason::OversizedSource)
    } else {
        None
    };
    (score, issue)
}

/// The analyzer fallback, used when no summary projection is available. Each
/// function is scored from its own declaration ranges in the file's indexed
/// source. `get_source` may group same-name overloads, so it is never used: a
/// file without indexed source leaves each function `SourceUnavailable`.
fn cyclomatic_scores_from_analyzer(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
) -> Vec<CyclomaticScore> {
    let file_source = analyzer.indexed_source(file);
    declared_functions_in_file(analyzer, file, None)
        .into_iter()
        .map(|code_unit| {
            let (score, issue) = match file_source.as_deref() {
                Some(source) => {
                    // The ranges are sliced from `file`'s source, so they must
                    // be `file`'s own: a unit from another file would be
                    // scored from the wrong text.
                    assert_eq!(
                        code_unit.source(),
                        file,
                        "cyclomatic scoring slices one file's source with that file's units"
                    );
                    let ranges = analyzer.ranges(&code_unit);
                    score_unit_ranges(source, (!ranges.is_empty()).then_some(ranges.as_slice()))
                }
                None => (1, Some(ComplexitySkipReason::SourceUnavailable)),
            };
            CyclomaticScore {
                issue,
                unit: code_unit,
                score,
            }
        })
        .collect()
}

fn cyclomatic_complexities_from_analyzer(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
) -> Vec<(CodeUnit, u32)> {
    let mut result = Vec::new();
    let mut work: VecDeque<CodeUnit> = analyzer.top_level_declarations(file).into();
    while let Some(code_unit) = work.pop_front() {
        if code_unit.is_function() {
            let complexity = cyclomatic_complexity_for(analyzer, &code_unit);
            result.push((code_unit.clone(), complexity));
        }
        work.extend(analyzer.direct_children(&code_unit));
    }
    result
}

fn cyclomatic_complexity_for_sources<'a>(sources: impl Iterator<Item = &'a str>) -> u32 {
    let sources = sources.collect::<Vec<_>>();
    let total_bytes = sources
        .iter()
        .map(|source| source.len())
        .fold(0usize, usize::saturating_add)
        .saturating_add(sources.len().saturating_sub(1).saturating_mul(2));
    if total_bytes > MAX_SOURCE_BYTES {
        return 1;
    }
    sources.iter().fold(1u32, |complexity, source| {
        complexity
            .saturating_add(COMPLEXITY_KEYWORDS.find_iter(source).count() as u32)
            .saturating_add(COMPLEXITY_OPERATORS.find_iter(source).count() as u32)
    })
}

/// The score, and whether the sources were too large to scan (score 1).
fn scan_cyclomatic_sources<'a>(sources: impl Iterator<Item = &'a str>) -> (u32, bool) {
    let sources = sources.collect::<Vec<_>>();
    let total_bytes = sources
        .iter()
        .map(|source| source.len())
        .fold(0usize, usize::saturating_add)
        .saturating_add(sources.len().saturating_sub(1).saturating_mul(2));
    if total_bytes > MAX_SOURCE_BYTES {
        return (1, true);
    }
    let score = sources.iter().fold(1u32, |complexity, source| {
        complexity
            .saturating_add(COMPLEXITY_KEYWORDS.find_iter(source).count() as u32)
            .saturating_add(COMPLEXITY_OPERATORS.find_iter(source).count() as u32)
    });
    (score, false)
}

/// Pick `candidate` when non-negative, otherwise fall back to `fallback`.
/// `0` is treated as a valid explicit override (semantically: "disable this
/// rule"). Use this for the exception-handling-smells weight knobs. For
/// knobs where `0` is meaningless and should map to the brokk default,
/// use [`pick_positive`] instead.
pub(crate) fn pick_weight(candidate: i32, fallback: i32) -> i32 {
    if candidate >= 0 { candidate } else { fallback }
}

/// Pick `candidate` when strictly positive, otherwise fall back to
/// `fallback`. Use this for the maintainability-size weight knobs (and any
/// other knob where `0` is meaningless and should fall back to the brokk
/// default). For knobs where `0` is a valid explicit override (e.g.
/// exception-handling-smells weights — `0` correctly disables the rule),
/// use [`pick_weight`] instead.
pub(crate) fn pick_positive(candidate: i32, fallback: i32) -> i32 {
    if candidate > 0 { candidate } else { fallback }
}

/// Defensive replacement of markdown-breaking characters in table cells.
/// Mirrors brokk's [`CodeQualityToolsMcp.sanitizeTableCell`]: pipe characters
/// are escaped, backticks become apostrophes (so attacker-controlled paths
/// cannot break out of the inline code span and inject markdown into
/// downstream LLM consumers), and control characters collapse to a single
/// space so each row remains valid GFM.
pub(crate) fn sanitize_table_cell(value: &str) -> String {
    let escaped = value.replace('|', "\\|").replace('`', "'");
    escaped
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

mod cognitive;
mod comment_density;
mod complexity_rows;
mod cyclomatic;
pub(crate) mod dead_code_smells;
mod exception_smells;
mod git_hotspots;
mod maintainability_size;
mod secret_like_code;
mod structural_clone_smells;
pub mod structured_quality;
mod test_assertion_smells;
mod unused_imports;

pub use crate::code_quality::cognitive::ComputeCognitiveComplexityParams;

pub use crate::code_quality::cognitive::ComputeCognitiveComplexityResult;

pub use crate::code_quality::cognitive::{
    compute_cognitive_complexity, compute_cognitive_complexity_with_cancellation,
};

pub use crate::code_quality::complexity_rows::ComplexityPage;

pub use crate::code_quality::complexity_rows::ComplexityParams;

pub use crate::code_quality::complexity_rows::ComplexityResult;

pub use crate::code_quality::complexity_rows::ComplexityScope;

pub use crate::code_quality::complexity_rows::ComplexitySkipReason;

pub use crate::code_quality::complexity_rows::ComplexitySkippedFile;

pub use crate::code_quality::complexity_rows::ComplexitySummary;

pub use crate::code_quality::complexity_rows::FunctionComplexityRow;

pub use crate::code_quality::comment_density::ReportCommentDensityForCodeUnitParams;

pub use crate::code_quality::comment_density::ReportCommentDensityForCodeUnitResult;

pub use crate::code_quality::comment_density::ReportCommentDensityForFilesParams;

pub use crate::code_quality::comment_density::ReportCommentDensityForFilesResult;

pub use crate::code_quality::comment_density::report_comment_density_for_code_unit;

pub use crate::code_quality::comment_density::report_comment_density_for_files;

pub use crate::code_quality::cyclomatic::ComputeCyclomaticComplexityParams;

pub use crate::code_quality::cyclomatic::ComputeCyclomaticComplexityResult;

pub use crate::code_quality::cyclomatic::{
    compute_cyclomatic_complexity, compute_cyclomatic_complexity_with_cancellation,
};

pub use crate::code_quality::dead_code_smells::ReportDeadCodeAndUnusedAbstractionSmellsParams;

pub use crate::code_quality::dead_code_smells::ReportDeadCodeAndUnusedAbstractionSmellsResult;

pub use crate::code_quality::dead_code_smells::report_dead_code_and_unused_abstraction_smells;

pub use crate::code_quality::exception_smells::ExceptionAnalysisNote;

pub use crate::code_quality::exception_smells::ReportExceptionHandlingSmellsParams;

pub use crate::code_quality::exception_smells::ReportExceptionHandlingSmellsResult;

pub use crate::code_quality::exception_smells::report_exception_handling_smells;

pub use crate::code_quality::git_hotspots::AnalyzeGitHotspotsParams;

pub use crate::code_quality::git_hotspots::AnalyzeGitHotspotsResult;

pub use crate::code_quality::git_hotspots::analyze_git_hotspots;

pub use crate::code_quality::maintainability_size::ReportLongMethodAndGodObjectSmellsParams;

pub use crate::code_quality::maintainability_size::ReportLongMethodAndGodObjectSmellsResult;

pub use crate::code_quality::maintainability_size::report_long_method_and_god_object_smells;

pub use crate::code_quality::secret_like_code::ReportSecretLikeCodeParams;

pub use crate::code_quality::secret_like_code::ReportSecretLikeCodeResult;

pub use crate::code_quality::secret_like_code::SecretConfidence;

pub use crate::code_quality::secret_like_code::SecretFinding;

pub use crate::code_quality::secret_like_code::SecretLocation;

pub use crate::code_quality::secret_like_code::SecretRedactionSpan;

pub use crate::code_quality::secret_like_code::SecretScanDiagnostic;

pub use crate::code_quality::secret_like_code::SecretScanDiagnosticKind;

pub use crate::code_quality::secret_like_code::report_secret_like_code;

pub use crate::code_quality::structural_clone_smells::ReportStructuralCloneSmellsParams;

pub use crate::code_quality::structural_clone_smells::ReportStructuralCloneSmellsResult;

pub use crate::code_quality::structural_clone_smells::report_structural_clone_smells;

pub use crate::code_quality::structured_quality::QUALITY_FINDINGS_SCHEMA_ID;

pub use crate::code_quality::structured_quality::QUALITY_FINDINGS_SCHEMA_VERSION;

pub use crate::code_quality::structured_quality::QualityCompletion;

pub use crate::code_quality::structured_quality::QualityEvidence;

pub use crate::code_quality::structured_quality::QualityFinding;

pub use crate::code_quality::structured_quality::QualityFindingKind;

pub use crate::code_quality::structured_quality::QualityLocation;

pub use crate::code_quality::structured_quality::QualityLocationUnavailableReason;

pub use crate::code_quality::structured_quality::QualityParameter;

pub use crate::code_quality::structured_quality::QualityRange;

pub use crate::code_quality::structured_quality::QualityReason;

pub use crate::code_quality::structured_quality::QualitySubject;

pub use crate::code_quality::structured_quality::QualityTruncation;

pub use crate::code_quality::structured_quality::StructuralCloneQualityFinding;

pub use crate::code_quality::structured_quality::StructuralCloneQualityMetrics;

pub use crate::code_quality::structured_quality::StructuredQualityFindings;

pub use crate::code_quality::structured_quality::TestAssertionQualityFinding;

pub use crate::code_quality::structured_quality::TestAssertionQualityMetrics;

pub use crate::code_quality::test_assertion_smells::ReportTestAssertionSmellsParams;

pub use crate::code_quality::test_assertion_smells::ReportTestAssertionSmellsResult;

pub use crate::code_quality::test_assertion_smells::report_test_assertion_smells;

pub use crate::code_quality::unused_imports::AmbientImportUse;

pub use crate::code_quality::unused_imports::UnusedImport;

pub use crate::code_quality::unused_imports::UnusedImportCertainty;

pub use crate::code_quality::unused_imports::UnusedImportSupport;

pub use crate::code_quality::unused_imports::UnusedImportsCompleteness;

pub use crate::code_quality::unused_imports::UnusedImportsFileResult;

pub use crate::code_quality::unused_imports::UnusedImportsIncompleteReason;

pub use crate::code_quality::unused_imports::unused_import_support;

pub use crate::code_quality::unused_imports::unused_imports_for_file;

#[cfg(test)]
mod cancellation_tests {
    use super::*;
    use crate::searchtools::summaries::SummaryIncompleteReason;
    use brokk_bifrost_analysis::{
        MultiAnalyzer,
        analyzer::{AnalyzerQueryScope, Language, workspace::WorkspaceAnalyzer},
        test_support::AnalyzerFixture,
    };
    use brokk_bifrost_core::{analyzer::project::Project, cancellation::CancellationToken};
    use std::sync::{Arc, Mutex};
    #[derive(Clone)]
    struct StopOnRead {
        inner: MultiAnalyzer,
        token: CancellationToken,
        reads: Arc<Mutex<Vec<ProjectFile>>>,
        timeout: bool,
    }
    impl StopOnRead {
        fn read(&self, file: &ProjectFile) {
            let mut reads = self.reads.lock().unwrap();
            reads.push(file.clone());
            if reads.len() == 2 {
                if self.timeout {
                    assert!(
                        self.token
                            .clone()
                            .with_timeout(std::time::Duration::ZERO)
                            .is_cancelled()
                    );
                } else {
                    self.token.cancel();
                }
            }
        }
    }
    impl brokk_bifrost_analysis::analyzer::CodeUnitIndex for StopOnRead {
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
            self.read(file);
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
            self.read(file);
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
        // `summary_file_projection` keeps its default: `None`.
    }

    impl IAnalyzer for StopOnRead {
        brokk_bifrost_analysis::forward_query_read_ledger!();
        // The trait defaults for these hooks are silent no-ops (#20817).
        brokk_bifrost_analysis::forward_tree_sitter_wrapper!(IAnalyzer {
            begin_query,
            end_query,
            active_query_cancellation,
        });

        fn ensure_resolution_for_tool(
            &self,
            build: &CancellationToken,
            wait: &CancellationToken,
        ) -> Result<
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome,
            brokk_bifrost_analysis::analyzer::store::StoreError,
        > {
            self.inner.ensure_resolution_for_tool(build, wait)
        }
        fn contains_tests(&self, file: &ProjectFile) -> bool {
            self.read(file);
            self.inner.contains_tests(file)
        }
        fn comment_density_by_top_level(
            &self,
            file: &ProjectFile,
        ) -> Vec<brokk_bifrost_analysis::analyzer::CommentDensityStats> {
            self.read(file);
            self.inner.comment_density_by_top_level(file)
        }
        fn update_with_listing(
            &self,
            changed_files: &BTreeSet<ProjectFile>,
            listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
        ) -> Self {
            Self {
                inner: self.inner.update_with_listing(changed_files, listing),
                ..self.clone()
            }
        }
        fn update_all(&self) -> Self {
            Self {
                inner: self.inner.update_all(),
                ..self.clone()
            }
        }
        fn is_access_expression(&self, file: &ProjectFile, start: usize, end: usize) -> bool {
            self.inner.is_access_expression(file, start, end)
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

    fn run(timeout: bool, report: impl FnOnce(&StopOnRead)) {
        let fixture = AnalyzerFixture::new(&[
            ("a.java", "class alpha { private void unused() {} }\n"),
            ("b.java", "class beta { private void unused() {} }\n"),
            ("c.java", "class gamma { private void unused() {} }\n"),
        ]);
        let WorkspaceAnalyzer::Multi(multi) = &fixture.analyzer else {
            panic!("expected multi analyzer")
        };
        let wrapped = StopOnRead {
            inner: (**multi).clone(),
            token: CancellationToken::new(),
            reads: Arc::default(),
            timeout,
        };
        let _scope = AnalyzerQueryScope::with_cancellation(&wrapped, &wrapped.token);
        report(&wrapped);
        let reads = wrapped.reads.lock().unwrap();
        assert_eq!(reads.len(), 2, "{reads:?}");
        assert_ne!(reads[0], reads[1]);
    }
    #[test]
    fn ambient_stop_density() {
        for timeout in [false, true] {
            run(timeout, |a| {
                let result = report_comment_density_for_files(
                    a,
                    ReportCommentDensityForFilesParams {
                        file_paths: ["a.java", "b.java", "c.java"].map(String::from).into(),
                        max_top_level_rows: 0,
                        max_files: 0,
                    },
                );
                assert_eq!(result.report, notice(result.incomplete_reason.unwrap()));
                assert!(!result.truncated && result.ambiguous_paths.is_empty());
                assert!(!result.complete, "{result:?}");
                assert_eq!(
                    result.incomplete_reason,
                    Some(if timeout {
                        SummaryIncompleteReason::TimeBudget
                    } else {
                        SummaryIncompleteReason::Cancelled
                    })
                );
            });
        }
    }
    #[test]
    fn ambient_stop_dead_code() {
        run(false, |a| {
            let result = report_dead_code_and_unused_abstraction_smells(a, Default::default());
            assert!(!result.complete, "{result:?}");

            assert_eq!(result.report, notice(SummaryIncompleteReason::Cancelled));
            assert_eq!(
                result.incomplete_reason,
                Some(SummaryIncompleteReason::Cancelled)
            );
            assert!(result.truncated && result.ambiguous_paths.is_empty());
            assert!(!result.completion.is_complete());
        });
    }

    fn notice(reason: SummaryIncompleteReason) -> String {
        crate::searchtools::summaries::read_incomplete_notice(Some(reason))
    }

    #[test]
    fn ambient_stop_size() {
        run(false, |a| {
            let r = report_long_method_and_god_object_smells(
                a,
                ReportLongMethodAndGodObjectSmellsParams {
                    file_paths: ["a.java", "b.java", "c.java"].map(String::from).into(),
                    ..Default::default()
                },
            );
            assert_eq!(r.report, notice(SummaryIncompleteReason::Cancelled));
            assert_eq!(
                r.incomplete_reason,
                Some(SummaryIncompleteReason::Cancelled)
            );
            assert!(!r.complete && !r.truncated && r.ambiguous_paths.is_empty());
        });
    }

    #[test]
    fn ambient_stop_assertions() {
        run(true, |a| {
            let r = report_test_assertion_smells(
                a,
                ReportTestAssertionSmellsParams {
                    file_paths: ["a.java", "b.java", "c.java"].map(String::from).into(),
                    ..Default::default()
                },
            );
            assert_eq!(r.report, notice(SummaryIncompleteReason::TimeBudget));
            assert!(
                r.truncated && r.ambiguous_paths.is_empty() && r.structured.findings.is_empty()
            );
            let c = r.structured.completion;
            assert!(!c.input_complete && !c.analysis_complete && c.retention_complete);
            assert_eq!(
                c.incomplete_reason,
                Some(SummaryIncompleteReason::TimeBudget)
            );
            assert_eq!(r.structured.truncation.retained_findings, 0);
            assert_eq!(r.structured.truncation.omitted_findings, 0);
        });
    }

    #[test]
    fn local_stop_preserves_density_rows() {
        let fixture = AnalyzerFixture::new(&[("a.java", "class alpha {}\n")]);
        let a = fixture.analyzer.analyzer();
        let token = CancellationToken::new();
        let _scope = AnalyzerQueryScope::with_cancellation(a, &token);
        let result = with_read_completion(a, || {
            let result = report_comment_density_for_files(
                a,
                ReportCommentDensityForFilesParams {
                    file_paths: vec!["a.java".into()],
                    max_top_level_rows: 0,
                    max_files: 0,
                },
            );
            assert!(result.complete);
            a.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled,
            );
            result
        });
        assert!(!token.is_cancelled() && !result.complete);
        assert_eq!(
            result.incomplete_reason,
            Some(SummaryIncompleteReason::Cancelled)
        );
        assert!(result.report.contains("alpha"), "{result:?}");
    }
}
