use crate::blast_radius::BlastRadiusCallableSymbol;

use crate::blast_radius::BlastRadiusEndpoints;

use crate::blast_radius::CallableChangeTag;

use crate::blast_radius::FileGraphCompletion;

use crate::blast_radius::build_target_file_dependency_analyzer;

use crate::blast_radius::changed_callables;

use crate::blast_radius::collect_target_evidence;

use crate::blast_radius::normalized_path;

use crate::blast_radius::reverse_reachable_files;

use crate::blast_radius::target_diff_paths;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::analyzer::common::language_for_file;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::model::DeclarationId;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryToken;

use brokk_bifrost_core::analyzer::test_paths;

use crate::diff_analysis::DiffAnalysisOptions;

use crate::diff_analysis::DiffEndpointParams;

use crate::diff_analysis::PreparedDiff;

use crate::diff_analysis::analyze_graph_symbol_changes;

use crate::searchtools::scan_usages::ScanUsagesByLocationParams;

use crate::searchtools::scan_usages::ScanUsagesEntry;

use crate::searchtools::scan_usages::ScanUsagesExecutionContext;

use crate::searchtools::scan_usages::ScanUsagesIncompleteReason;

use crate::searchtools::scan_usages::ScanUsagesStatus;

use crate::searchtools::scan_usages::ScanUsagesTarget;

use crate::searchtools::scan_usages::scan_usages_by_location_with_context;

use crate::searchtools_render::RenderOptions;

use crate::searchtools_render::RenderText;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[cfg(test)]
use brokk_bifrost_analysis::test_support::commit_all;

#[cfg(any(test, feature = "test-support"))]
#[path = "selected_missing_tests.rs"]
mod selected_missing_tests;
#[cfg(any(test, feature = "test-support"))]
pub use crate::blast_radius::missing_tests::selected_missing_tests::SelectedMissingTestsTelemetry;
#[cfg(any(test, feature = "test-support"))]
pub use crate::blast_radius::missing_tests::selected_missing_tests::missing_tests_at_root_with_selected_inverse_index;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MissingTestsParams {
    #[serde(default)]
    pub base: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct MissingTestsResult {
    pub endpoints: BlastRadiusEndpoints,
    pub analysis: MissingTestsAnalysis,
    pub missing_functions: Vec<MissingTestFunction>,
    pub indeterminate_functions: Vec<MissingTestFunction>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct MissingTestsAnalysis {
    pub mode: MissingTestsMode,
    pub file_graph_completion: FileGraphCompletion,
    pub exact_usage_completion: FileGraphCompletion,
    pub candidate_function_count: usize,
    pub reached_function_count: usize,
    pub missing_function_count: usize,
    pub indeterminate_function_count: usize,
    pub paths_outside_file_graph: Vec<String>,
    pub unresolved_changed_paths: Vec<String>,
    pub incomplete_reasons: Vec<MissingTestsIncompleteReason>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MissingTestsMode {
    FileImportsThenExactUsages,
    FileGraphNarrowedBindingReachability,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MissingTestsIncompleteReason {
    TargetGraphCancelled,
    CompilationScopeUnresolved,
    UnresolvedChangedPath,
    ChangedFunctionUnresolved,
    UsageCancelled,
    UsageTimeBudget,
    UsageCandidateFiles,
    UsageSourceBytes,
    UsageCallsites,
    UsageResponseBudget,
    UsageResolutionCandidates,
    UsageTargetNotFound,
    UsageTargetAmbiguous,
    UsageAnalysisFailure,
    UsageAnalysisIncomplete,
    /// Test status unknown: the files that decide it are outside the scoped diff image.
    TestStatusUnknownOutsideScopedDiffImage,
    UnprovenReferences,
    UsageSiteWithoutEnclosingDeclaration,
    UnresolvedChangedTarget,
    OpenBindingFrontier,
    UnsupportedBindingBoundary,
    UnprovenBindingEdge,
    ReferenceGraphCancelled,
    ReferenceGraphStale,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct MissingTestFunction {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<BlastRadiusCallableSymbol>,
    pub after: BlastRadiusCallableSymbol,
    pub changes: Vec<CallableChangeTag>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub incomplete_reasons: Vec<MissingTestsIncompleteReason>,
}

#[derive(Clone)]
struct CandidateState {
    record: MissingTestFunction,
    reached: bool,
    incomplete_reasons: BTreeSet<MissingTestsIncompleteReason>,
}

#[derive(Default)]
struct ExactNodeOutcome {
    reaches_test_context: bool,
    callers: BTreeMap<DeclarationId, CodeUnit>,
    incomplete_reasons: BTreeSet<MissingTestsIncompleteReason>,
}

fn propagate_reachability_frontier(
    pending: &mut BTreeSet<(usize, DeclarationId)>,
    visited: &mut BTreeSet<(usize, DeclarationId)>,
    outcomes: &BTreeMap<DeclarationId, ExactNodeOutcome>,
    candidates: &mut [CandidateState],
) {
    let current = std::mem::take(pending);
    for (candidate_index, id) in current {
        if candidates[candidate_index].reached || !visited.insert((candidate_index, id.clone())) {
            continue;
        }
        let outcome = &outcomes[&id];
        if outcome.reaches_test_context {
            candidates[candidate_index].reached = true;
            continue;
        }
        candidates[candidate_index]
            .incomplete_reasons
            .extend(outcome.incomplete_reasons.iter().copied());
        for caller_id in outcome.callers.keys() {
            if !visited.contains(&(candidate_index, caller_id.clone())) {
                pending.insert((candidate_index, caller_id.clone()));
            }
        }
    }
}

struct PreparedMissingTests {
    incomplete: Vec<crate::result_incomplete::ToolResultIncomplete>,
    prepared: PreparedDiff,
    endpoints: BlastRadiusEndpoints,
    paths_outside_file_graph: Vec<String>,
    candidates: Vec<CandidateState>,
}

struct CandidateFileGroup {
    allowed_files: BTreeSet<ProjectFile>,
    candidate_indices: Vec<usize>,
}

/// Find introduced or behavior-changed production functions for which the
/// target snapshot has no complete structured call path from test-context
/// code.
///
/// The file graph is only a coarse prefilter. Exact, location-anchored usage
/// scans run inside each changed file's reverse importer closure and walk
/// enclosing callers until reaching test context. The result is static
/// analyzer evidence, not runtime coverage. Use [`missing_tests_worktree`] for worktree targets.
pub fn missing_tests_at_root(
    root: &Path,
    params: MissingTestsParams,
    options: &DiffAnalysisOptions,
    cancellation: &CancellationToken,
    retention_budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<MissingTestsResult, String> {
    missing_tests_impl(root, params, options, cancellation, retention_budget, None)
        .map_err(|error| error.to_string())
}

/// Analyze a worktree diff against a reused workspace analyzer.
pub fn missing_tests_worktree(
    root: &Path,
    analyzer: &dyn IAnalyzer,
    params: MissingTestsParams,
    options: &DiffAnalysisOptions,
    cancellation: &CancellationToken,
    retention_budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<MissingTestsResult, crate::diff_analysis::WorktreeDiffError> {
    let fence = match crate::diff_analysis::WorktreeSourceFence::capture(
        root,
        &DiffEndpointParams {
            base: params.base.clone(),
            target: params.target.clone(),
        },
        options,
        analyzer,
        cancellation,
    ) {
        Ok(fence) => Ok((analyzer, fence)),
        Err(crate::diff_analysis::WorktreeDiffError::Cancelled) => {
            Err(crate::diff_analysis::WorktreeDiffError::Cancelled)
        }
        Err(error) => return Err(error),
    };
    missing_tests_impl(
        root,
        params,
        options,
        cancellation,
        retention_budget,
        Some(fence),
    )
}

fn missing_tests_impl(
    root: &Path,
    params: MissingTestsParams,
    options: &DiffAnalysisOptions,
    cancellation: &CancellationToken,
    retention_budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    live: Option<super::FencedTarget<'_>>,
) -> Result<MissingTestsResult, crate::diff_analysis::WorktreeDiffError> {
    let mut work =
        prepare_missing_tests_at_root(root, params, options, cancellation, retention_budget)?;
    let live = match live {
        Some(Ok(live)) => Some(live),
        Some(Err(crate::diff_analysis::WorktreeDiffError::Cancelled)) => {
            return Ok(cancelled_missing_tests(work));
        }
        Some(Err(error)) => return Err(error),
        None => None,
    };
    if let Some((analyzer, fence)) = &live {
        match fence.finish(
            &work.prepared.file_changes,
            &work.prepared.worktree_directory_paths,
            *analyzer,
            cancellation,
        ) {
            Ok(()) if cancellation.is_cancelled() => return Ok(cancelled_missing_tests(work)),
            Ok(()) => {}
            Err(crate::diff_analysis::WorktreeDiffError::Cancelled) => {
                return Ok(cancelled_missing_tests(work));
            }
            Err(error) => return Err(error),
        }
    }
    if work.candidates.is_empty() {
        return Ok(finish_missing_tests(
            work,
            MissingTestsMode::FileImportsThenExactUsages,
            false,
            false,
            Vec::new(),
        ));
    }

    let target_context = {
        let _phase = cancellation.enter_phase("building the target file dependency graph");
        build_target_file_dependency_analyzer(
            &work.prepared,
            live.as_ref().map(|(analyzer, _)| *analyzer),
        )?
    };
    let target_analyzer = target_context.analyzer();
    crate::result_incomplete::ensure_resolution_allowing_cancellation(
        target_context.analyzer(),
        cancellation,
    )?;
    // The request boundary for every read below: the graph and exact-usage
    // stages fold their own scopes, and a read recorded anywhere else must not
    // leave the result reporting a complete answer (#15918).
    let request_scope = AnalyzerQueryScope::new(target_analyzer);
    let target_evidence = collect_target_evidence(
        target_analyzer,
        &target_diff_paths(&work.prepared),
        cancellation,
    );
    apply_file_graph_incompleteness(&mut work.candidates, &target_evidence);

    if let Some(graph) = target_evidence.graph.as_ref() {
        let exact_scope = AnalyzerQueryScope::with_cancellation(target_analyzer, cancellation);
        let exact_context = ScanUsagesExecutionContext::for_composite_query(cancellation.clone());
        for group in candidate_file_groups(target_analyzer, graph, &mut work.candidates) {
            trace_exact_test_reachability(
                target_analyzer,
                exact_scope.token(),
                &exact_context,
                &group.allowed_files,
                &group.candidate_indices,
                &mut work.candidates,
            );
        }
    }

    let graph_cancelled = target_evidence.graph_cancelled;
    let graph_incomplete = target_evidence.graph_incomplete;
    let unresolved = target_evidence.unresolved;
    let mut result = finish_missing_tests(
        work,
        MissingTestsMode::FileImportsThenExactUsages,
        graph_cancelled,
        graph_incomplete,
        unresolved,
    );
    crate::searchtools::summaries::fold_root_read_gap(
        &mut result,
        &request_scope,
        Some(cancellation),
    );
    Ok(result)
}

fn cancelled_missing_tests(mut work: PreparedMissingTests) -> MissingTestsResult {
    for candidate in &mut work.candidates {
        candidate
            .incomplete_reasons
            .insert(MissingTestsIncompleteReason::TargetGraphCancelled);
    }
    let mut result = finish_missing_tests(
        work,
        MissingTestsMode::FileImportsThenExactUsages,
        true,
        false,
        Vec::new(),
    );
    result.analysis.exact_usage_completion = FileGraphCompletion::Incomplete;
    result
}

/// A read gap that no stage attributed to a candidate is reported with the
/// existing usage-analysis reason: the exact scans read incomplete evidence.
impl crate::searchtools::summaries::ReadCompleted for MissingTestsResult {
    fn reports_complete(&self) -> bool {
        self.analysis.incomplete_reasons.is_empty()
    }

    fn mark_read_incomplete(
        &mut self,
        _reason: crate::searchtools::summaries::SummaryIncompleteReason,
    ) {
        let reasons = &mut self.analysis.incomplete_reasons;
        if !reasons.contains(&MissingTestsIncompleteReason::UsageAnalysisIncomplete) {
            reasons.push(MissingTestsIncompleteReason::UsageAnalysisIncomplete);
            reasons.sort();
        }
        self.analysis.exact_usage_completion = FileGraphCompletion::Incomplete;
    }
}

fn prepare_missing_tests_at_root(
    root: &Path,
    params: MissingTestsParams,
    options: &DiffAnalysisOptions,
    cancellation: &CancellationToken,
    retention_budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<PreparedMissingTests, crate::diff_analysis::WorktreeDiffError> {
    let prepared = PreparedDiff::at_root(
        root,
        DiffEndpointParams {
            base: params.base,
            target: params.target,
        },
        options,
        cancellation,
        retention_budget,
    )?;
    let endpoints = BlastRadiusEndpoints {
        base: prepared.base.label(),
        target: prepared.target.label(),
    };
    let paths_outside_file_graph = prepared
        .file_changes
        .iter()
        .filter(|change| !change.is_parseable)
        .filter_map(|change| change.path.as_ref().or(change.old_path.as_ref()).cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let symbol_changes = analyze_graph_symbol_changes(&prepared, false)?;
    let incomplete = symbol_changes.incomplete().to_vec();
    let symbol_changes = symbol_changes.into_symbol_changes();
    let mut candidates = changed_callables(&symbol_changes)
        .into_iter()
        .filter_map(|change| {
            let after = change.after?;
            let actionable = change.changes.iter().any(|tag| {
                matches!(
                    tag,
                    CallableChangeTag::Edited
                        | CallableChangeTag::Introduced
                        | CallableChangeTag::SignatureChanged
                )
            });
            let incomplete_reasons = match after.in_test_context {
                Some(true) => return None,
                Some(false) => BTreeSet::new(),
                None => BTreeSet::from([
                    MissingTestsIncompleteReason::TestStatusUnknownOutsideScopedDiffImage,
                ]),
            };
            actionable.then_some(CandidateState {
                record: MissingTestFunction {
                    before: change.before,
                    after,
                    changes: change.changes,
                    incomplete_reasons: Vec::new(),
                },
                reached: false,
                incomplete_reasons,
            })
        })
        .collect::<Vec<_>>();
    candidates.sort_by(|left, right| {
        left.record
            .after
            .path
            .cmp(&right.record.after.path)
            .then_with(|| {
                left.record
                    .after
                    .start_line
                    .cmp(&right.record.after.start_line)
            })
            .then_with(|| left.record.after.fqn.cmp(&right.record.after.fqn))
    });
    Ok(PreparedMissingTests {
        incomplete,
        prepared,
        endpoints,
        paths_outside_file_graph,
        candidates,
    })
}

fn apply_file_graph_incompleteness(
    candidates: &mut [CandidateState],
    target_evidence: &crate::blast_radius::TargetEvidence,
) {
    let reason = if target_evidence.graph_cancelled {
        Some(MissingTestsIncompleteReason::TargetGraphCancelled)
    } else if target_evidence.graph_incomplete {
        Some(MissingTestsIncompleteReason::CompilationScopeUnresolved)
    } else {
        None
    };
    if let Some(reason) = reason {
        for candidate in candidates {
            candidate.incomplete_reasons.insert(reason);
        }
    }
}

fn candidate_file_groups(
    analyzer: &dyn IAnalyzer,
    graph: &brokk_bifrost_analysis::analyzer::usages::workspace_graph::WorkspaceUsageRankingGraph,
    candidates: &mut [CandidateState],
) -> Vec<CandidateFileGroup> {
    let mut grouped_indices = BTreeMap::<String, Vec<usize>>::new();
    for (index, candidate) in candidates.iter().enumerate() {
        grouped_indices
            .entry(candidate.record.after.path.clone())
            .or_default()
            .push(index);
    }
    let mut groups = Vec::with_capacity(grouped_indices.len());
    for (path, candidate_indices) in grouped_indices {
        let Some(seed_file) = analyzer
            .project()
            .file_by_rel_path(Path::new(&path))
            .filter(|file| graph.node_indices_by_file.contains_key(file))
        else {
            for index in candidate_indices {
                candidates[index]
                    .incomplete_reasons
                    .insert(MissingTestsIncompleteReason::UnresolvedChangedPath);
            }
            continue;
        };
        groups.push(CandidateFileGroup {
            allowed_files: reverse_reachable_files(graph, std::iter::once(&seed_file)),
            candidate_indices,
        });
    }
    groups
}

fn finish_missing_tests(
    work: PreparedMissingTests,
    mode: MissingTestsMode,
    graph_cancelled: bool,
    graph_incomplete: bool,
    unresolved_changed_paths: Vec<String>,
) -> MissingTestsResult {
    let PreparedMissingTests {
        incomplete,
        prepared: _,
        endpoints,
        paths_outside_file_graph,
        candidates,
    } = work;
    let mut global_reasons = BTreeSet::new();
    // Snapshot metadata can be partial while the target graph and its usage
    // lookups closed. Preserve their independently proven outcomes and mark
    // the metadata gap at the request boundary.
    for entry in &incomplete {
        use crate::result_incomplete::ToolResultIncompleteReason as R;
        global_reasons.insert(if entry.reason == R::Cancelled {
            MissingTestsIncompleteReason::TargetGraphCancelled
        } else {
            MissingTestsIncompleteReason::CompilationScopeUnresolved
        });
    }
    if graph_cancelled {
        global_reasons.insert(MissingTestsIncompleteReason::TargetGraphCancelled);
    }
    if graph_incomplete {
        global_reasons.insert(MissingTestsIncompleteReason::CompilationScopeUnresolved);
    }
    if !unresolved_changed_paths.is_empty() {
        global_reasons.insert(MissingTestsIncompleteReason::UnresolvedChangedPath);
    }
    let candidate_function_count = candidates.len();
    let reached_function_count = candidates
        .iter()
        .filter(|candidate| candidate.reached && candidate.record.after.in_test_context.is_some())
        .count();
    let mut missing_functions = Vec::new();
    let mut indeterminate_functions = Vec::new();
    for mut candidate in candidates {
        if candidate.reached && candidate.record.after.in_test_context.is_some() {
            continue;
        }
        candidate.record.incomplete_reasons = candidate.incomplete_reasons.into_iter().collect();
        global_reasons.extend(candidate.record.incomplete_reasons.iter().copied());
        if candidate.record.incomplete_reasons.is_empty() {
            missing_functions.push(candidate.record);
        } else {
            indeterminate_functions.push(candidate.record);
        }
    }
    let missing_function_count = missing_functions.len();
    let indeterminate_function_count = indeterminate_functions.len();
    assert_eq!(
        candidate_function_count,
        reached_function_count + missing_function_count + indeterminate_function_count,
        "every missing-tests candidate has exactly one outcome"
    );
    let file_graph_completion =
        if graph_cancelled || graph_incomplete || !unresolved_changed_paths.is_empty() {
            FileGraphCompletion::Incomplete
        } else {
            FileGraphCompletion::Complete
        };
    let exact_usage_completion = if indeterminate_functions.is_empty() {
        FileGraphCompletion::Complete
    } else {
        FileGraphCompletion::Incomplete
    };

    MissingTestsResult {
        endpoints,
        analysis: MissingTestsAnalysis {
            mode,
            file_graph_completion,
            exact_usage_completion,
            candidate_function_count,
            reached_function_count,
            missing_function_count,
            indeterminate_function_count,
            paths_outside_file_graph,
            unresolved_changed_paths,
            incomplete_reasons: global_reasons.into_iter().collect(),
        },
        missing_functions,
        indeterminate_functions,
    }
}

fn trace_exact_test_reachability(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    context: &ScanUsagesExecutionContext,
    allowed_files: &BTreeSet<ProjectFile>,
    candidate_indices: &[usize],
    candidates: &mut [CandidateState],
) {
    let allowed_paths = allowed_files
        .iter()
        .map(|file| normalized_path(file.rel_path()))
        .collect::<Vec<_>>();
    let mut units = BTreeMap::<DeclarationId, CodeUnit>::new();
    let mut pending = BTreeSet::<(usize, DeclarationId)>::new();
    let mut visited = BTreeSet::<(usize, DeclarationId)>::new();
    let mut outcomes = BTreeMap::<DeclarationId, ExactNodeOutcome>::new();

    for &candidate_index in candidate_indices {
        let after = &candidates[candidate_index].record.after;
        let Some(unit) = resolve_changed_function(analyzer, after) else {
            candidates[candidate_index]
                .incomplete_reasons
                .insert(MissingTestsIncompleteReason::ChangedFunctionUnresolved);
            continue;
        };
        let id = unit.declaration_id();
        units.entry(id.clone()).or_insert(unit);
        pending.insert((candidate_index, id));
    }

    while !pending.is_empty() {
        let unscanned_ids = pending
            .iter()
            .map(|(_, id)| id)
            .filter(|id| !outcomes.contains_key(*id))
            .cloned()
            .collect::<BTreeSet<_>>();
        if !unscanned_ids.is_empty() {
            let frontier = unscanned_ids
                .iter()
                .map(|id| units[id].clone())
                .collect::<Vec<_>>();
            let targets = frontier
                .iter()
                .map(|unit| scan_target(analyzer, unit))
                .collect::<Option<Vec<_>>>();
            let Some(targets) = targets else {
                for id in unscanned_ids {
                    let mut outcome = ExactNodeOutcome::default();
                    outcome
                        .incomplete_reasons
                        .insert(MissingTestsIncompleteReason::ChangedFunctionUnresolved);
                    outcomes.insert(id, outcome);
                }
                continue;
            };
            let result = scan_usages_by_location_with_context(
                analyzer,
                token,
                ScanUsagesByLocationParams {
                    targets,
                    include_tests: true,
                    paths: Some(allowed_paths.clone()),
                    include_same_owner: true,
                },
                context,
            );
            assert_eq!(
                frontier.len(),
                result.results.len(),
                "one exact usage result is returned for each frontier declaration"
            );
            for (unit, entry) in frontier.into_iter().zip(result.results) {
                let outcome = exact_node_outcome(analyzer, entry);
                for caller in outcome.callers.values() {
                    units
                        .entry(caller.declaration_id())
                        .or_insert_with(|| caller.clone());
                }
                outcomes.insert(unit.declaration_id(), outcome);
            }
        }

        propagate_reachability_frontier(&mut pending, &mut visited, &outcomes, candidates);
    }
}

fn resolve_changed_function(
    analyzer: &dyn IAnalyzer,
    symbol: &BlastRadiusCallableSymbol,
) -> Option<CodeUnit> {
    let file = analyzer
        .project()
        .file_by_rel_path(Path::new(&symbol.path))?;
    // Serialized callable symbols carry an FQN and lines, not byte offsets.
    crate::diff_analysis::declaration_by_fqn_and_lines(
        analyzer,
        &file,
        &symbol.fqn,
        &symbol.signature,
        symbol.start_line,
        symbol.end_line,
    )
    .filter(|unit| unit.is_function())
}

fn scan_target(analyzer: &dyn IAnalyzer, unit: &CodeUnit) -> Option<ScanUsagesTarget> {
    let range = analyzer
        .location_ranges(unit)
        .into_iter()
        .min_by_key(|range| (range.start_line, range.start_byte))?;
    Some(ScanUsagesTarget {
        path: normalized_path(unit.source().rel_path()),
        line: range.start_line.max(1),
        column: None,
        symbol: Some(unit.fq_name()),
    })
}

/// One caller file's source and line starts, read the first time a hit in
/// that file carries exact columns. `None` means not read yet; `Some(None)`
/// means the read failed. It lives for one file group only, so the traversal
/// never retains more than one caller file's source.
type CallerSource = Option<Option<(String, Vec<usize>)>>;

fn enclosing_usage_location(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    hit: &crate::searchtools::scan_usages::UsageLocation,
    caller_source: &mut CallerSource,
) -> Option<CodeUnit> {
    let (Some(column), Some(end_column), Some(end_line)) =
        (hit.column, hit.end_column, hit.end_line)
    else {
        return analyzer.enclosing_code_unit_for_lines(
            file,
            hit.line,
            hit.end_line.unwrap_or(hit.line),
        );
    };
    let (source, starts) = caller_source
        .get_or_insert_with(|| {
            analyzer.project().read_source(file).ok().map(|source| {
                let starts = brokk_bifrost_core::text_utils::compute_line_starts(&source);
                (source, starts)
            })
        })
        .as_ref()?;
    let (source, starts) = (source.as_str(), starts.as_slice());
    let offset = |line: usize, column: usize| {
        if column == 0 {
            return None;
        }
        let start = *starts.get(line.checked_sub(1)?)?;
        let end = starts.get(line).copied().unwrap_or(source.len());
        let byte =
            brokk_bifrost_core::analyzer::usages::reference_site::byte_offset_for_character_column(
                source, start, end, line, column,
            )
            .ok()?;
        (brokk_bifrost_core::text_utils::line_column_for_offset(source, starts, byte)
            == (line, column))
            .then_some(byte)
    };
    let range = brokk_bifrost_core::analyzer::model::Range {
        start_byte: offset(hit.line, column)?,
        end_byte: offset(end_line, end_column)?,
        start_line: hit.line,
        end_line,
    };
    analyzer.enclosing_code_unit(file, &range)
}

fn exact_node_outcome(analyzer: &dyn IAnalyzer, entry: ScanUsagesEntry) -> ExactNodeOutcome {
    let mut outcome = ExactNodeOutcome::default();
    if let Some(reason) = entry.completion.incomplete_reason() {
        outcome
            .incomplete_reasons
            .insert(map_scan_incomplete_reason(reason));
    }
    match entry.status {
        ScanUsagesStatus::NotFound => {
            outcome
                .incomplete_reasons
                .insert(MissingTestsIncompleteReason::UsageTargetNotFound);
        }
        ScanUsagesStatus::Ambiguous => {
            outcome
                .incomplete_reasons
                .insert(MissingTestsIncompleteReason::UsageTargetAmbiguous);
        }
        ScanUsagesStatus::Failure => {
            outcome
                .incomplete_reasons
                .insert(MissingTestsIncompleteReason::UsageAnalysisFailure);
        }
        ScanUsagesStatus::TooManyCallsites => {
            outcome
                .incomplete_reasons
                .insert(MissingTestsIncompleteReason::UsageCallsites);
        }
        ScanUsagesStatus::UnverifiedAbsent => {
            outcome
                .incomplete_reasons
                .insert(MissingTestsIncompleteReason::UnprovenReferences);
        }
        ScanUsagesStatus::Found
        | ScanUsagesStatus::VerifiedAbsent
        | ScanUsagesStatus::NoExternalUsages => {}
    }
    if !entry.unproven_files.is_empty() || entry.unproven_hits.is_some_and(|count| count > 0) {
        outcome
            .incomplete_reasons
            .insert(MissingTestsIncompleteReason::UnprovenReferences);
    }

    for group in entry.files.iter().chain(&entry.same_owner_files) {
        let Some(file) = analyzer.project().file_by_rel_path(Path::new(&group.path)) else {
            outcome
                .incomplete_reasons
                .insert(MissingTestsIncompleteReason::UsageSiteWithoutEnclosingDeclaration);
            continue;
        };
        let mut caller_source = CallerSource::None;
        for hit in &group.hits {
            if match test_file_context(analyzer, &file) {
                Ok(value) => value,
                Err(reason) => {
                    analyzer.record_query_incomplete(reason);
                    outcome
                        .incomplete_reasons
                        .insert(MissingTestsIncompleteReason::UsageAnalysisIncomplete);
                    continue;
                }
            } {
                outcome.reaches_test_context = true;
                continue;
            }
            let Some(caller) = enclosing_usage_location(analyzer, &file, hit, &mut caller_source)
            else {
                outcome
                    .incomplete_reasons
                    .insert(MissingTestsIncompleteReason::UsageSiteWithoutEnclosingDeclaration);
                continue;
            };
            if match analyzer.in_test_region(&caller) {
                Ok(value) => value,
                Err(reason) => {
                    analyzer.record_query_incomplete(reason);
                    outcome
                        .incomplete_reasons
                        .insert(MissingTestsIncompleteReason::UsageAnalysisIncomplete);
                    continue;
                }
            } {
                outcome.reaches_test_context = true;
            } else if caller.is_function() || caller.is_class() {
                outcome.callers.insert(caller.declaration_id(), caller);
            } else {
                outcome
                    .incomplete_reasons
                    .insert(MissingTestsIncompleteReason::UsageSiteWithoutEnclosingDeclaration);
            }
        }
    }
    outcome
}

pub(crate) fn test_file_context(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
) -> Result<bool, brokk_bifrost_analysis::analyzer::QueryReadIncomplete> {
    let path = normalized_path(file.rel_path());
    if test_paths::is_test_like_path(&path, language_for_file(file)) {
        Ok(true)
    } else {
        analyzer.file_is_test_only(file)
    }
}

fn map_scan_incomplete_reason(reason: ScanUsagesIncompleteReason) -> MissingTestsIncompleteReason {
    match reason {
        ScanUsagesIncompleteReason::Cancelled => MissingTestsIncompleteReason::UsageCancelled,
        ScanUsagesIncompleteReason::TimeBudget => MissingTestsIncompleteReason::UsageTimeBudget,
        ScanUsagesIncompleteReason::CandidateFiles => {
            MissingTestsIncompleteReason::UsageCandidateFiles
        }
        ScanUsagesIncompleteReason::SourceBytes => MissingTestsIncompleteReason::UsageSourceBytes,
        ScanUsagesIncompleteReason::Callsites => MissingTestsIncompleteReason::UsageCallsites,
        ScanUsagesIncompleteReason::ResponseBudget => {
            MissingTestsIncompleteReason::UsageResponseBudget
        }
        ScanUsagesIncompleteReason::ResolutionCandidates => {
            MissingTestsIncompleteReason::UsageResolutionCandidates
        }
        // Reachable only if a changed-file path stops naming a workspace file
        // between the graph walk and the usage scan; the generic reason says
        // the usage evidence is short without inventing a schema variant for a
        // selector this caller derives from the workspace itself.
        ScanUsagesIncompleteReason::UnmatchedPaths
        | ScanUsagesIncompleteReason::SemanticAnalysis
        | ScanUsagesIncompleteReason::SourceUnavailable => {
            MissingTestsIncompleteReason::UsageAnalysisIncomplete
        }
    }
}

impl RenderText for MissingTestsResult {
    fn render_text(&self, options: RenderOptions) -> String {
        let (heading, description, traversal_label) = match self.analysis.mode {
            MissingTestsMode::FileImportsThenExactUsages => (
                "# Missing-test candidates (bounded structured usage evidence)",
                "The file graph narrows the search; exact static usage paths determine reachability. This is not runtime coverage.",
                "exact usage traversal",
            ),
            MissingTestsMode::FileGraphNarrowedBindingReachability => (
                "# Missing-test candidates (canonical binding reachability)",
                "The file graph schedules the search; proven canonical binding edges determine reachability. This is not runtime coverage.",
                "binding reachability",
            ),
        };
        let mut lines = vec![
            heading.to_string(),
            String::new(),
            description.to_string(),
            String::new(),
            format!(
                "- Endpoints: `{}` -> `{}`",
                self.endpoints.base, self.endpoints.target
            ),
            format!(
                "- Candidates: {} ({} reached, {} missing, {} indeterminate)",
                self.analysis.candidate_function_count,
                self.analysis.reached_function_count,
                self.analysis.missing_function_count,
                self.analysis.indeterminate_function_count
            ),
            format!(
                "- File graph: `{:?}`; {traversal_label}: `{:?}`",
                self.analysis.file_graph_completion, self.analysis.exact_usage_completion,
            ),
        ];
        if !self.analysis.incomplete_reasons.is_empty() {
            lines.push(format!(
                "- Incomplete reasons: `{:?}`",
                self.analysis.incomplete_reasons
            ));
        }
        render_function_section(
            &mut lines,
            "Functions with no structured path from test context",
            &self.missing_functions,
            options,
        );
        render_function_section(
            &mut lines,
            "Indeterminate functions",
            &self.indeterminate_functions,
            options,
        );
        if self.missing_functions.is_empty() && self.indeterminate_functions.is_empty() {
            lines.push(String::new());
            lines.push("No missing-test candidates found.".to_string());
        }
        lines.join("\n")
    }
}

fn render_function_section(
    lines: &mut Vec<String>,
    heading: &str,
    functions: &[MissingTestFunction],
    options: RenderOptions,
) {
    if functions.is_empty() {
        return;
    }
    lines.push(String::new());
    lines.push(format!("## {heading}"));
    lines.push(String::new());
    for function in functions {
        let location = if options.render_line_numbers {
            format!("{}:{}", function.after.path, function.after.start_line)
        } else {
            function.after.path.clone()
        };
        if function.after.in_test_context.is_none() {
            lines.push(
                "- Test status unknown: the files that decide it are outside the scoped diff image"
                    .into(),
            );
        }
        lines.push(format!(
            "- `{}` at `{}` ({:?}){}",
            function.after.fqn,
            location,
            function.changes,
            if function.incomplete_reasons.is_empty() {
                String::new()
            } else {
                format!("; incomplete: {:?}", function.incomplete_reasons)
            }
        ));
    }
}

#[cfg(test)]
mod tests {

    use crate::blast_radius::missing_tests::*;

    use brokk_bifrost_core::test_support::write_file as write;
    use brokk_bifrost_test_macros::hardwon;
    use git2::Repository;
    use std::fs;

    #[test]
    #[hardwon(
        "#12545: same-line caller locations must use character columns to recover the correct owner"
    )]
    fn same_line_usage_location_recovers_unicode_caller() {
        use crate::searchtools::scan_usages::UsageLocation;
        use brokk_bifrost_analysis::{Language, test_support::no_host_jdk_config};
        let source =
            "class Sample { void first() { String s = \"\u{e9}\"; second(); } void second() {} }\n";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Java)
            .file("Sample.java", source)
            .with_git()
            .build();
        let file = project.file("Sample.java");
        let workspace = project.workspace_analyzer(no_host_jdk_config());
        let analyzer = workspace.analyzer();
        let start = source.find("second()").unwrap();
        let starts = brokk_bifrost_core::text_utils::compute_line_starts(source);
        let (line, column) =
            brokk_bifrost_core::text_utils::line_column_for_offset(source, &starts, start);
        let (end_line, end_column) = brokk_bifrost_core::text_utils::line_column_for_offset(
            source,
            &starts,
            start + "second".len(),
        );
        let hit = UsageLocation {
            line,
            column: Some(column),
            end_line: Some(end_line),
            end_column: Some(end_column),
            enclosing: String::new(),
            kind: None,
            reason_kind: None,
            snippet: None,
            confidence: 1.0,
        };
        let caller = enclosing_usage_location(analyzer, &file, &hit, &mut None).unwrap();
        assert_eq!(caller.identifier(), "first");
    }

    #[test]
    #[hardwon(
        "#8643: missing-tests text printed a changed function one line below its declaration"
    )]
    fn missing_tests_text_uses_declaration_line() {
        let temp = tempfile::tempdir().expect("temporary repository");
        let root = temp.path();
        write(
            root,
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        write(
            root,
            "src/lib.rs",
            "// Header.\n\npub fn uncovered() -> i32 { 1 }\n",
        );
        let repo = Repository::init(root).expect("initialize repository");
        commit_all(&repo, "base");
        write(
            root,
            "src/lib.rs",
            "// Header.\n\npub fn uncovered() -> i32 { 2 }\n",
        );
        let target = commit_all(&repo, "target");

        let result = missing_tests_at_root(
            root,
            MissingTestsParams {
                base: None,
                target: Some(target.to_string()),
            },
            &DiffAnalysisOptions::default(),
            &CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .expect("missing tests");
        let candidate = result
            .missing_functions
            .iter()
            .chain(&result.indeterminate_functions)
            .find(|function| function.after.name == "uncovered")
            .expect("changed function appears in the report");
        assert_eq!(candidate.after.start_line, 3);
        let rendered = result.render_text(RenderOptions::default());
        assert!(rendered.contains(" at `src/lib.rs:3`"), "{rendered}");
    }

    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    fn exact_usage_narrowing_distinguishes_siblings_and_follows_callers() {
        let temp = tempfile::tempdir().expect("temporary repository");
        let root = temp.path();
        write(
            root,
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        write(
            root,
            "src/lib.rs",
            "pub mod covered;\npub mod helper;\npub mod uncovered;\npub mod deleted;\npub mod moved;\n",
        );
        write(
            root,
            "src/covered.rs",
            "pub fn direct() -> i32 {\n    1\n}\n\npub fn sibling() -> i32 {\n    1\n}\n\npub fn indirect() -> i32 {\n    1\n}\n",
        );
        write(
            root,
            "src/helper.rs",
            "use crate::covered::indirect;\n\npub fn helper() -> i32 {\n    indirect()\n}\n",
        );
        write(
            root,
            "src/uncovered.rs",
            "pub fn uncovered() -> i32 {\n    1\n}\n",
        );
        write(
            root,
            "src/deleted.rs",
            "pub fn deleted() -> i32 {\n    1\n}\n",
        );
        write(root, "src/moved.rs", "pub fn moved() -> i32 {\n    1\n}\n");
        write(
            root,
            "tests/service.rs",
            "use fixture::covered::direct;\nuse fixture::helper::helper;\n\n#[test]\nfn paths() {\n    let _ = direct();\n    let _ = helper();\n}\n",
        );
        let repo = Repository::init(root).expect("initialize repository");
        commit_all(&repo, "base");

        write(
            root,
            "src/covered.rs",
            "pub fn direct() -> i32 {\n    2\n}\n\npub fn sibling() -> i32 {\n    2\n}\n\npub fn indirect() -> i32 {\n    2\n}\n",
        );
        write(
            root,
            "src/uncovered.rs",
            "pub fn uncovered() -> i32 {\n    2\n}\n\npub fn introduced(input: i32) -> i32 {\n    if input > 0 { input } else { -input }\n}\n",
        );
        write(
            root,
            "src/lib.rs",
            "pub mod covered;\npub mod helper;\npub mod uncovered;\npub mod relocated;\n",
        );
        fs::remove_file(root.join("src/deleted.rs")).expect("delete source");
        fs::rename(root.join("src/moved.rs"), root.join("src/relocated.rs")).expect("move source");
        write(
            root,
            "tests/service.rs",
            "use fixture::covered::direct;\nuse fixture::helper::helper;\n\n#[test]\nfn paths() {\n    let _ = direct();\n    let _ = helper();\n}\n",
        );
        let target = commit_all(&repo, "target");

        let result = missing_tests_at_root(
            root,
            MissingTestsParams {
                base: None,
                target: Some(target.to_string()),
            },
            &DiffAnalysisOptions::default(),
            &CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .expect("missing tests");

        assert_eq!(5, result.analysis.candidate_function_count, "{result:#?}");
        assert_eq!(2, result.analysis.reached_function_count);
        assert_eq!(3, result.analysis.missing_function_count);
        assert_eq!(0, result.analysis.indeterminate_function_count);
        assert_eq!(
            FileGraphCompletion::Complete,
            result.analysis.file_graph_completion
        );
        assert_eq!(
            FileGraphCompletion::Complete,
            result.analysis.exact_usage_completion
        );
        let missing = result
            .missing_functions
            .iter()
            .map(|function| function.after.name.as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            BTreeSet::from(["introduced", "sibling", "uncovered"]),
            missing
        );
        assert!(
            result
                .missing_functions
                .iter()
                .all(|function| function.after.name != "deleted"
                    && function.after.name != "moved"
                    && function.after.name != "paths")
        );
    }

    #[test]
    fn missing_tests_preserves_library_target_test_context() {
        let temp = tempfile::tempdir().expect("temporary repository");
        let root = temp.path();
        write(
            root,
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        write(root, "src/lib.rs", "pub mod changed;\npub mod tests;\n");
        write(
            root,
            "src/changed.rs",
            "pub fn covered() -> i32 {\n    1\n}\n\npub fn uncovered() -> i32 {\n    1\n}\n",
        );
        write(
            root,
            "src/tests/mod.rs",
            "use crate::changed::covered;\n\npub fn witness() -> i32 {\n    covered()\n}\n",
        );
        let repo = Repository::init(root).expect("initialize repository");
        commit_all(&repo, "base");
        write(
            root,
            "src/changed.rs",
            "pub fn covered() -> i32 {\n    2\n}\n\npub fn uncovered() -> i32 {\n    2\n}\n",
        );
        // Scoped endpoint images hold only changed files; without a target root,
        // module ancestry is unavailable (#11385). Touch the parent to retain
        // production evidence and exercise the original reference behavior.
        write(
            root,
            "src/lib.rs",
            "pub mod changed;\npub mod tests;\n// endpoint context\n",
        );
        let target = commit_all(&repo, "target");

        let result = missing_tests_at_root(
            root,
            MissingTestsParams {
                base: None,
                target: Some(target.to_string()),
            },
            &DiffAnalysisOptions::default(),
            &CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .expect("missing tests");

        assert_eq!(2, result.analysis.candidate_function_count, "{result:#?}");
        assert_eq!(1, result.analysis.reached_function_count, "{result:#?}");
        assert_eq!(1, result.analysis.missing_function_count, "{result:#?}");
        assert_eq!(
            0, result.analysis.indeterminate_function_count,
            "{result:#?}"
        );
    }

    #[test]
    fn cancelled_file_graph_never_claims_a_missing_function() {
        let temp = tempfile::tempdir().expect("temporary repository");
        let root = temp.path();
        write(root, "src/value.py", "def value():\n    return 1\n");
        let repo = Repository::init(root).expect("initialize repository");
        commit_all(&repo, "base");
        write(root, "src/value.py", "def value():\n    return 2\n");
        let target = commit_all(&repo, "target");
        // Pin cancellation of the file graph, after diff preparation. A
        // cancelled request may instead stop at a contended cache-build lock
        // during preparation, before its changed functions are known.
        let mut work = prepare_missing_tests_at_root(
            root,
            MissingTestsParams {
                base: None,
                target: Some(target.to_string()),
            },
            &DiffAnalysisOptions::default(),
            &CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .expect("prepare changed functions before cancelling the graph");
        let target_context = build_target_file_dependency_analyzer(&work.prepared, None)
            .expect("prepare the target analyzer before cancelling the graph");
        let cancellation = CancellationToken::default();
        cancellation.cancel();
        let evidence = collect_target_evidence(
            target_context.analyzer(),
            &target_diff_paths(&work.prepared),
            &cancellation,
        );
        assert!(evidence.graph_cancelled);
        assert!(evidence.graph.is_none());
        apply_file_graph_incompleteness(&mut work.candidates, &evidence);
        let result = finish_missing_tests(
            work,
            MissingTestsMode::FileImportsThenExactUsages,
            evidence.graph_cancelled,
            evidence.graph_incomplete,
            evidence.unresolved,
        );

        assert!(result.missing_functions.is_empty());
        assert_eq!(1, result.indeterminate_functions.len());
        assert_eq!(
            vec![MissingTestsIncompleteReason::TargetGraphCancelled],
            result.indeterminate_functions[0].incomplete_reasons
        );
    }
}
