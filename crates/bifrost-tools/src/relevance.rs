use brokk_bifrost_analysis::analyzer::usages::file_usage_graph::WorkspaceFileUsageGraphBuildOutcome;

use brokk_bifrost_analysis::analyzer::usages::file_usage_graph::build_workspace_file_usage_graph_with_cancellation;

use brokk_bifrost_core::analyzer::capabilities::WorkspaceImportGapCause;

use brokk_bifrost_core::analyzer::usages::inverted_edges::UsageReferenceCounts;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::UsageEcosystem;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::WorkspaceUsageCatalog;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::WorkspaceUsageGraphBuildOutcome;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::WorkspaceUsageRankingGraph as UsageRankingGraph;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::build_workspace_usage_graph_with_cancellation;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph_cache::WorkspaceUsageGraphCacheAcquisition;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph_cache::WorkspaceUsageGraphCacheBuildOutcome;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph_cache::WorkspaceUsageGraphCacheKey;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph_cache::WorkspaceUsageGraphCacheLifecycle;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph_cache::WorkspaceUsageGraphKind;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
use brokk_bifrost_analysis::analyzer::usages::workspace_graph_cache::WorkspaceUsageGraphProducer;
use brokk_bifrost_core::analyzer::query_token::QueryScope;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_core::analyzer::project::Project;

use crate::searchtools::navigation::SimpleCaseFolder;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::compact_graph::CompactDirectedGraph;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;

use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::gitblob;
use brokk_bifrost_core::profiling;
use git2::{Oid, Repository};
use moka::sync::Cache;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[cfg(any(test, feature = "test-support"))]
#[path = "selected_exact_relevance.rs"]
pub(crate) mod selected_exact_relevance;
#[cfg(any(test, feature = "test-support"))]
pub use crate::relevance::selected_exact_relevance::SelectedExactRelevanceTelemetry;
#[cfg(any(test, feature = "test-support"))]
pub use crate::relevance::selected_exact_relevance::SelectedExactUsageGraphLifecycle;

const ALPHA: f64 = 0.85;
pub(crate) fn selected_usage_ecosystems<'a>(
    analyzer: &dyn IAnalyzer,
    files: impl IntoIterator<Item = &'a ProjectFile>,
) -> BTreeSet<UsageEcosystem> {
    selected_usage_files(analyzer, files)
        .into_iter()
        .map(|file| UsageEcosystem::of(file.declaration_language()))
        .collect()
}

fn selected_usage_files<'a>(
    analyzer: &dyn IAnalyzer,
    files: impl IntoIterator<Item = &'a ProjectFile>,
) -> Vec<&'a ProjectFile> {
    let files: Vec<_> = files.into_iter().collect();
    let claimed: HashSet<_> = if files
        .iter()
        .any(|file| file.language() == brokk_bifrost_core::analyzer::model::Language::None)
    {
        analyzer.claimed_files().into_iter().collect()
    } else {
        HashSet::default()
    };
    files
        .into_iter()
        .filter(|file| {
            file.language() != brokk_bifrost_core::analyzer::model::Language::None
                || claimed.contains(*file)
        })
        .collect()
}
const CONVERGENCE_EPSILON: f64 = 1.0e-6;
const SCORE_BUCKET_SCALE: f64 = 1.0e9;
const MAX_ITERS: usize = 75;
const IMPORT_DEPTH: usize = 2;
const COMMITS_TO_PROCESS: usize = 1_000;
/// How deep the cascade reads the file-level co-edit ranking. The campaign that
/// measured the tiers fed them exactly this many co-edit results, and a file
/// ranked past it lands in the directory-affinity tier instead.
const CASCADE_COEDIT_DEPTH: usize = 50;
/// How often a pending `git` child is checked against the caller's cancellation
/// token. The wait is otherwise idle, so this only bounds how long an expired
/// request budget keeps a doomed subprocess alive.
const GIT_SUBPROCESS_POLL_INTERVAL: Duration = Duration::from_millis(25);
pub(crate) const DEFAULT_RECENCY_HALF_LIFE: f64 = 250.0;
const NATIVE_RENAME_THRESHOLD: u16 = 50;
const NATIVE_RENAME_TOKEN_OVERLAP_THRESHOLD: f64 = 0.90;
const COMMIT_CHANGE_CACHE_MAX_ENTRIES: u64 = 50_000;
static GIT_COMMITS_SCANNED: AtomicUsize = AtomicUsize::new(0);
static GIT_COMMITS_WITH_CHURN: AtomicUsize = AtomicUsize::new(0);
static GIT_STATUS_ADDED: AtomicUsize = AtomicUsize::new(0);
static GIT_STATUS_DELETED: AtomicUsize = AtomicUsize::new(0);
static GIT_STATUS_RENAMED: AtomicUsize = AtomicUsize::new(0);
static GIT_STATUS_COPIED: AtomicUsize = AtomicUsize::new(0);
static GIT_NATIVE_RENAME_CANDIDATES: AtomicUsize = AtomicUsize::new(0);
static GIT_FIND_SIMILAR_MICROS: AtomicU64 = AtomicU64::new(0);
fn reset_git_counters() {
    GIT_COMMITS_SCANNED.store(0, Ordering::Relaxed);
    GIT_COMMITS_WITH_CHURN.store(0, Ordering::Relaxed);
    GIT_STATUS_ADDED.store(0, Ordering::Relaxed);
    GIT_STATUS_DELETED.store(0, Ordering::Relaxed);
    GIT_STATUS_RENAMED.store(0, Ordering::Relaxed);
    GIT_STATUS_COPIED.store(0, Ordering::Relaxed);
    GIT_NATIVE_RENAME_CANDIDATES.store(0, Ordering::Relaxed);
    GIT_FIND_SIMILAR_MICROS.store(0, Ordering::Relaxed);
}

fn git_counters_note() -> String {
    format!(
        concat!(
            "git-counters commits_scanned={} commits_with_churn={} ",
            "A={} D={} R={} C={} native_rename_candidates={} ",
            "find_similar_ms={:.1}"
        ),
        GIT_COMMITS_SCANNED.load(Ordering::Relaxed),
        GIT_COMMITS_WITH_CHURN.load(Ordering::Relaxed),
        GIT_STATUS_ADDED.load(Ordering::Relaxed),
        GIT_STATUS_DELETED.load(Ordering::Relaxed),
        GIT_STATUS_RENAMED.load(Ordering::Relaxed),
        GIT_STATUS_COPIED.load(Ordering::Relaxed),
        GIT_NATIVE_RENAME_CANDIDATES.load(Ordering::Relaxed),
        GIT_FIND_SIMILAR_MICROS.load(Ordering::Relaxed) as f64 / 1000.0
    )
}

fn note_git_counters() {
    if !profiling::enabled() {
        return;
    }
    profiling::note(git_counters_note());
}

#[derive(Debug, Clone, PartialEq)]
struct FileRelevance {
    file: ProjectFile,
    score: f64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MostRelevantFilesRankingMode {
    /// Priority tiers over mirror, stem, co-edit, directory and import
    /// evidence. The default selected by the co-edit retrieval evaluation
    /// (issue #2127).
    #[default]
    Cascade,
    HistoryImports,
    UsageGraph,
    UsageGraphExact,
}

#[derive(Clone, Copy, Debug)]
struct UsageReferenceWeights {
    calls: f64,
    members: f64,
    types: f64,
    other: f64,
}

pub(crate) enum MostRelevantProjectFilesOutcome {
    Complete(Vec<ProjectFile>),
    /// The usage graph contributed sound positive evidence but could not prove
    /// that its inventory was complete. History and imports still fill the
    /// remaining slots before this outcome is returned.
    UsageGraphIncomplete(Vec<ProjectFile>),
    /// Ranked without the commit-history leg, which this repository could not
    /// supply within the request. The files are a real ranking from the local
    /// import graph, so the caller returns them and reports the response as
    /// incomplete rather than failing.
    HistoryUnavailable(Vec<ProjectFile>),
    HistoryPartial(Vec<ProjectFile>),
    UsageGraphIncompleteAndHistoryPartial(Vec<ProjectFile>),
    ImportNeighbourhoodIncompleteAndHistoryPartial(Vec<ProjectFile>),
    /// Both independent quality shortfalls occurred in the same ranking.
    UsageGraphIncompleteAndHistoryUnavailable(Vec<ProjectFile>),
    /// The reverse-import batch could not certify a complete neighbourhood.
    ImportNeighbourhoodIncomplete(Vec<ProjectFile>),
    /// Both the reverse-import neighbourhood and history were unavailable.
    ImportNeighbourhoodIncompleteAndHistoryUnavailable(Vec<ProjectFile>),
    Cancelled,
}

enum UsageGraphAcquisition<T> {
    Complete(T, Option<WorkspaceUsageGraphCacheLifecycle>),
    Incomplete(T),
    Cancelled,
    Stale,
}

pub(crate) enum Cancellable<T> {
    Complete(T),
    Incomplete(T),
    Cancelled,
}

impl UsageReferenceWeights {
    // Calibrated against deterministic git co-change retrieval on eight
    // repositories spanning Python, TypeScript, PHP, Java, Go, C++, and Rust.
    // The deliberately subtle bias improved the macro average without the Go
    // regression caused by more aggressive call-first profiles.
    const CALIBRATED: Self = Self {
        calls: 1.5,
        members: 1.25,
        types: 1.0,
        other: 0.875,
    };

    fn combine(self, counts: UsageReferenceCounts) -> f64 {
        f64::from(counts.calls) * self.calls
            + f64::from(counts.members) * self.members
            + f64::from(counts.types) * self.types
            + f64::from(counts.other) * self.other
    }
}

/// Rank files related to `seeds` by git co-change, then by import PageRank.
///
/// The returned status describes the history leg. When history is unavailable,
/// the local import leg still fills the ranking. Cancellation instead stops the
/// import leg and returns no ranked prefix for publication.
pub(crate) fn most_relevant_project_files_with_half_life(
    analyzer: &dyn IAnalyzer,
    seeds: &[(ProjectFile, f64)],
    top_k: usize,
    half_life: Option<f64>,
    cancellation: &CancellationToken,
) -> (Vec<ProjectFile>, HistoryRankingStatus) {
    let (files, history, _) =
        most_relevant_files_with_import_status(analyzer, seeds, top_k, half_life, cancellation);
    (files, history)
}

fn most_relevant_files_with_import_status(
    analyzer: &dyn IAnalyzer,
    seeds: &[(ProjectFile, f64)],
    top_k: usize,
    half_life: Option<f64>,
    cancellation: &CancellationToken,
) -> (Vec<ProjectFile>, HistoryRankingStatus, bool) {
    let _scope = profiling::scope("relevance::most_relevant_project_files");
    if cancellation.is_cancelled() {
        return (Vec::new(), HistoryRankingStatus::Cancelled, true);
    }
    if top_k == 0 {
        return (Vec::new(), HistoryRankingStatus::Complete, true);
    }

    let seed_weights = seed_weight_map(present_seeds(analyzer.project(), seeds));
    if seed_weights.is_empty() {
        return (Vec::new(), HistoryRankingStatus::Complete, true);
    }

    let excluded: HashSet<_> = seed_weights.keys().cloned().collect();
    let mut results = Vec::new();
    let mut seen = HashSet::default();

    let history_status = {
        let _scope = profiling::scope("relevance::git");
        let (candidates, history_status) =
            related_files_by_git(analyzer, &seed_weights, top_k, half_life, cancellation)
                .unwrap_or_else(|_| (Vec::new(), HistoryRankingStatus::HistoryUnavailable));
        for candidate in candidates {
            if cancellation.is_cancelled() {
                return (Vec::new(), HistoryRankingStatus::Cancelled, true);
            }
            if append_candidate(&mut results, &mut seen, &excluded, candidate.file, top_k) {
                return if cancellation.is_cancelled() {
                    (Vec::new(), HistoryRankingStatus::Cancelled, true)
                } else {
                    (results, history_status, true)
                };
            }
        }
        history_status
    };
    if history_status == HistoryRankingStatus::Cancelled || cancellation.is_cancelled() {
        return (Vec::new(), HistoryRankingStatus::Cancelled, true);
    }

    let mut imports_complete = true;
    {
        let _scope = profiling::scope("relevance::imports");
        match related_files_by_imports_with_cancellation(
            analyzer,
            &seed_weights,
            top_k,
            false,
            cancellation,
        ) {
            outcome @ (Cancellable::Complete(_) | Cancellable::Incomplete(_)) => {
                let candidates = match outcome {
                    Cancellable::Complete(candidates) => candidates,
                    Cancellable::Incomplete(candidates) => {
                        imports_complete = false;
                        candidates
                    }
                    Cancellable::Cancelled => unreachable!(),
                };
                for candidate in candidates {
                    if cancellation.is_cancelled() {
                        return (Vec::new(), HistoryRankingStatus::Cancelled, true);
                    }
                    if append_candidate(&mut results, &mut seen, &excluded, candidate.file, top_k) {
                        return if cancellation.is_cancelled() {
                            (Vec::new(), HistoryRankingStatus::Cancelled, true)
                        } else {
                            (results, history_status, imports_complete)
                        };
                    }
                }
            }
            Cancellable::Cancelled => return (Vec::new(), HistoryRankingStatus::Cancelled, true),
        }
    }

    if cancellation.is_cancelled() {
        (Vec::new(), HistoryRankingStatus::Cancelled, true)
    } else {
        (results, history_status, imports_complete)
    }
}

/// Rank files by Git co-change only.
///
/// Semantic search already has a vector leg. It uses this path for the
/// independent co-edit signal. Do not add the import graph here: that graph
/// resolves every reverse importer and can turn one search into minutes of
/// analyzer work in large Java repositories.
pub(crate) fn most_relevant_project_files_history_only(
    analyzer: &dyn IAnalyzer,
    seeds: &[(ProjectFile, f64)],
    top_k: usize,
    half_life: Option<f64>,
    cancellation: &CancellationToken,
) -> (Vec<ProjectFile>, HistoryRankingStatus) {
    let _scope = profiling::scope("relevance::most_relevant_project_files_history_only");
    if top_k == 0 {
        return (Vec::new(), HistoryRankingStatus::Complete);
    }
    if cancellation.is_cancelled() {
        return (Vec::new(), HistoryRankingStatus::Cancelled);
    }

    let seed_weights = seed_weight_map(present_seeds(analyzer.project(), seeds));
    if seed_weights.is_empty() {
        return (Vec::new(), HistoryRankingStatus::Complete);
    }
    let excluded: HashSet<_> = seed_weights.keys().cloned().collect();
    let (candidates, history_status) =
        related_files_by_git(analyzer, &seed_weights, top_k, half_life, cancellation)
            .unwrap_or_else(|_| (Vec::new(), HistoryRankingStatus::HistoryUnavailable));

    let mut results = Vec::new();
    let mut seen = HashSet::default();
    for candidate in candidates {
        if append_candidate(&mut results, &mut seen, &excluded, candidate.file, top_k) {
            break;
        }
    }
    let status = if cancellation.is_cancelled() {
        HistoryRankingStatus::Cancelled
    } else {
        history_status
    };
    (results, status)
}

/// Rank files related to `seeds` with the co-edit cascade.
///
/// The cascade is a priority order over evidence, not a weighted blend: see
/// `cascade` for the tiers and for the offline measurement behind them. This
/// function's job is to gather what those tiers read -- the workspace's
/// analyzable files, the commit window, the depth-1 import neighbourhood -- and
/// to say which of them were actually available.
///
/// Every input degrades independently. A repository with no history (a shallow
/// clone, a squashed mirror, a fresh `git init`) contributes no co-edit
/// ranking, no popularity and no directory affinity, and the mirror, stem and
/// directory tiers still rank from paths alone. A workspace with no import
/// analysis loses the two import tiers the same way. That is the whole reason
/// this ranking replaces the history-only one: the co-edit leg answers nothing
/// at all in those repositories.
pub(crate) fn most_relevant_project_files_cascade(
    analyzer: &dyn IAnalyzer,
    seeds: &[(ProjectFile, f64)],
    top_k: usize,
    half_life: Option<f64>,
    cancellation: &CancellationToken,
) -> MostRelevantProjectFilesOutcome {
    most_relevant_project_files_cascade_with_provider(
        analyzer,
        seeds,
        top_k,
        half_life,
        cancellation,
        analyzer.import_analysis_provider(),
    )
}

fn most_relevant_project_files_cascade_with_provider(
    analyzer: &dyn IAnalyzer,
    seeds: &[(ProjectFile, f64)],
    top_k: usize,
    half_life: Option<f64>,
    cancellation: &CancellationToken,
    provider: Option<&dyn brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider>,
) -> MostRelevantProjectFilesOutcome {
    let _scope = profiling::scope("relevance::most_relevant_project_files_cascade");
    if top_k == 0 {
        return MostRelevantProjectFilesOutcome::Complete(Vec::new());
    }
    if cancellation.is_cancelled() {
        return MostRelevantProjectFilesOutcome::Cancelled;
    }

    let seed_weights = seed_weight_map(present_seeds(analyzer.project(), seeds));
    if seed_weights.is_empty() {
        return MostRelevantProjectFilesOutcome::Complete(Vec::new());
    }
    let seed_files: HashSet<ProjectFile> = seed_weights.keys().cloned().collect();

    let universe = cascade_universe(analyzer);
    if universe.is_empty() {
        return MostRelevantProjectFilesOutcome::Complete(Vec::new());
    }
    let history = cascade_history_evidence(
        analyzer,
        &universe,
        &seed_weights,
        top_k.max(CASCADE_COEDIT_DEPTH),
        half_life,
        cancellation,
    );
    if history.status == HistoryRankingStatus::Cancelled {
        return MostRelevantProjectFilesOutcome::Cancelled;
    }
    let (neighbours, imports_complete) =
        import_neighbourhood(analyzer, provider, &seed_files, cancellation);
    if cancellation.is_cancelled() {
        return MostRelevantProjectFilesOutcome::Cancelled;
    }

    let ranked = cascade::cascade_ranking(
        cascade::CascadeEvidence {
            universe: &universe,
            seeds: &seed_files,
            coedit: &history.coedit,
            neighbours: &neighbours,
            popularity: &history.popularity,
            dir_stats: &history.dir_stats,
        },
        top_k,
    );
    match (imports_complete, history.status) {
        (_, HistoryRankingStatus::Cancelled) => MostRelevantProjectFilesOutcome::Cancelled,
        (true, HistoryRankingStatus::Complete) => MostRelevantProjectFilesOutcome::Complete(ranked),
        (true, HistoryRankingStatus::HistoryPartial) => {
            MostRelevantProjectFilesOutcome::HistoryPartial(ranked)
        }
        (false, HistoryRankingStatus::HistoryPartial) => {
            MostRelevantProjectFilesOutcome::ImportNeighbourhoodIncompleteAndHistoryPartial(ranked)
        }
        (true, HistoryRankingStatus::HistoryUnavailable | HistoryRankingStatus::HistoryWarming) => {
            MostRelevantProjectFilesOutcome::HistoryUnavailable(ranked)
        }
        (false, HistoryRankingStatus::Complete) => {
            MostRelevantProjectFilesOutcome::ImportNeighbourhoodIncomplete(ranked)
        }
        (
            false,
            HistoryRankingStatus::HistoryUnavailable | HistoryRankingStatus::HistoryWarming,
        ) => MostRelevantProjectFilesOutcome::ImportNeighbourhoodIncompleteAndHistoryUnavailable(
            ranked,
        ),
    }
}

/// Every file the workspace can rank: its analyzable source files.
///
/// One listing covers every language, because a path's extension already
/// decides which language owns it. The listing is the project's own, so it is
/// the same set the rest of the tools talk about, ignore rules included.
fn cascade_universe(analyzer: &dyn IAnalyzer) -> Vec<ProjectFile> {
    let _scope = profiling::scope("relevance::cascade_universe");
    let project = analyzer.project();
    let languages = project.analyzer_languages();
    brokk_bifrost_analysis::analyzer::common::workspace_files_matching_language(
        project,
        |language| languages.contains(&language),
    )
}

/// The depth-1 import neighbourhood of the seeds, both directions.
///
/// Deliberately not the ranked import graph `related_files_by_imports` builds:
/// that one expands two levels and resolves every reverse importer, which costs
/// minutes in large Java workspaces. The cascade resolves forward edges only
/// for its seeds and asks the provider for all reverse seed edges in one batch.
fn import_neighbourhood(
    analyzer: &dyn IAnalyzer,
    provider: Option<&dyn brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider>,
    seeds: &HashSet<ProjectFile>,
    cancellation: &CancellationToken,
) -> (HashSet<ProjectFile>, bool) {
    let _scope = profiling::scope("relevance::cascade_import_neighbourhood");
    let mut neighbours = HashSet::default();
    let Some(provider) = provider else {
        return (neighbours, true);
    };
    let probe = brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(analyzer);
    let scope = AnalyzerQueryScope::new(analyzer);
    let mut imports_complete = true;
    for seed in seeds {
        if cancellation.is_cancelled() {
            return (HashSet::default(), false);
        }
        let resolved = provider.workspace_imported_units_of(scope.token(), seed);
        imports_complete &= resolved.gaps.is_empty();
        neighbours.extend(resolved.units.iter().map(|unit| unit.source().clone()));
        neighbours.extend(js_ts_binderless_import_files(provider, seed, scope.token()));
    }
    let (shares, complete) = provider.referencing_files_of_targets(seeds, cancellation);
    neighbours.extend(shares.into_values().flatten());
    (
        neighbours,
        complete && imports_complete && !cancellation.is_cancelled() && probe.is_read_complete(),
    )
}

// Binder-less JS/TS imports project no units, so include their direct file
// edges. Once MultiAnalyzer's file edges use the workspace import hook (#18688),
// forward relevance can use resolve_imported_files_from_infos for all languages.
fn js_ts_binderless_import_files(
    provider: &dyn brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider,
    file: &ProjectFile,
    token: QueryToken<'_>,
) -> HashSet<ProjectFile> {
    use brokk_bifrost_core::analyzer::model::Language;
    if !matches!(file.language(), Language::JavaScript | Language::TypeScript) {
        return HashSet::default();
    }
    let imports: Vec<_> = provider
        .import_info_of(token, file)
        .into_iter()
        .filter(|import| {
            !import.is_wildcard && import.identifier.is_none() && import.alias.is_none()
        })
        .collect();
    if imports.is_empty() {
        return HashSet::default();
    }
    provider
        .imported_files_from_infos(file, &imports)
        .unwrap_or_default()
}

/// What one walk of the commit window tells the cascade.
struct CascadeHistoryEvidence {
    coedit: Vec<ProjectFile>,
    popularity: HashMap<ProjectFile, u32>,
    dir_stats: cascade::DirCoChangeStats,
    status: HistoryRankingStatus,
}

impl CascadeHistoryEvidence {
    fn none(status: HistoryRankingStatus) -> Self {
        Self {
            coedit: Vec::new(),
            popularity: HashMap::default(),
            dir_stats: cascade::DirCoChangeStats::default(),
            status,
        }
    }
}

/// Walk the commit window once and derive all three history signals from it:
/// the file-level co-edit ranking, how often each file changed, and which
/// directories change together.
fn cascade_history_evidence(
    analyzer: &dyn IAnalyzer,
    universe: &[ProjectFile],
    seed_weights: &HashMap<ProjectFile, f64>,
    coedit_depth: usize,
    half_life: Option<f64>,
    cancellation: &CancellationToken,
) -> CascadeHistoryEvidence {
    let _scope = profiling::scope("relevance::cascade_history_evidence");
    reset_git_counters();
    let Some(repo) = GitProjectContext::discover(analyzer.project().root()) else {
        return CascadeHistoryEvidence::none(HistoryRankingStatus::HistoryUnavailable);
    };
    let Some(head_tree) = repo.head_tree() else {
        return CascadeHistoryEvidence::none(HistoryRankingStatus::HistoryUnavailable);
    };
    let changes = match repo.recent_commit_changes_for_request(COMMITS_TO_PROCESS, cancellation) {
        Ok(Some(changes)) => changes,
        // The walk was killed by the caller's budget, or this clone cannot
        // serve it locally at all. Either way the path tiers still rank.
        Ok(None) | Err(_) => {
            return CascadeHistoryEvidence::none(if cancellation.is_cancelled() {
                HistoryRankingStatus::Cancelled
            } else {
                HistoryRankingStatus::HistoryUnavailable
            });
        }
    };
    let history_status = changes_status(&changes);
    let Some(commit_files) =
        canonical_commit_files(&repo, analyzer.project(), changes, cancellation)
    else {
        return CascadeHistoryEvidence::none(HistoryRankingStatus::Cancelled);
    };

    let ranked: HashSet<&ProjectFile> = universe.iter().collect();
    let mut popularity: HashMap<ProjectFile, u32> = HashMap::default();
    let mut dir_stats = cascade::DirCoChangeStats::default();
    for changed_files in &commit_files {
        if cancellation.is_cancelled() {
            return CascadeHistoryEvidence::none(HistoryRankingStatus::Cancelled);
        }
        let mut directories = BTreeSet::new();
        for file in changed_files.iter().filter(|file| ranked.contains(file)) {
            *popularity.entry(file.clone()).or_insert(0) += 1;
            directories.insert(file.parent());
        }
        dir_stats.record_commit(&directories);
    }

    // The co-edit leg only scores a file that co-occurred with a seed, so a
    // seed the current tree does not hold can contribute nothing.
    let coedit = if any_file_tracked_in_tree(&repo, &head_tree, seed_weights.keys()) {
        let (scored, status) = score_git_co_change(
            &commit_files,
            seed_weights,
            coedit_depth,
            history_status,
            half_life,
            cancellation,
        );
        if status == HistoryRankingStatus::Cancelled {
            return CascadeHistoryEvidence::none(HistoryRankingStatus::Cancelled);
        }
        scored.into_iter().map(|scored| scored.file).collect()
    } else {
        Vec::new()
    };

    CascadeHistoryEvidence {
        coedit,
        popularity,
        dir_stats,
        status: history_status,
    }
}

pub(crate) fn most_relevant_project_files_with_ranking_mode_and_cancellation(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    seeds: &[(ProjectFile, f64)],
    top_k: usize,
    half_life: Option<f64>,
    ranking_mode: MostRelevantFilesRankingMode,
    cancellation: &CancellationToken,
) -> MostRelevantProjectFilesOutcome {
    let _scope = profiling::scope("relevance::most_relevant_project_files_with_ranking_mode");
    if cancellation.is_cancelled() {
        return MostRelevantProjectFilesOutcome::Cancelled;
    }
    if ranking_mode == MostRelevantFilesRankingMode::Cascade {
        return most_relevant_project_files_cascade(
            analyzer,
            seeds,
            top_k,
            half_life,
            cancellation,
        );
    }
    if ranking_mode == MostRelevantFilesRankingMode::HistoryImports {
        let (files, history_status, imports_complete) =
            most_relevant_files_with_import_status(analyzer, seeds, top_k, half_life, cancellation);
        return match (imports_complete, history_status) {
            (_, HistoryRankingStatus::Cancelled) => MostRelevantProjectFilesOutcome::Cancelled,
            (true, HistoryRankingStatus::Complete) => {
                MostRelevantProjectFilesOutcome::Complete(files)
            }
            (
                true,
                HistoryRankingStatus::HistoryUnavailable | HistoryRankingStatus::HistoryWarming,
            ) => MostRelevantProjectFilesOutcome::HistoryUnavailable(files),
            (false, HistoryRankingStatus::Complete) => {
                MostRelevantProjectFilesOutcome::ImportNeighbourhoodIncomplete(files)
            }
            (
                false,
                HistoryRankingStatus::HistoryUnavailable | HistoryRankingStatus::HistoryWarming,
            ) => {
                MostRelevantProjectFilesOutcome::ImportNeighbourhoodIncompleteAndHistoryUnavailable(
                    files,
                )
            }
            (true, HistoryRankingStatus::HistoryPartial) => {
                MostRelevantProjectFilesOutcome::HistoryPartial(files)
            }
            (false, HistoryRankingStatus::HistoryPartial) => {
                MostRelevantProjectFilesOutcome::ImportNeighbourhoodIncompleteAndHistoryPartial(
                    files,
                )
            }
        };
    }
    let graph_kind = match ranking_mode {
        MostRelevantFilesRankingMode::UsageGraph => WorkspaceUsageGraphKind::File,
        MostRelevantFilesRankingMode::UsageGraphExact => WorkspaceUsageGraphKind::Exact,
        MostRelevantFilesRankingMode::Cascade | MostRelevantFilesRankingMode::HistoryImports => {
            unreachable!("handled above")
        }
    };
    match most_relevant_project_files_with_usage_candidates(
        analyzer,
        seeds,
        top_k,
        half_life,
        cancellation,
        |seed_weights, k| {
            Ok::<_, std::convert::Infallible>(related_files_by_usage(
                analyzer,
                token,
                seed_weights,
                k,
                graph_kind,
                cancellation,
            ))
        },
    ) {
        Ok(outcome) => outcome,
        Err(unreachable) => match unreachable {},
    }
}

fn most_relevant_project_files_with_usage_candidates<E>(
    analyzer: &dyn IAnalyzer,
    seeds: &[(ProjectFile, f64)],
    top_k: usize,
    half_life: Option<f64>,
    cancellation: &CancellationToken,
    rank_usage: impl FnOnce(
        &HashMap<ProjectFile, f64>,
        usize,
    ) -> Result<Cancellable<Vec<FileRelevance>>, E>,
) -> Result<MostRelevantProjectFilesOutcome, E> {
    if cancellation.is_cancelled() {
        return Ok(MostRelevantProjectFilesOutcome::Cancelled);
    }
    if top_k == 0 {
        return Ok(MostRelevantProjectFilesOutcome::Complete(Vec::new()));
    }

    let seed_weights = seed_weight_map(present_seeds(analyzer.project(), seeds));
    if cancellation.is_cancelled() {
        return Ok(MostRelevantProjectFilesOutcome::Cancelled);
    }
    if seed_weights.is_empty() {
        return Ok(MostRelevantProjectFilesOutcome::Complete(Vec::new()));
    }
    let excluded: HashSet<_> = seed_weights.keys().cloned().collect();
    let mut results = Vec::new();
    let mut seen = HashSet::default();
    let (usage_candidates, usage_graph_incomplete) = match rank_usage(&seed_weights, top_k)? {
        Cancellable::Complete(candidates) => (candidates, false),
        Cancellable::Incomplete(candidates) => (candidates, true),
        Cancellable::Cancelled => return Ok(MostRelevantProjectFilesOutcome::Cancelled),
    };
    for candidate in usage_candidates {
        if cancellation.is_cancelled() {
            return Ok(MostRelevantProjectFilesOutcome::Cancelled);
        }
        if append_candidate(&mut results, &mut seen, &excluded, candidate.file, top_k) {
            return Ok(if cancellation.is_cancelled() {
                MostRelevantProjectFilesOutcome::Cancelled
            } else if usage_graph_incomplete {
                MostRelevantProjectFilesOutcome::UsageGraphIncomplete(results)
            } else {
                MostRelevantProjectFilesOutcome::Complete(results)
            });
        }
    }

    if cancellation.is_cancelled() {
        return Ok(MostRelevantProjectFilesOutcome::Cancelled);
    }
    let (history_files, history_status, imports_complete) =
        most_relevant_files_with_import_status(analyzer, seeds, top_k, half_life, cancellation);
    for candidate in history_files {
        if cancellation.is_cancelled() {
            return Ok(MostRelevantProjectFilesOutcome::Cancelled);
        }
        if append_candidate(&mut results, &mut seen, &excluded, candidate, top_k) {
            break;
        }
    }
    Ok(if cancellation.is_cancelled() {
        MostRelevantProjectFilesOutcome::Cancelled
    } else if !imports_complete && !usage_graph_incomplete {
        match history_status {
            HistoryRankingStatus::Complete => {
                MostRelevantProjectFilesOutcome::ImportNeighbourhoodIncomplete(results)
            }
            HistoryRankingStatus::HistoryUnavailable | HistoryRankingStatus::HistoryWarming => {
                MostRelevantProjectFilesOutcome::ImportNeighbourhoodIncompleteAndHistoryUnavailable(
                    results,
                )
            }
            HistoryRankingStatus::HistoryPartial => {
                MostRelevantProjectFilesOutcome::ImportNeighbourhoodIncompleteAndHistoryPartial(
                    results,
                )
            }
            HistoryRankingStatus::Cancelled => MostRelevantProjectFilesOutcome::Cancelled,
        }
    } else {
        usage_graph_history_outcome(results, usage_graph_incomplete, history_status)
    })
}

fn usage_graph_history_outcome(
    results: Vec<ProjectFile>,
    usage_graph_incomplete: bool,
    history_status: HistoryRankingStatus,
) -> MostRelevantProjectFilesOutcome {
    match (usage_graph_incomplete, history_status) {
        (_, HistoryRankingStatus::Cancelled) => MostRelevantProjectFilesOutcome::Cancelled,
        (false, HistoryRankingStatus::Complete) => {
            MostRelevantProjectFilesOutcome::Complete(results)
        }
        (true, HistoryRankingStatus::Complete) => {
            MostRelevantProjectFilesOutcome::UsageGraphIncomplete(results)
        }
        (false, HistoryRankingStatus::HistoryPartial) => {
            MostRelevantProjectFilesOutcome::HistoryPartial(results)
        }
        (true, HistoryRankingStatus::HistoryPartial) => {
            MostRelevantProjectFilesOutcome::UsageGraphIncompleteAndHistoryPartial(results)
        }
        (
            false,
            HistoryRankingStatus::HistoryUnavailable | HistoryRankingStatus::HistoryWarming,
        ) => MostRelevantProjectFilesOutcome::HistoryUnavailable(results),
        (true, HistoryRankingStatus::HistoryUnavailable | HistoryRankingStatus::HistoryWarming) => {
            MostRelevantProjectFilesOutcome::UsageGraphIncompleteAndHistoryUnavailable(results)
        }
    }
}

fn related_files_by_usage(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    seed_weights: &HashMap<ProjectFile, f64>,
    k: usize,
    graph_kind: WorkspaceUsageGraphKind,
    cancellation: &CancellationToken,
) -> Cancellable<Vec<FileRelevance>> {
    let _scope = profiling::scope("relevance::related_files_by_usage");
    if k == 0 {
        return Cancellable::Complete(Vec::new());
    }

    let ranking_graph = build_usage_ranking_graph_with_kind_and_cancellation(
        analyzer,
        token,
        seed_weights,
        graph_kind,
        cancellation,
    );
    rank_usage_graph_with_cancellation(ranking_graph, seed_weights, k, cancellation)
}

fn rank_usage_graph_with_cancellation(
    graph: Cancellable<Arc<brokk_bifrost_core::retention_budget::Accounted<UsageRankingGraph>>>,
    seed_weights: &HashMap<ProjectFile, f64>,
    k: usize,
    cancellation: &CancellationToken,
) -> Cancellable<Vec<FileRelevance>> {
    let (ranking_graph, graph_incomplete) = match graph {
        Cancellable::Complete(graph) => (graph, false),
        Cancellable::Incomplete(graph) => (graph, true),
        Cancellable::Cancelled => return Cancellable::Cancelled,
    };
    match related_files_by_usage_graph_with_cancellation(
        &ranking_graph,
        seed_weights,
        k,
        UsageReferenceWeights::CALIBRATED,
        cancellation,
    ) {
        Cancellable::Complete(files) if graph_incomplete => Cancellable::Incomplete(files),
        other => other,
    }
}

#[cfg(test)]
fn build_usage_ranking_graph(analyzer: &dyn IAnalyzer) -> Arc<UsageRankingGraph> {
    let catalog = WorkspaceUsageCatalog::build(analyzer);
    let selected_ecosystems = catalog.ecosystems();
    match build_usage_ranking_graph_for_ecosystems_with_cancellation(
        analyzer,
        catalog,
        &selected_ecosystems,
        &CancellationToken::default(),
    ) {
        Cancellable::Complete(graph) => Arc::new(graph),
        // Selected-environment obligations can leave a reconciled graph open.
        Cancellable::Incomplete(graph) => Arc::new(graph),
        Cancellable::Cancelled => {
            unreachable!("default cancellation token cannot cancel usage graph construction")
        }
    }
}

#[cfg(test)]
fn build_usage_ranking_graph_with_cancellation(
    analyzer: &dyn IAnalyzer,
    seed_weights: &HashMap<ProjectFile, f64>,
    cancellation: &CancellationToken,
) -> Cancellable<Arc<brokk_bifrost_core::retention_budget::Accounted<UsageRankingGraph>>> {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    build_usage_ranking_graph_with_kind_and_cancellation(
        analyzer,
        token,
        seed_weights,
        WorkspaceUsageGraphKind::Exact,
        cancellation,
    )
}

fn build_usage_ranking_graph_with_kind_and_cancellation(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    seed_weights: &HashMap<ProjectFile, f64>,
    graph_kind: WorkspaceUsageGraphKind,
    cancellation: &CancellationToken,
) -> Cancellable<Arc<brokk_bifrost_core::retention_budget::Accounted<UsageRankingGraph>>> {
    let selected_ecosystems = selected_usage_ecosystems(analyzer, seed_weights.keys());
    if profiling::enabled() {
        profiling::note(format!(
            "usage-graph kind={graph_kind:?} selected_ecosystems={}",
            selected_ecosystems
                .iter()
                .map(|ecosystem| ecosystem.as_str())
                .collect::<Vec<_>>()
                .join(",")
        ));
    }

    acquire_usage_ranking_graph_with_cancellation(
        analyzer,
        token,
        seed_weights,
        &selected_ecosystems,
        graph_kind,
        cancellation,
    )
}

/// Acquire the complete coarse file-import graph for `selected_ecosystems`.
///
/// This is the shared seam used by relevance ranking and blast-radius
/// analysis. The graph is snapshot-owned, keyed by the selected ecosystems'
/// content identity, and published to the single-flight cache only after a
/// complete build.
pub(crate) fn acquire_file_usage_graph_with_cancellation(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    selected_ecosystems: &BTreeSet<UsageEcosystem>,
    cancellation: &CancellationToken,
) -> Cancellable<Arc<brokk_bifrost_core::retention_budget::Accounted<UsageRankingGraph>>> {
    if cancellation.is_cancelled() {
        return Cancellable::Cancelled;
    }
    acquire_usage_ranking_graph_with_cancellation(
        analyzer,
        token,
        &HashMap::default(),
        selected_ecosystems,
        WorkspaceUsageGraphKind::File,
        cancellation,
    )
}

/// The outcome of [`acquire_file_usage_graph_with_cause_counts`]: like
/// [`Cancellable`], but an incomplete build also carries the import-gap cause
/// counts the builder aggregated, which the shared cache seam otherwise drops.
pub(crate) enum AcquiredFileUsageGraph {
    Complete(Arc<brokk_bifrost_core::retention_budget::Accounted<UsageRankingGraph>>),
    Incomplete(
        Arc<brokk_bifrost_core::retention_budget::Accounted<UsageRankingGraph>>,
        HashMap<WorkspaceImportGapCause, usize>,
    ),
    Cancelled,
}

/// Acquire the coarse file-import graph like
/// [`acquire_file_usage_graph_with_cancellation`], reusing the same
/// `snapshot_caches().usage_graphs()` cache and cache key, but preserve the
/// builder's `HashMap<WorkspaceImportGapCause, usize>` on the uncached
/// `Incomplete` path so a caller can report why the graph is incomplete.
/// The counts travel through a side channel captured by the build closure:
/// the cache build outcome has no room for them, and a cache hit is complete
/// by construction, so an incomplete acquisition always came from a closure
/// build that recorded its counts here.
pub(crate) fn build_file_usage_graph_uncached_with_cause_counts(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    selected_ecosystems: &BTreeSet<UsageEcosystem>,
    cancellation: &CancellationToken,
) -> AcquiredFileUsageGraph {
    use brokk_bifrost_core::retention_budget::Accounted;
    match build_workspace_file_usage_graph_with_cancellation(
        analyzer,
        token,
        selected_ecosystems,
        cancellation,
    ) {
        WorkspaceFileUsageGraphBuildOutcome::Complete(graph) => {
            AcquiredFileUsageGraph::Complete(Arc::new(Accounted::uncharged(graph)))
        }
        WorkspaceFileUsageGraphBuildOutcome::Incomplete(graph, counts) => {
            AcquiredFileUsageGraph::Incomplete(Arc::new(Accounted::uncharged(graph)), counts)
        }
        WorkspaceFileUsageGraphBuildOutcome::Cancelled => AcquiredFileUsageGraph::Cancelled,
    }
}

pub(crate) fn acquire_file_usage_graph_with_cause_counts(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    selected_ecosystems: &BTreeSet<UsageEcosystem>,
    cancellation: &CancellationToken,
) -> AcquiredFileUsageGraph {
    if cancellation.is_cancelled() {
        return AcquiredFileUsageGraph::Cancelled;
    }
    let captured_counts: Arc<Mutex<HashMap<WorkspaceImportGapCause, usize>>> =
        Arc::new(Mutex::new(HashMap::default()));
    let acquisition = acquire_usage_ranking_graph_from_builder(
        analyzer,
        selected_ecosystems,
        WorkspaceUsageGraphKind::File,
        WorkspaceUsageGraphProducer::Production,
        cancellation,
        || {
            let captured_counts = Arc::clone(&captured_counts);
            Ok::<_, std::convert::Infallible>(
                match build_workspace_file_usage_graph_with_cancellation(
                    analyzer,
                    token,
                    selected_ecosystems,
                    cancellation,
                ) {
                    WorkspaceFileUsageGraphBuildOutcome::Complete(graph) => {
                        WorkspaceUsageGraphCacheBuildOutcome::Complete(graph)
                    }
                    WorkspaceFileUsageGraphBuildOutcome::Incomplete(graph, counts) => {
                        *captured_counts
                            .lock()
                            .expect("file graph cause capture lock must not be poisoned") = counts;
                        WorkspaceUsageGraphCacheBuildOutcome::Incomplete(graph)
                    }
                    WorkspaceFileUsageGraphBuildOutcome::Cancelled => {
                        WorkspaceUsageGraphCacheBuildOutcome::Cancelled
                    }
                },
            )
        },
    );
    match acquisition {
        Ok(UsageGraphAcquisition::Complete(graph, _lifecycle)) => {
            AcquiredFileUsageGraph::Complete(graph)
        }
        Ok(UsageGraphAcquisition::Incomplete(graph)) => AcquiredFileUsageGraph::Incomplete(
            graph,
            captured_counts
                .lock()
                .expect("file graph cause capture lock must not be poisoned")
                .clone(),
        ),
        Ok(UsageGraphAcquisition::Cancelled | UsageGraphAcquisition::Stale) => {
            AcquiredFileUsageGraph::Cancelled
        }
        Err(unreachable) => match unreachable {},
    }
}

fn acquire_usage_ranking_graph_with_cancellation(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    seed_weights: &HashMap<ProjectFile, f64>,
    selected_ecosystems: &BTreeSet<UsageEcosystem>,
    graph_kind: WorkspaceUsageGraphKind,
    cancellation: &CancellationToken,
) -> Cancellable<Arc<brokk_bifrost_core::retention_budget::Accounted<UsageRankingGraph>>> {
    let acquisition = acquire_usage_ranking_graph_from_builder(
        analyzer,
        selected_ecosystems,
        graph_kind,
        WorkspaceUsageGraphProducer::Production,
        cancellation,
        || {
            Ok::<_, std::convert::Infallible>(
                match build_usage_ranking_graph_uncached(
                    analyzer,
                    token,
                    seed_weights,
                    selected_ecosystems,
                    graph_kind,
                    cancellation,
                ) {
                    Cancellable::Complete(graph) => {
                        WorkspaceUsageGraphCacheBuildOutcome::Complete(graph)
                    }
                    Cancellable::Incomplete(graph) => {
                        WorkspaceUsageGraphCacheBuildOutcome::Incomplete(graph)
                    }
                    Cancellable::Cancelled => WorkspaceUsageGraphCacheBuildOutcome::Cancelled,
                },
            )
        },
    );
    match acquisition {
        Ok(UsageGraphAcquisition::Complete(graph, lifecycle)) => {
            let _ = lifecycle;
            if graph.completeness.partial_files.is_empty() {
                Cancellable::Complete(graph)
            } else {
                Cancellable::Incomplete(graph)
            }
        }
        Ok(UsageGraphAcquisition::Incomplete(graph)) => Cancellable::Incomplete(graph),
        Ok(UsageGraphAcquisition::Cancelled | UsageGraphAcquisition::Stale) => {
            Cancellable::Cancelled
        }
        Err(unreachable) => match unreachable {},
    }
}

fn acquire_usage_ranking_graph_from_builder<E>(
    analyzer: &dyn IAnalyzer,
    selected_ecosystems: &BTreeSet<UsageEcosystem>,
    graph_kind: WorkspaceUsageGraphKind,
    producer: WorkspaceUsageGraphProducer,
    cancellation: &CancellationToken,
    mut build: impl FnMut() -> Result<WorkspaceUsageGraphCacheBuildOutcome, E>,
) -> Result<
    UsageGraphAcquisition<Arc<brokk_bifrost_core::retention_budget::Accounted<UsageRankingGraph>>>,
    E,
> {
    let cache = analyzer
        .snapshot_caches()
        .map(|caches| caches.usage_graphs());

    // The graph spans exactly the ecosystems its seeds belong to, so it is
    // keyed by the content identity of the languages in those ecosystems
    // (#2449). An edit to a language outside them cannot retire it.
    let ecosystem_content = |analyzer: &dyn IAnalyzer| {
        analyzer
            .workspace_content_identities()
            .and_then(|identities| {
                identities
                    .scope(|language| selected_ecosystems.contains(&UsageEcosystem::of(language)))
            })
    };
    let workspace_content = ecosystem_content(analyzer);
    if brokk_bifrost_analysis::analyzer::read_attribution_records_reads(|| {
        analyzer.read_ledger_attached()
    }) {
        // The graph spans whole languages; nothing narrower than the ecosystem
        // scope's content identity bounds what it answered.
        let languages = analyzer
            .languages()
            .into_iter()
            .filter(|language| selected_ecosystems.contains(&UsageEcosystem::of(*language)))
            .collect::<Vec<_>>();
        analyzer.record_read(analyzer.workspace_scope_read_key(&languages));
    }
    if workspace_content.is_none()
        && let Some(cache) = cache
    {
        cache.record_missing_content_identity_with_producer(
            producer,
            graph_kind,
            selected_ecosystems.iter().copied(),
        );
    }

    for _ in 0..2 {
        if cancellation.is_cancelled() {
            return Ok(UsageGraphAcquisition::Cancelled);
        }
        let acquisition = if let (Some(cache), Some(workspace_content)) = (cache, workspace_content)
        {
            let key = WorkspaceUsageGraphCacheKey::new_with_producer(
                producer,
                graph_kind,
                selected_ecosystems.iter().copied(),
                workspace_content,
            );
            cache.acquire_fallible(analyzer, key, cancellation, &mut build, || {
                ecosystem_content(analyzer) == Some(workspace_content)
            })?
        } else {
            let generation = analyzer.project().analysis_generation();
            brokk_bifrost_analysis::analyzer::usages::workspace_graph_cache::acquire_uncached_graph_fallible(
                analyzer, graph_kind, cancellation, &mut build,
                || analyzer.project().analysis_generation() == generation,
            )?
        };
        match acquisition {
            WorkspaceUsageGraphCacheAcquisition::Ready {
                graph,
                lifecycle,
                wait,
            } => {
                if profiling::enabled()
                    && let Some(cache) = cache
                {
                    let (retained, invalidated) = cache.verdicts().totals();
                    profiling::note(format!(
                        "usage-graph cache={lifecycle:?} producer={producer:?} waits={} wait_ms={:.1} retained={retained} rebuilt={invalidated}",
                        wait.waits,
                        wait.wait_ns as f64 / 1_000_000.0
                    ));
                }
                return Ok(UsageGraphAcquisition::Complete(graph, Some(lifecycle)));
            }
            WorkspaceUsageGraphCacheAcquisition::Incomplete(graph) => {
                return Ok(UsageGraphAcquisition::Incomplete(graph));
            }
            WorkspaceUsageGraphCacheAcquisition::Cancelled => {
                return Ok(UsageGraphAcquisition::Cancelled);
            }
            WorkspaceUsageGraphCacheAcquisition::Stale => continue,
        }
    }

    Ok(UsageGraphAcquisition::Stale)
}

fn build_usage_ranking_graph_uncached(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    seed_weights: &HashMap<ProjectFile, f64>,
    selected_ecosystems: &BTreeSet<UsageEcosystem>,
    graph_kind: WorkspaceUsageGraphKind,
    cancellation: &CancellationToken,
) -> Cancellable<UsageRankingGraph> {
    if graph_kind == WorkspaceUsageGraphKind::File {
        let graph_outcome = {
            let _scope = profiling::scope("relevance::file_usage_graph_construction");
            build_workspace_file_usage_graph_with_cancellation(
                analyzer,
                token,
                selected_ecosystems,
                cancellation,
            )
        };
        return match graph_outcome {
            WorkspaceFileUsageGraphBuildOutcome::Complete(graph) => Cancellable::Complete(graph),
            WorkspaceFileUsageGraphBuildOutcome::Incomplete(graph, _) => {
                // Relevance exposes one incomplete reason; detailed cause counts
                // remain available to graph consumers on the build outcome.
                Cancellable::Incomplete(graph)
            }
            WorkspaceFileUsageGraphBuildOutcome::Cancelled => Cancellable::Cancelled,
        };
    }
    let catalog = {
        let _scope = profiling::scope("relevance::usage_graph_catalog");
        WorkspaceUsageCatalog::build_for_ecosystems_with_cancellation(
            analyzer,
            selected_ecosystems,
            cancellation,
        )
    };
    let (catalog, catalog_unavailable) = match catalog {
        Some(catalog) => (catalog, false),
        None if cancellation.is_cancelled() => return Cancellable::Cancelled,
        None => {
            // The declaration authority can be unavailable independently of
            // cancellation. Carry that state through the selected ecosystem
            // readiness checks so the result is incomplete and never cached.
            let Some(catalog) = WorkspaceUsageCatalog::from_declarations(Vec::new(), brokk_bifrost_analysis::analyzer::i_analyzer::DeclarationInventoryCompleteness::default(), cancellation)
            else {
                return Cancellable::Cancelled;
            };
            (catalog, true)
        }
    };
    let catalog_ecosystems = catalog.ecosystems_for_files(seed_weights.keys());
    debug_assert!(catalog_ecosystems.is_subset(selected_ecosystems));
    // Missing authority can erase the catalog. Retain requested ecosystems so
    // their readiness checks run before an empty graph can be cached.
    let graph = build_usage_ranking_graph_for_ecosystems_with_cancellation(
        analyzer,
        catalog,
        selected_ecosystems,
        cancellation,
    );
    if !catalog_unavailable {
        return graph;
    }
    match graph {
        Cancellable::Complete(graph) | Cancellable::Incomplete(graph) => {
            Cancellable::Incomplete(graph)
        }
        Cancellable::Cancelled => Cancellable::Cancelled,
    }
}

fn build_usage_ranking_graph_for_ecosystems_with_cancellation(
    analyzer: &dyn IAnalyzer,
    catalog: WorkspaceUsageCatalog,
    selected_ecosystems: &BTreeSet<UsageEcosystem>,
    cancellation: &CancellationToken,
) -> Cancellable<UsageRankingGraph> {
    let graph_outcome = {
        let _scope = profiling::scope("relevance::usage_graph_construction");
        build_workspace_usage_graph_with_cancellation(
            analyzer,
            catalog,
            selected_ecosystems,
            cancellation,
        )
    };
    let graph = match graph_outcome {
        WorkspaceUsageGraphBuildOutcome::Complete(graph) => graph,
        WorkspaceUsageGraphBuildOutcome::Incomplete(graph) => {
            return Cancellable::Incomplete(UsageRankingGraph::from_exact(graph));
        }
        WorkspaceUsageGraphBuildOutcome::Cancelled => return Cancellable::Cancelled,
        WorkspaceUsageGraphBuildOutcome::Stale => {
            analyzer.record_query_failure(brokk_bifrost_store::analyzer::store::StoreError::new(
                "native ranking graph lost selected generation authority",
            ));
            return Cancellable::Cancelled;
        }
        WorkspaceUsageGraphBuildOutcome::Unavailable(reason) => {
            analyzer.record_query_failure(brokk_bifrost_store::analyzer::store::StoreError::new(
                format!("native ranking graph inputs unavailable: {reason}",),
            ));
            return Cancellable::Cancelled;
        }
        WorkspaceUsageGraphBuildOutcome::Failed(error) => {
            // The public acquisition boundary has no failure-bearing value.
            // Retain the structured failure in its request and publish no graph.
            analyzer.record_query_failure(error);
            return Cancellable::Cancelled;
        }
    };
    Cancellable::Complete(UsageRankingGraph::from_exact(graph))
}

#[cfg(test)]
fn related_files_by_usage_graph(
    ranking_graph: &UsageRankingGraph,
    seed_weights: &HashMap<ProjectFile, f64>,
    k: usize,
    weights: UsageReferenceWeights,
) -> Vec<FileRelevance> {
    relevance_files_without_cancellation(
        related_files_by_usage_graph_with_cancellation(
            ranking_graph,
            seed_weights,
            k,
            weights,
            &CancellationToken::default(),
        ),
        "default cancellation token cannot cancel usage ranking",
    )
}

#[cfg(test)]
fn relevance_files_without_cancellation(
    result: Cancellable<Vec<FileRelevance>>,
    cancellation_failure: &str,
) -> Vec<FileRelevance> {
    match result {
        Cancellable::Complete(files) => files,
        Cancellable::Incomplete(files) => files,
        Cancellable::Cancelled => unreachable!("{cancellation_failure}"),
    }
}

fn related_files_by_usage_graph_with_cancellation(
    ranking_graph: &UsageRankingGraph,
    seed_weights: &HashMap<ProjectFile, f64>,
    k: usize,
    weights: UsageReferenceWeights,
    cancellation: &CancellationToken,
) -> Cancellable<Vec<FileRelevance>> {
    if k == 0 {
        return Cancellable::Complete(Vec::new());
    }
    let mut teleport = vec![0.0; ranking_graph.nodes.len()];
    for (file, weight) in seed_weights.iter().filter(|(_, weight)| **weight > 0.0) {
        if cancellation.is_cancelled() {
            return Cancellable::Cancelled;
        }
        let Some(indices) = ranking_graph.node_indices_by_file.get(file) else {
            continue;
        };
        if indices.is_empty() {
            continue;
        }
        let per_node = *weight / indices.len() as f64;
        for index in indices {
            teleport[*index] += per_node;
        }
    }
    if teleport.iter().all(|weight| *weight <= 0.0) {
        return Cancellable::Complete(Vec::new());
    }

    if ranking_graph.edges.is_empty() {
        return Cancellable::Complete(Vec::new());
    }
    if profiling::enabled() {
        profiling::note(format!(
            "usage-graph nodes={} edges={}",
            ranking_graph.nodes.len(),
            ranking_graph.edges.len()
        ));
    }
    let mut outgoing = vec![Vec::new(); ranking_graph.nodes.len()];
    for edge in &ranking_graph.edges {
        if cancellation.is_cancelled() {
            return Cancellable::Cancelled;
        }
        outgoing[edge.from].push((edge.to, weights.combine(edge.counts)));
    }
    for neighbors in &mut outgoing {
        neighbors.sort_by_key(|(target, _)| *target);
    }

    let Some(scores) = ({
        let _scope = profiling::scope("relevance::usage_graph_page_rank");
        weighted_page_rank_with_cancellation(&outgoing, &teleport, cancellation)
    }) else {
        return Cancellable::Cancelled;
    };
    let excluded: HashSet<_> = seed_weights.keys().collect();
    let mut file_scores: HashMap<ProjectFile, f64> = HashMap::default();
    {
        let _scope = profiling::scope("relevance::usage_graph_file_aggregation");
        for (node, score) in ranking_graph.nodes.iter().zip(scores) {
            if cancellation.is_cancelled() {
                return Cancellable::Cancelled;
            }
            if node.incomplete || excluded.contains(&node.primary_file) {
                continue;
            }
            *file_scores.entry(node.primary_file.clone()).or_insert(0.0) += score;
        }
    }

    let mut ranked: Vec<_> = file_scores
        .into_iter()
        .filter(|(_, score)| *score > 0.0)
        .map(|(file, score)| FileRelevance { file, score })
        .collect();
    ranked.sort_by(compare_file_relevance);
    ranked.truncate(k);
    Cancellable::Complete(ranked)
}

/// Outcome of computing commit-history data for relevance ranking on a request that may carry a
/// cancellation token. A cold or otherwise unavailable commit-change cache degrades ranking
/// *quality* (files/symbols are returned unranked by recency) but the candidate set itself stays
/// complete; only a genuine cancellation token firing makes the returned set an incomplete subset.
/// Keeping these as distinct variants (rather than folding both into one `bool`) is the fix for
/// issue #1332: a downstream response builder must never re-guess which condition produced a
/// non-`Complete` result, since "cancelled" and "history unavailable" require different wording
/// and different `truncated` semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HistoryRankingStatus {
    /// Commit-history data was available (or none was needed); ranking used the full window.
    Complete,
    /// A cancellation token fired mid-computation; the returned file set may be an incomplete
    /// subset of the true answer.
    Cancelled,
    /// No cancellation occurred, but commit history could not be read for this request (a git
    /// error, a network promisor clone, or a failed warm spawn), so files were returned without
    /// recency-weighted ranking. The candidate set is still complete.
    HistoryUnavailable,
    HistoryPartial,
    /// No cancellation occurred, but the commit-change cache was cold, so files were returned
    /// without recency-weighted ranking while a background fill runs (issue #2327). The
    /// candidate set is still complete; a later request after the fill ranks with history.
    HistoryWarming,
}

pub(crate) fn most_important_project_files(
    analyzer: &dyn IAnalyzer,
    candidates: &[ProjectFile],
    top_k: usize,
) -> Vec<ProjectFile> {
    most_important_project_files_with_cancellation(analyzer, candidates, top_k, None).0
}

pub(crate) fn most_important_project_files_with_cancellation(
    analyzer: &dyn IAnalyzer,
    candidates: &[ProjectFile],
    top_k: usize,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> (Vec<ProjectFile>, HistoryRankingStatus) {
    let _cold_scope = profiling::scope("mcp_cold.git_history_relevance_setup");
    let _scope = profiling::scope("relevance::most_important_project_files");
    if top_k == 0 || candidates.is_empty() {
        return (Vec::new(), HistoryRankingStatus::Complete);
    }

    let Some(repo) = GitProjectContext::discover(analyzer.project().root()) else {
        return (Vec::new(), HistoryRankingStatus::Complete);
    };
    let candidate_set: HashSet<_> = candidates.iter().cloned().collect();
    // Peel HEAD to a tree once for the whole call instead of per candidate: a full scan of an
    // untracked candidate set previously re-resolved `HEAD` and re-peeled to a tree once per file.
    let Some(head_tree) = repo.head_tree() else {
        return (Vec::new(), HistoryRankingStatus::Complete);
    };
    if cancellation.is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled) {
        return (Vec::new(), HistoryRankingStatus::Cancelled);
    }
    if !any_file_tracked_in_tree(&repo, &head_tree, candidate_set.iter()) {
        return (Vec::new(), HistoryRankingStatus::Complete);
    }

    let (changes, history_status) = if cancellation.is_some() {
        match repo.cached_recent_commit_changes(COMMITS_TO_PROCESS) {
            Ok(Some(changes)) => {
                let status = changes_status(&changes);
                (changes, status)
            }
            Ok(None) => {
                // This request still reports the truthful incomplete ranking; the fill it
                // could not afford runs on its own thread so the next one has history
                // (issue #2327).
                let cache = repo_commit_change_cache(&repo.repo_root);
                let failed = repo.head_commit_oid().is_some_and(|head| {
                    *cache
                        .last_failed_warm_head
                        .lock()
                        .expect("history warm outcome mutex")
                        == Some(head)
                });
                let scheduled = repo.schedule_background_history_warm();
                let status = if scheduled && !failed {
                    HistoryRankingStatus::HistoryWarming
                } else {
                    HistoryRankingStatus::HistoryUnavailable
                };
                (Vec::new(), status)
            }
            Err(_) => (Vec::new(), HistoryRankingStatus::HistoryUnavailable),
        }
    } else {
        let Ok(Some(changes)) =
            repo.recent_commit_changes(COMMITS_TO_PROCESS, &CancellationToken::default())
        else {
            return (Vec::new(), HistoryRankingStatus::Complete);
        };
        let status = changes_status(&changes);
        (changes, status)
    };
    if changes.is_empty() {
        return (Vec::new(), history_status);
    }

    let mut scores: HashMap<ProjectFile, f64> = HashMap::default();
    let mut canonicalizer = RenameCanonicalizer::default();
    for (index, change) in changes.into_iter().enumerate() {
        if cancellation
            .is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled)
        {
            return (Vec::new(), HistoryRankingStatus::Cancelled);
        }
        canonicalizer.record_renames(&change.renames);
        let age_weight = commit_age_weight(index, Some(DEFAULT_RECENCY_HALF_LIFE));
        for path in change.paths {
            let canonical = canonicalizer.canonicalize(&path);
            let Some(file) = repo.repo_path_to_project_file(analyzer.project(), &canonical) else {
                continue;
            };
            if candidate_set.contains(&file) {
                *scores.entry(file).or_insert(0.0) += age_weight;
            }
        }
    }

    let mut ranked = scores
        .into_iter()
        .map(|(file, score)| FileRelevance { file, score })
        .collect::<Vec<_>>();
    ranked.sort_by(compare_file_relevance);
    ranked.truncate(top_k);
    let final_status = if cancellation
        .is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled)
    {
        HistoryRankingStatus::Cancelled
    } else {
        history_status
    };
    (
        ranked.into_iter().map(|item| item.file).collect(),
        final_status,
    )
}

fn commit_age_weight(index: usize, half_life: Option<f64>) -> f64 {
    match half_life {
        None => 1.0,
        Some(half_life) => 2f64.powf(-((index as f64) / half_life)),
    }
}

fn append_candidate(
    results: &mut Vec<ProjectFile>,
    seen: &mut HashSet<ProjectFile>,
    excluded: &HashSet<ProjectFile>,
    candidate: ProjectFile,
    top_k: usize,
) -> bool {
    if excluded.contains(&candidate) || !seen.insert(candidate.clone()) {
        return false;
    }

    results.push(candidate);
    results.len() >= top_k
}

/// The seeds that still name an entry in the project's view.
fn present_seeds<'a>(
    project: &'a dyn Project,
    seeds: &'a [(ProjectFile, f64)],
) -> impl Iterator<Item = &'a (ProjectFile, f64)> {
    seeds.iter().filter(|(seed, _)| {
        brokk_bifrost_analysis::path_utils::project_path_present(project, seed.rel_path())
    })
}

fn seed_weight_map<'a>(
    seeds: impl Iterator<Item = &'a (ProjectFile, f64)>,
) -> HashMap<ProjectFile, f64> {
    let mut weights = HashMap::default();
    for (seed, weight) in seeds {
        *weights.entry(seed.clone()).or_insert(0.0) += *weight;
    }
    weights
}

#[derive(Debug, Default)]
struct ImportGraphBuilder {
    nodes: Vec<ProjectFile>,
    index_by_file: HashMap<ProjectFile, u32>,
    edges: HashSet<(u32, u32)>,
}

impl ImportGraphBuilder {
    fn insert_node(&mut self, file: ProjectFile) -> bool {
        if self.index_by_file.contains_key(&file) {
            return false;
        }
        let id = u32::try_from(self.nodes.len()).expect("import graph nodes must fit in a u32");
        self.nodes.push(file.clone());
        self.index_by_file.insert(file, id);
        true
    }

    fn insert_edge(&mut self, source: &ProjectFile, target: &ProjectFile) {
        let source = self.index_by_file[source];
        let target = self.index_by_file[target];
        self.edges.insert((source, target));
    }

    fn finish_with_cancellation(
        mut self,
        cancellation: &CancellationToken,
    ) -> Option<CompactDirectedGraph<ProjectFile>> {
        if cancellation.is_cancelled() {
            return None;
        }
        let mut ordered = self.nodes.into_iter().enumerate().collect::<Vec<_>>();
        ordered.sort_by(|(_, left), (_, right)| left.cmp(right));
        if cancellation.is_cancelled() {
            return None;
        }
        let mut remap = vec![0_u32; ordered.len()];
        let mut nodes = Vec::with_capacity(ordered.len());
        for (new, (old, file)) in ordered.into_iter().enumerate() {
            if cancellation.is_cancelled() {
                return None;
            }
            remap[old] = new as u32;
            nodes.push(file);
        }
        let mut edges = Vec::with_capacity(self.edges.len());
        for (source, target) in self.edges.drain() {
            if cancellation.is_cancelled() {
                return None;
            }
            edges.push((remap[source as usize], remap[target as usize]));
        }
        if cancellation.is_cancelled() {
            None
        } else {
            Some(CompactDirectedGraph::new(nodes, edges))
        }
    }
}

#[cfg(test)]
fn related_files_by_imports(
    analyzer: &dyn IAnalyzer,
    seed_weights: &HashMap<ProjectFile, f64>,
    k: usize,
    reversed: bool,
) -> Vec<FileRelevance> {
    relevance_files_without_cancellation(
        related_files_by_imports_with_cancellation(
            analyzer,
            seed_weights,
            k,
            reversed,
            &CancellationToken::default(),
        ),
        "default cancellation token cannot cancel import ranking",
    )
}

fn related_files_by_imports_with_cancellation(
    analyzer: &dyn IAnalyzer,
    seed_weights: &HashMap<ProjectFile, f64>,
    k: usize,
    reversed: bool,
    cancellation: &CancellationToken,
) -> Cancellable<Vec<FileRelevance>> {
    let _scope = profiling::scope("relevance::related_files_by_imports");
    if cancellation.is_cancelled() {
        return Cancellable::Cancelled;
    }
    if k == 0 {
        return if cancellation.is_cancelled() {
            Cancellable::Cancelled
        } else {
            Cancellable::Complete(Vec::new())
        };
    }

    let mut positive_seeds = HashMap::default();
    for (file, weight) in seed_weights.iter().filter(|(_, weight)| **weight > 0.0) {
        if cancellation.is_cancelled() {
            return Cancellable::Cancelled;
        }
        positive_seeds.insert(file.clone(), *weight);
    }
    if positive_seeds.is_empty() {
        return if cancellation.is_cancelled() {
            Cancellable::Cancelled
        } else {
            Cancellable::Complete(Vec::new())
        };
    }

    let Some((graph, imports_complete)) = ({
        let _scope = profiling::scope("relevance::build_import_graph");
        build_import_graph_with_cancellation(analyzer, &positive_seeds, cancellation)
    }) else {
        return Cancellable::Cancelled;
    };
    if cancellation.is_cancelled() {
        return Cancellable::Cancelled;
    }
    if profiling::enabled() {
        profiling::note(format!(
            "compact-import-graph nodes={} edges={}",
            graph.nodes().len(),
            graph.edge_count()
        ));
    }
    if graph.nodes().is_empty() {
        return if cancellation.is_cancelled() {
            Cancellable::Cancelled
        } else {
            Cancellable::Complete(Vec::new())
        };
    }

    let mut total_seed_weight = 0.0;
    for weight in positive_seeds.values() {
        if cancellation.is_cancelled() {
            return Cancellable::Cancelled;
        }
        total_seed_weight += weight;
    }
    if total_seed_weight <= 0.0 {
        return if cancellation.is_cancelled() {
            Cancellable::Cancelled
        } else {
            Cancellable::Complete(Vec::new())
        };
    }

    let mut teleport = vec![0.0; graph.nodes().len()];
    for (file, weight) in &positive_seeds {
        if cancellation.is_cancelled() {
            return Cancellable::Cancelled;
        }
        if let Some(index) = graph.node_id(file) {
            teleport[index as usize] = *weight / total_seed_weight;
        }
    }

    let Some(rank) = weighted_page_rank_with_cancellation(
        &CompactImportAdjacency {
            graph: &graph,
            reversed,
        },
        &teleport,
        cancellation,
    ) else {
        return Cancellable::Cancelled;
    };

    let mut seed_files = HashSet::default();
    for file in positive_seeds.keys() {
        if cancellation.is_cancelled() {
            return Cancellable::Cancelled;
        }
        seed_files.insert(file.clone());
    }
    let mut ranked = Vec::new();
    for (index, file) in graph.nodes().iter().cloned().enumerate() {
        if cancellation.is_cancelled() {
            return Cancellable::Cancelled;
        }
        if !seed_files.contains(&file) && rank[index] > 0.0 {
            ranked.push(FileRelevance {
                file,
                score: rank[index],
            });
        }
    }
    ranked.sort_by(compare_file_relevance);
    if cancellation.is_cancelled() {
        return Cancellable::Cancelled;
    }
    ranked.truncate(k);
    if cancellation.is_cancelled() {
        Cancellable::Cancelled
    } else {
        if imports_complete {
            Cancellable::Complete(ranked)
        } else {
            Cancellable::Incomplete(ranked)
        }
    }
}

struct CompactImportAdjacency<'a> {
    graph: &'a CompactDirectedGraph<ProjectFile>,
    reversed: bool,
}

impl WeightedAdjacency for CompactImportAdjacency<'_> {
    fn node_count(&self) -> usize {
        self.graph.nodes().len()
    }

    fn for_each_edge<F>(&self, source: usize, mut visit: F)
    where
        F: FnMut(usize, f64),
    {
        let neighbors = if self.reversed {
            self.graph.incoming(source as u32)
        } else {
            self.graph.outgoing(source as u32)
        };
        for target in neighbors {
            visit(*target as usize, 1.0);
        }
    }
}

trait WeightedAdjacency {
    fn node_count(&self) -> usize;

    fn for_each_edge<F>(&self, source: usize, visit: F)
    where
        F: FnMut(usize, f64);
}

impl WeightedAdjacency for [Vec<(usize, f64)>] {
    fn node_count(&self) -> usize {
        self.len()
    }

    fn for_each_edge<F>(&self, source: usize, mut visit: F)
    where
        F: FnMut(usize, f64),
    {
        for &(target, weight) in &self[source] {
            visit(target, weight);
        }
    }
}

impl WeightedAdjacency for Vec<Vec<(usize, f64)>> {
    fn node_count(&self) -> usize {
        self.as_slice().node_count()
    }

    fn for_each_edge<F>(&self, source: usize, visit: F)
    where
        F: FnMut(usize, f64),
    {
        self.as_slice().for_each_edge(source, visit);
    }
}

impl<const N: usize> WeightedAdjacency for [Vec<(usize, f64)>; N] {
    fn node_count(&self) -> usize {
        N
    }

    fn for_each_edge<F>(&self, source: usize, visit: F)
    where
        F: FnMut(usize, f64),
    {
        self.as_slice().for_each_edge(source, visit);
    }
}

/// Run weighted PageRank over a dense, caller-supplied node order.
///
/// Each outgoing entry is `(target_index, positive_weight)`. Transition mass is
/// divided by the source's total outgoing weight. A non-empty `teleport` vector
/// is normalized before use; an empty vector selects uniform teleportation,
/// which is the ordinary global-centrality form of PageRank. Dangling mass is
/// redistributed through the same teleport vector so personalized rank remains
/// anchored to its seeds.
#[cfg(test)]
fn weighted_page_rank<G>(outgoing: &G, teleport: &[f64]) -> Vec<f64>
where
    G: WeightedAdjacency + ?Sized,
{
    weighted_page_rank_with_cancellation(outgoing, teleport, &CancellationToken::default())
        .expect("default cancellation token cannot cancel PageRank")
}

fn weighted_page_rank_with_cancellation<G>(
    outgoing: &G,
    teleport: &[f64],
    cancellation: &CancellationToken,
) -> Option<Vec<f64>>
where
    G: WeightedAdjacency + ?Sized,
{
    let node_count = outgoing.node_count();
    if node_count == 0 {
        return Some(Vec::new());
    }
    assert!(
        teleport.is_empty() || teleport.len() == node_count,
        "teleport vector must be empty or match the graph node count"
    );

    let normalized_teleport = if teleport.is_empty() {
        vec![1.0 / node_count as f64; node_count]
    } else {
        let total = teleport
            .iter()
            .copied()
            .filter(|weight| weight.is_finite() && *weight > 0.0)
            .sum::<f64>();
        if total <= 0.0 {
            vec![1.0 / node_count as f64; node_count]
        } else {
            teleport
                .iter()
                .map(|weight| {
                    if weight.is_finite() && *weight > 0.0 {
                        *weight / total
                    } else {
                        0.0
                    }
                })
                .collect()
        }
    };
    // Avoid a separate initialization rule: PageRank starts from the same
    // distribution it teleports to, preserving the previous personalized path.
    let mut rank = normalized_teleport.clone();
    let mut next = vec![0.0; node_count];
    let outgoing_weight = (0..node_count)
        .map(|source| {
            if cancellation.is_cancelled() {
                return None;
            }
            let mut total = 0.0;
            outgoing.for_each_edge(source, |_, weight| {
                if weight.is_finite() && weight > 0.0 {
                    total += weight;
                }
            });
            Some(total)
        })
        .collect::<Option<Vec<_>>>()?;

    for _ in 0..MAX_ITERS {
        if cancellation.is_cancelled() {
            return None;
        }
        for (index, teleport_weight) in normalized_teleport.iter().enumerate() {
            next[index] = (1.0 - ALPHA) * teleport_weight;
        }

        let mut dangling_mass = 0.0;
        for source in 0..node_count {
            if cancellation.is_cancelled() {
                return None;
            }
            let total_weight = outgoing_weight[source];
            if total_weight <= 0.0 {
                dangling_mass += rank[source];
                continue;
            }

            let source_mass = ALPHA * rank[source] / total_weight;
            outgoing.for_each_edge(source, |target, weight| {
                if target < node_count && weight.is_finite() && weight > 0.0 {
                    next[target] += source_mass * weight;
                }
            });
        }

        if dangling_mass.abs() > 1.0e-10 {
            let redistributed = ALPHA * dangling_mass;
            for (index, teleport_weight) in normalized_teleport.iter().enumerate() {
                next[index] += redistributed * teleport_weight;
            }
        }

        let diff = next
            .iter()
            .zip(&rank)
            .map(|(left, right)| (left - right).abs())
            .sum::<f64>();
        std::mem::swap(&mut rank, &mut next);
        if diff < CONVERGENCE_EPSILON {
            break;
        }
    }

    Some(rank)
}

fn build_import_graph_with_cancellation(
    analyzer: &dyn IAnalyzer,
    seed_weights: &HashMap<ProjectFile, f64>,
    cancellation: &CancellationToken,
) -> Option<(CompactDirectedGraph<ProjectFile>, bool)> {
    let _scope = profiling::scope("relevance::build_import_graph");
    if cancellation.is_cancelled() {
        return None;
    }
    let mut graph = ImportGraphBuilder::default();
    let mut imports_complete = true;
    let mut import_cache = HashMap::default();
    let mut reverse_cache = HashMap::default();
    let mut frontier: VecDeque<_> = selected_usage_files(analyzer, seed_weights.keys())
        .into_iter()
        .cloned()
        .collect();
    let mut expanded_nodes = 0usize;
    let mut forward_edges = 0usize;
    let mut reverse_edges = 0usize;
    let mut import_lookup_ms = 0.0;
    let mut reverse_lookup_ms = 0.0;
    let mut depth = 0usize;

    for seed in seed_weights.keys() {
        if cancellation.is_cancelled() {
            return None;
        }
        graph.insert_node(seed.clone());
    }

    for _ in 0..IMPORT_DEPTH {
        if cancellation.is_cancelled() {
            return None;
        }
        if frontier.is_empty() {
            break;
        }
        depth += 1;
        let frontier_len = frontier.len();
        let reverse_started = Instant::now();
        imports_complete &=
            prefetch_referencing_files(analyzer, &frontier, &mut reverse_cache, cancellation)?;
        reverse_lookup_ms += reverse_started.elapsed().as_secs_f64() * 1000.0;

        let mut next = VecDeque::new();
        while let Some(file) = frontier.pop_front() {
            if cancellation.is_cancelled() {
                return None;
            }
            expanded_nodes += 1;
            if profiling::enabled() {
                profiling::note(format!(
                    "relevance::build_import_graph expand file={}",
                    normalized_rel_path(&file)
                ));
            }

            if profiling::enabled() {
                profiling::note(format!(
                    "relevance::build_import_graph import_start file={}",
                    normalized_rel_path(&file)
                ));
            }
            let import_started = Instant::now();
            let (imported, forward_complete) =
                imported_files_for(analyzer, &file, &mut import_cache, cancellation)?;
            imports_complete &= forward_complete;
            let import_elapsed_ms = import_started.elapsed().as_secs_f64() * 1000.0;
            import_lookup_ms += import_elapsed_ms;
            if profiling::enabled() && (import_elapsed_ms >= 100.0 || imported.len() >= 100) {
                profiling::note(format!(
                    "relevance::build_import_graph import file={} imported={} elapsed_ms={:.1}",
                    normalized_rel_path(&file),
                    imported.len(),
                    import_elapsed_ms
                ));
            }
            for target in imported {
                if cancellation.is_cancelled() {
                    return None;
                }
                if graph.insert_node(target.clone()) {
                    next.push_back(target.clone());
                }
                graph.insert_edge(&file, &target);
                forward_edges += 1;
            }

            if profiling::enabled() {
                profiling::note(format!(
                    "relevance::build_import_graph reverse_start file={}",
                    normalized_rel_path(&file)
                ));
            }
            let reverse_started = Instant::now();
            let referencing = reverse_cache
                .get(&file)
                .expect("frontier was prefetched")
                .clone();
            let reverse_elapsed_ms = reverse_started.elapsed().as_secs_f64() * 1000.0;
            if profiling::enabled() && (reverse_elapsed_ms >= 100.0 || referencing.len() >= 100) {
                profiling::note(format!(
                    "relevance::build_import_graph reverse file={} referencing={} elapsed_ms={:.1}",
                    normalized_rel_path(&file),
                    referencing.len(),
                    reverse_elapsed_ms
                ));
            }
            for source in referencing {
                if cancellation.is_cancelled() {
                    return None;
                }
                if graph.insert_node(source.clone()) {
                    next.push_back(source.clone());
                }
                graph.insert_edge(&source, &file);
                reverse_edges += 1;
            }
        }
        if profiling::enabled() {
            profiling::note(format!(
                "relevance::build_import_graph depth={} frontier={} expanded_nodes={} forward_edges={} reverse_edges={} import_lookup_ms={:.1} reverse_lookup_ms={:.1}",
                depth,
                frontier_len,
                expanded_nodes,
                forward_edges,
                reverse_edges,
                import_lookup_ms,
                reverse_lookup_ms
            ));
        }
        frontier = next;
    }

    graph
        .finish_with_cancellation(cancellation)
        .map(|graph| (graph, imports_complete))
}

fn imported_files_for(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    cache: &mut HashMap<ProjectFile, BTreeSet<ProjectFile>>,
    cancellation: &CancellationToken,
) -> Option<(BTreeSet<ProjectFile>, bool)> {
    if cancellation.is_cancelled() {
        return None;
    }
    if let Some(cached) = cache.get(file) {
        let resolved = cached.clone();
        return (!cancellation.is_cancelled()).then_some((resolved, true));
    }

    let (resolved, stopped) =
        brokk_bifrost_analysis::analyzer::i_analyzer::capture_provider_stop_during(
            analyzer,
            || {
                let mut resolved = BTreeSet::new();
                if let Some(provider) = analyzer.import_analysis_provider() {
                    let imported_units = provider.imported_code_units_of(file);
                    if cancellation.is_cancelled() {
                        return None;
                    }
                    for unit in imported_units.iter() {
                        if cancellation.is_cancelled() {
                            return None;
                        }
                        resolved.insert(unit.source().clone());
                    }
                    let scope = AnalyzerQueryScope::new(analyzer);
                    resolved.extend(js_ts_binderless_import_files(provider, file, scope.token()));
                    if cancellation.is_cancelled() {
                        return None;
                    }
                }

                if resolved.is_empty() {
                    for import in analyzer.import_statements(file) {
                        if cancellation.is_cancelled() {
                            return None;
                        }
                        let before = resolved.len();
                        if !add_definitions_to_files(
                            analyzer.definitions(&import),
                            &mut resolved,
                            cancellation,
                        ) {
                            return None;
                        }
                        if resolved.len() == before {
                            let matches = analyzer.search_definitions(&import, true);
                            if !add_definitions_to_files(matches, &mut resolved, cancellation) {
                                return None;
                            }
                        }
                    }
                }

                Some(resolved)
            },
        );
    if stopped {
        // The best-effort set is not retained and the graph is incomplete.
        return resolved.map(|resolved| (resolved, false));
    }
    let resolved = resolved?;
    cache.insert(file.clone(), resolved.clone());
    (!cancellation.is_cancelled()).then_some((resolved, true))
}

fn add_definitions_to_files(
    definitions: impl IntoIterator<Item = CodeUnit>,
    out: &mut BTreeSet<ProjectFile>,
    cancellation: &CancellationToken,
) -> bool {
    for definition in definitions {
        if cancellation.is_cancelled() {
            return false;
        }
        out.insert(definition.source().clone());
    }
    !cancellation.is_cancelled()
}

fn prefetch_referencing_files(
    analyzer: &dyn IAnalyzer,
    frontier: &VecDeque<ProjectFile>,
    cache: &mut HashMap<ProjectFile, BTreeSet<ProjectFile>>,
    cancellation: &CancellationToken,
) -> Option<bool> {
    if cancellation.is_cancelled() {
        return None;
    }
    let targets: HashSet<_> = frontier
        .iter()
        .filter(|file| !cache.contains_key(*file))
        .cloned()
        .collect();
    if targets.is_empty() {
        return Some(true);
    }
    let probe = brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(analyzer);
    let ((mut answers, complete), stopped) =
        brokk_bifrost_analysis::analyzer::i_analyzer::capture_provider_stop_during(
            analyzer,
            || {
                analyzer
                    .import_analysis_provider()
                    .map(|provider| provider.referencing_files_of_targets(&targets, cancellation))
                    .unwrap_or_else(|| (HashMap::default(), true))
            },
        );
    if cancellation.is_cancelled() {
        return None;
    }
    let reusable = complete && !stopped && probe.is_read_complete();
    if !reusable {
        analyzer.record_unattributed_read();
    }
    for target in targets {
        let resolved: BTreeSet<_> = answers
            .remove(&target)
            .unwrap_or_default()
            .into_iter()
            .collect();
        if reusable
            && brokk_bifrost_analysis::analyzer::read_attribution_records_reads(|| {
                analyzer.read_ledger_attached()
            })
        {
            analyzer.record_read(
                brokk_bifrost_analysis::analyzer::read_ledger::ReadKey::lookup(
                    brokk_bifrost_analysis::analyzer::read_ledger::LookupKind::Importers,
                    brokk_bifrost_analysis::analyzer::read_ledger::LookupQuestion::file(&target),
                    brokk_bifrost_analysis::analyzer::read_ledger::file_set_digest(&resolved),
                ),
            );
        }
        cache.insert(target, resolved);
    }
    Some(reusable)
}

/// Shared Git-relevance contract for bifrost and Brokk.
///
/// Keep this behavior in sync with Brokk's `GitDistance.getRelatedFiles`. The parity harness depends on
/// these choices matching, not merely being "close enough":
/// - walk the recent commit window in topology-preserving time order so canonicalization never sees an older
///   pre-rename commit before the later rename edge that should rewrite it
/// - use native Git rename detection only, with a 50% similarity threshold and no extra add/delete continuation
///   inference layered on top. If Git does not label an edge as `Renamed`, this scorer treats the old/new paths as
///   unrelated for lineage purposes
/// - canonicalization follows only those native rename labels that actually replace the old path with the new path
///   across the commit boundary; if both paths survive across that boundary, treat the change as ordinary path churn
///   instead of lineage
/// - accepted native rename labels also pass one cheap synchronizer shared with Brokk: compact filename stems must
///   match and the directly compared old/new blobs must retain near-exact token overlap. This keeps libgit2/JGit
///   aligned on borderline rename scores without reintroducing add/delete continuation scoring
/// - copy/split history is intentionally not recovered by custom blob-similarity heuristics
/// - when `half_life` is set, apply the same exponential `2^(-index/half_life)` age weight to
///   both seed mass and joint mass so the seed->target conditional remains a proper conditional;
///   keep document frequency / IDF unweighted because it measures corpus-wide commonness rather
///   than recency-biased affinity
/// - treat near-equal scores as ties using a relative epsilon of `1e-9 * max(1, |score|)` and break them by
///   normalized path so ordering is stable across platforms and implementations
///
/// If any of those rules change here, change Brokk in the same way and rerun the external parity fixtures.
fn related_files_by_git(
    analyzer: &dyn IAnalyzer,
    seed_weights: &HashMap<ProjectFile, f64>,
    k: usize,
    half_life: Option<f64>,
    cancellation: &CancellationToken,
) -> Result<(Vec<FileRelevance>, HistoryRankingStatus), git2::Error> {
    let _scope = profiling::scope("relevance::related_files_by_git");
    reset_git_counters();
    if k == 0 || seed_weights.is_empty() {
        return Ok((Vec::new(), HistoryRankingStatus::Complete));
    }

    let Some(repo) = ({
        let _scope = profiling::scope("relevance::git.discover");
        GitProjectContext::discover(analyzer.project().root())
    }) else {
        return Ok((Vec::new(), HistoryRankingStatus::HistoryUnavailable));
    };
    // Peel HEAD to a tree once for the whole call rather than once per seed (see the matching
    // comment in `most_important_project_files`).
    let Some(head_tree) = repo.head_tree() else {
        return Ok((Vec::new(), HistoryRankingStatus::HistoryUnavailable));
    };
    if !any_file_tracked_in_tree(&repo, &head_tree, seed_weights.keys()) {
        return Ok((Vec::new(), HistoryRankingStatus::Complete));
    }

    let changes = {
        let _scope = profiling::scope("relevance::git.recent_commit_changes");
        repo.recent_commit_changes_for_request(COMMITS_TO_PROCESS, cancellation)
            .map_err(|err| git2::Error::from_str(&err))?
    };
    let Some(changes) = changes else {
        // No history came back for one of two reasons, and they are not the same
        // answer: the caller's budget killed the walk, or this clone cannot serve
        // the walk locally at all.
        return Ok((
            Vec::new(),
            if cancellation.is_cancelled() {
                HistoryRankingStatus::Cancelled
            } else {
                HistoryRankingStatus::HistoryUnavailable
            },
        ));
    };
    if changes.is_empty() {
        return Ok((Vec::new(), HistoryRankingStatus::Complete));
    }

    let history_status = changes_status(&changes);
    let Some(commit_files) =
        canonical_commit_files(&repo, analyzer.project(), changes, cancellation)
    else {
        return Ok((Vec::new(), HistoryRankingStatus::Cancelled));
    };
    let (ranked, status) = score_git_co_change(
        &commit_files,
        seed_weights,
        k,
        history_status,
        half_life,
        cancellation,
    );
    Ok((
        ranked,
        if status == HistoryRankingStatus::Cancelled {
            status
        } else {
            history_status
        },
    ))
}

/// Resolve each commit in the window to the workspace files it changed.
///
/// Renames are canonicalized in walk order, so an older pre-rename commit is
/// never seen before the later rename edge that rewrites it. The result is
/// shared: the co-edit scorer and the cascade's popularity and directory
/// statistics all read the same window rather than each walking it again.
///
/// Returns `None` when the caller's budget expired mid-walk.
fn canonical_commit_files(
    repo: &GitProjectContext,
    project: &dyn Project,
    changes: Vec<CommitChange>,
    cancellation: &CancellationToken,
) -> Option<Vec<BTreeSet<ProjectFile>>> {
    let _scope = profiling::scope("relevance::git.canonicalize_commits");
    let mut canonicalizer = RenameCanonicalizer::default();
    let mut canonicalize_ms = 0.0;
    let mut commit_files = Vec::with_capacity(changes.len());
    for change in changes {
        if change.boundary {
            continue;
        }
        if cancellation.is_cancelled() {
            return None;
        }
        let started = Instant::now();
        canonicalizer.record_renames(&change.renames);
        commit_files.push(
            change
                .paths
                .iter()
                .map(|path| canonicalizer.canonicalize(path))
                .filter_map(|path| repo.repo_path_to_project_file(project, &path))
                .collect::<BTreeSet<_>>(),
        );
        canonicalize_ms += started.elapsed().as_secs_f64() * 1000.0;
        if profiling::enabled() && commit_files.len().is_multiple_of(5) {
            profiling::note(format!(
                "relevance::git.canonicalize_commits progress processed_commits={} canonicalize_ms={:.1} {}",
                commit_files.len(),
                canonicalize_ms,
                git_counters_note()
            ));
        }
    }
    if profiling::enabled() {
        profiling::note(format!(
            "relevance::git.canonicalize_commits processed_commits={} canonicalize_ms={canonicalize_ms:.1}",
            commit_files.len()
        ));
    }
    note_git_counters();
    Some(commit_files)
}

fn score_git_co_change(
    commit_files: &[BTreeSet<ProjectFile>],
    seed_weights: &HashMap<ProjectFile, f64>,
    k: usize,
    history_status: HistoryRankingStatus,
    half_life: Option<f64>,
    cancellation: &CancellationToken,
) -> (Vec<FileRelevance>, HistoryRankingStatus) {
    let _scope = profiling::scope("relevance::git.score_commits");
    let mut file_doc_freq: HashMap<ProjectFile, usize> = HashMap::default();
    let mut joint_mass: HashMap<(ProjectFile, ProjectFile), f64> = HashMap::default();
    let mut seed_mass: HashMap<ProjectFile, f64> = HashMap::default();
    let mut commits_with_tracked_churn = 0usize;

    if commit_files.is_empty() {
        return (
            Vec::new(),
            if cancellation.is_cancelled() {
                HistoryRankingStatus::Cancelled
            } else {
                HistoryRankingStatus::Complete
            },
        );
    }
    let baseline_commit_count = commit_files.len() as f64;
    for (index, changed_files) in commit_files.iter().enumerate() {
        if cancellation.is_cancelled() {
            return (Vec::new(), HistoryRankingStatus::Cancelled);
        }
        if changed_files.is_empty() {
            continue;
        }
        commits_with_tracked_churn += 1;

        for file in changed_files {
            *file_doc_freq.entry(file.clone()).or_insert(0) += 1;
        }

        let seeds_in_commit: Vec<_> = changed_files
            .iter()
            .filter(|file| seed_weights.contains_key(*file))
            .cloned()
            .collect();
        if seeds_in_commit.is_empty() {
            continue;
        }

        let commit_weight = commit_age_weight(index, half_life);
        for seed in &seeds_in_commit {
            *seed_mass.entry(seed.clone()).or_insert(0.0) += commit_weight;
        }

        let commit_pair_mass = commit_weight / changed_files.len() as f64;
        for seed in &seeds_in_commit {
            for target in changed_files {
                if seed_weights.contains_key(target) {
                    continue;
                }
                *joint_mass
                    .entry((seed.clone(), target.clone()))
                    .or_insert(0.0) += commit_pair_mass;
            }
        }
    }

    // Complete single-commit histories can be squashed snapshots and carry no
    // co-occurrence information. In partial history the boundary is excluded,
    // so even one remaining commit is a genuine diff and supplies evidence.
    // The uniform-tie guard below still applies to partial windows.
    if commits_with_tracked_churn < 2 && history_status == HistoryRankingStatus::Complete {
        return (Vec::new(), HistoryRankingStatus::Complete);
    }

    if joint_mass.is_empty() {
        return (Vec::new(), HistoryRankingStatus::Complete);
    }

    let mut scores = HashMap::default();
    for ((seed, target), joint) in joint_mass {
        let seed_denom = seed_mass.get(&seed).copied().unwrap_or(0.0);
        if seed_denom <= 0.0 {
            continue;
        }

        let conditional = joint / seed_denom;
        let target_doc_freq = file_doc_freq.get(&target).copied().unwrap_or(0).max(1) as f64;
        // Keep document frequency unweighted: IDF measures how globally common a file is
        // across the commit corpus, not how recent its affinity is to the seed set.
        let idf = (1.0 + baseline_commit_count / target_doc_freq).ln();
        let seed_weight = seed_weights.get(&seed).copied().unwrap_or(0.0);
        let contribution = seed_weight * conditional * idf;
        if contribution.is_finite() && contribution != 0.0 {
            *scores.entry(target).or_insert(0.0) += contribution;
        }
    }

    // A uniform score vector longer than `k` cannot be truncated into a
    // ranking: the `k` survivors are whichever paths the tie-break happens to
    // sort first, an arbitrary subset rather than evidence. N identical
    // snapshot commits produce exactly this. A tie set that fits inside `k` is
    // kept, because then every file that co-changed with the seeds is returned
    // and the caller sees the whole tie rather than a slice of it.
    //
    // The tolerance is relative because per-target accumulation walks the
    // joint-mass map in hash order and float addition is not associative, so
    // equal sums can differ in the last bits.
    if scores.len() > k {
        let max = scores.values().copied().fold(f64::NEG_INFINITY, f64::max);
        let min = scores.values().copied().fold(f64::INFINITY, f64::min);
        if max - min <= 1e-9 * max {
            return (Vec::new(), HistoryRankingStatus::Complete);
        }
    }

    let mut ranked = scores
        .into_iter()
        .map(|(file, score)| FileRelevance { file, score })
        .collect::<Vec<_>>();
    ranked.sort_by(compare_file_relevance);
    ranked.truncate(k);
    (ranked, HistoryRankingStatus::Complete)
}

struct GitCommandOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Run a `git` child process, abandoning it if `cancellation` fires first.
///
/// Returns `Ok(None)` when the child was killed because the caller's budget
/// expired. `Command::output` cannot express that: it blocks until the child
/// exits, which is why a request-wide deadline could not interrupt the history
/// walk at all before issue #1373.
///
/// Both pipes are drained on helper threads. `git log --name-status` over a
/// thousand commits writes megabytes, and a child that fills a pipe buffer
/// blocks forever while this loop waits for an exit that can no longer happen.
fn run_git_command_with_cancellation(
    command: &mut Command,
    cancellation: &CancellationToken,
) -> Result<Option<GitCommandOutput>, String> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to run git: {err}"))?;

    let mut stdout_pipe = child.stdout.take().expect("git stdout was piped");
    let mut stderr_pipe = child.stderr.take().expect("git stderr was piped");
    let stdout_reader = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        stdout_pipe.read_to_end(&mut buffer).map(|_| buffer)
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        stderr_pipe.read_to_end(&mut buffer).map(|_| buffer)
    });

    let mut cancelled = false;
    let status = loop {
        match child
            .try_wait()
            .map_err(|err| format!("failed to wait for git: {err}"))?
        {
            Some(status) => break status,
            None => {
                if cancellation.is_cancelled() {
                    match child.kill() {
                        Ok(()) => {}
                        // The child exited between `try_wait` and here. That is
                        // the state the kill was asking for, and the `wait`
                        // below still reaps it.
                        Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => {}
                        Err(err) => return Err(format!("failed to stop git: {err}")),
                    }
                    cancelled = true;
                    break child
                        .wait()
                        .map_err(|err| format!("failed to reap git: {err}"))?;
                }
                std::thread::sleep(GIT_SUBPROCESS_POLL_INTERVAL);
            }
        }
    };

    let stdout = stdout_reader
        .join()
        .map_err(|_| "git stdout reader panicked".to_string())?
        .map_err(|err| format!("failed to read git stdout: {err}"))?;
    let stderr = stderr_reader
        .join()
        .map_err(|_| "git stderr reader panicked".to_string())?
        .map_err(|err| format!("failed to read git stderr: {err}"))?;

    if cancelled {
        return Ok(None);
    }
    Ok(Some(GitCommandOutput {
        status,
        stdout,
        stderr,
    }))
}

struct GitProjectContext {
    repo: Repository,
    repo_root: PathBuf,
    project_root: PathBuf,
    repo_prefix: PathBuf,
}

fn any_file_tracked_in_tree<'a>(
    repo: &GitProjectContext,
    head_tree: &git2::Tree<'_>,
    mut files: impl Iterator<Item = &'a ProjectFile>,
) -> bool {
    files.any(|file| repo.is_tracked_in_tree(file, head_tree))
}

struct RepoCommitChangeCache {
    commits: Cache<Oid, Arc<CommitChange>>,
    fill_lock: Mutex<()>,
    fill_commits_scanned: AtomicUsize,
    /// The ordered recent-commit OID list (topo-order, first-parent, as produced by
    /// `git rev-list -n <limit> HEAD`), keyed by the peeled HEAD commit OID it was computed for.
    /// A cheap libgit2 HEAD-peel (no subprocess) on each call is compared against this key; on a
    /// match the history subprocesses are skipped entirely. A new commit moves HEAD to a new OID,
    /// which misses the cached key and forces a refill. Partial windows are revalidated on read.
    recent_oids: Mutex<Option<CachedRecentOids>>,
    /// Counts window refills for deterministic cache-hit tests.
    recent_oid_fills: AtomicUsize,
    /// Most recent failed fill, keyed by the HEAD it attempted to fill.
    last_failed_warm_head: Mutex<Option<Oid>>,
    /// True while a background history warm holds this repo root (issue #2327). One warm at
    /// a time: a burst of cold-cache requests would otherwise launch one history walk
    /// each, all filling the same HEAD-keyed entry. `warm_idle` publishes the release, so a
    /// test can wait for a scheduled warm instead of sleeping.
    warm_in_flight: Mutex<bool>,
    warm_idle: Condvar,
}

struct CachedRecentOids {
    head: Oid,
    oids: Arc<Vec<Oid>>,
    /// True once `oids` is known to hold every first-parent commit reachable from `head` (the
    /// fill asked `git rev-list` for `limit` commits and got back fewer. A partial
    /// window can be exhausted only while its recorded boundary remains grafted). Repos with fewer than `COMMITS_TO_PROCESS` total first-parent commits can
    /// never reach `oids.len() >= limit` for the constant the MCP path requests, so without this
    /// flag they were permanently cold on that path (issue #1333) even though a single fill had
    /// already captured all of their history.
    exhausted: bool,
    boundaries: Vec<Oid>,
    shallow: ShallowFingerprint,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ShallowFingerprint {
    Absent,
    Disabled,
    Present(Option<PathBuf>, [u8; 32]),
}

// This is only a window-cache validity token, never commit classification.
// Identical content restored between observations is an unavoidable ABA limit.
fn shallow_fingerprint(repo: &Repository, git_cwd: &Path) -> Option<ShallowFingerprint> {
    use std::io::Read;
    const MAX_SHALLOW_BYTES: u64 = 1024 * 1024;
    // Git resolves relative overrides after its -C change to the repository root.
    let override_path = std::env::var_os("GIT_SHALLOW_FILE").map(PathBuf::from);
    if override_path
        .as_ref()
        .is_some_and(|path| path.as_os_str().is_empty())
    {
        return Some(ShallowFingerprint::Disabled);
    }
    let path = match &override_path {
        Some(path) if path.is_absolute() => path.clone(),
        Some(path) => git_cwd.join(path),
        None => repo.commondir().join("shallow"),
    };
    let file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Some(ShallowFingerprint::Absent);
        }
        Err(_) => return None,
    };
    let effective_path = if override_path.is_some() {
        Some(path.canonicalize().ok()?)
    } else {
        None
    };
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MAX_SHALLOW_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_SHALLOW_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_SHALLOW_BYTES {
        return None;
    }
    Some(ShallowFingerprint::Present(
        effective_path,
        brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(&bytes),
    ))
}

fn cached_recent_oids(
    cache: &RepoCommitChangeCache,
    repo: &Repository,
    git_cwd: &Path,
    head: Oid,
    limit: usize,
) -> Option<(Vec<Oid>, Vec<Oid>)> {
    let current = shallow_fingerprint(repo, git_cwd);
    let mut guard = cache.recent_oids.lock().expect("recent oids mutex");
    if current.is_none()
        || guard
            .as_ref()
            .is_some_and(|cached| Some(&cached.shallow) != current.as_ref())
    {
        *guard = None;
        return None;
    }
    let cached = guard
        .as_ref()
        .filter(|cached| cached.head == head && (cached.oids.len() >= limit || cached.exhausted))?;
    Some((
        cached.oids[..cached.oids.len().min(limit)].to_vec(),
        cached.boundaries.clone(),
    ))
}

impl RepoCommitChangeCache {
    fn new(max_entries: u64) -> Self {
        Self {
            commits: Cache::builder().max_capacity(max_entries.max(1)).build(),
            fill_lock: Mutex::new(()),
            fill_commits_scanned: AtomicUsize::new(0),
            recent_oids: Mutex::new(None),
            recent_oid_fills: AtomicUsize::new(0),
            last_failed_warm_head: Mutex::new(None),
            warm_in_flight: Mutex::new(false),
            warm_idle: Condvar::new(),
        }
    }

    /// Become the single background history warm for this repo root, or `None` when one is
    /// already in flight. The returned claim is released when it drops, including while a
    /// panic unwinds, so a failed warm never wedges the next one.
    fn claim_history_warm(self: &Arc<Self>, repo_root: PathBuf) -> Option<HistoryWarmClaim> {
        let mut active = active_history_warms()
            .lock()
            .expect("active history warms mutex");
        if active.contains_key(&repo_root) {
            return None;
        }
        let mut in_flight = self.warm_in_flight.lock().expect("history warm mutex");
        if *in_flight {
            return None;
        }
        *in_flight = true;
        active.insert(repo_root.clone(), Arc::clone(self));
        Some(HistoryWarmClaim {
            cache: Arc::clone(self),
            repo_root,
        })
    }

    #[cfg(test)]
    fn history_warm_in_flight(&self) -> bool {
        *self.warm_in_flight.lock().expect("history warm mutex")
    }

    /// Block until no background history warm holds this repo root, bounded by `timeout`.
    /// Returns false if a warm still holds it when the timeout expires. Production request
    /// paths never call this: they schedule a warm and never wait for it.
    fn wait_for_history_warm_idle(&self, timeout: Duration) -> bool {
        let in_flight = self.warm_in_flight.lock().expect("history warm mutex");
        let (in_flight, _) = self
            .warm_idle
            .wait_timeout_while(in_flight, timeout, |in_flight| *in_flight)
            .expect("history warm mutex poisoned while waiting for idle");
        !*in_flight
    }

    #[cfg(test)]
    fn wait_for_history_warm(&self) {
        assert!(
            self.wait_for_history_warm_idle(Duration::from_secs(60)),
            "background commit-history warm did not complete"
        );
    }
}

/// Wait for an already scheduled history warm of the repository containing `project_root`,
/// bounded by `timeout`. Returns false if the warm is still running when the timeout expires.
/// For harnesses and tests that must not compare requests across a cache fill; request paths
/// never wait for history (issue #2327).
pub fn wait_for_scheduled_commit_history_warm(project_root: &Path, timeout: Duration) -> bool {
    let Some(context) = GitProjectContext::discover(project_root) else {
        return true;
    };
    repo_commit_change_cache(&context.repo_root).wait_for_history_warm_idle(timeout)
}

/// The exclusive right to fill one repository's commit-history cache in the background.
///
/// Held for the whole walk so a second schedule for the same repo root is dropped rather
/// than duplicating it (issue #2327), and released on drop so the next cold hit -- a moved
/// HEAD, or a walk that failed -- can schedule the following warm.
struct HistoryWarmClaim {
    cache: Arc<RepoCommitChangeCache>,
    repo_root: PathBuf,
}

impl Drop for HistoryWarmClaim {
    fn drop(&mut self) {
        // A long walk can outlive eviction from the bounded repository cache.
        // Keep its cache discoverable during the walk and publish it again before
        // releasing the claim, so later requests can use the completed fill.
        let mut active = active_history_warms()
            .lock()
            .expect("active history warms mutex");
        repo_commit_change_caches().insert(self.repo_root.clone(), Arc::clone(&self.cache));
        repo_commit_change_caches().run_pending_tasks();
        active.remove(&self.repo_root);
        *self
            .cache
            .warm_in_flight
            .lock()
            .expect("history warm mutex") = false;
        self.cache.warm_idle.notify_all();
    }
}

const HISTORY_WARM_THREAD_NAME: &str = "bifrost-history-warm";

/// Fill the commit-history cache of the repository containing `project_root` on a background
/// thread, and return that thread's handle at once.
///
/// Every interactive navigation tool carries a cancellation token, so its ranking reads the
/// cache through `cached_recent_commit_changes`, which reports a cold cache rather than
/// starting an uninterruptible Git subprocess inside the request. Nothing else fills the
/// cache for a session that only navigates, so without this warm such a session ranks without
/// the history tier for its whole life (issue #2327). The walk takes seconds on a large
/// repository; running it here keeps it off every request path.
///
/// A caller that wants to observe the warm joins the handle. Production callers drop it: the
/// warm reports its own failures, and nothing waits for history.
pub fn spawn_commit_history_warm(project_root: PathBuf) -> std::io::Result<JoinHandle<()>> {
    std::thread::Builder::new()
        .name(HISTORY_WARM_THREAD_NAME.to_string())
        .spawn(move || {
            let Some(context) = GitProjectContext::discover(&project_root) else {
                return;
            };
            let Some(claim) = context.claim_background_history_warm() else {
                return;
            };
            context.fill_history_cache(claim);
        })
}

/// Body of a warm whose claim was taken before the thread started: rediscover the repository
/// here, because `git2::Repository` is not `Send` and so cannot be handed over from the
/// scheduling thread.
fn fill_history_cache_from_project_root(project_root: &Path, claim: HistoryWarmClaim) {
    let Some(context) = GitProjectContext::discover(project_root) else {
        // The repository disappeared between the schedule and this thread. Dropping the claim
        // is the whole recovery: the next cold hit schedules again.
        return;
    };
    context.fill_history_cache(claim);
}

fn active_history_warms() -> &'static Mutex<HashMap<PathBuf, Arc<RepoCommitChangeCache>>> {
    static ACTIVE: OnceLock<Mutex<HashMap<PathBuf, Arc<RepoCommitChangeCache>>>> = OnceLock::new();
    ACTIVE.get_or_init(|| Mutex::new(HashMap::default()))
}

fn repo_commit_change_caches() -> &'static Cache<PathBuf, Arc<RepoCommitChangeCache>> {
    // Eight active repositories retain at most eight bounded commit windows; evicted
    // repositories can rebuild their history when next requested.
    static CACHES: OnceLock<Cache<PathBuf, Arc<RepoCommitChangeCache>>> = OnceLock::new();
    CACHES.get_or_init(|| {
        Cache::builder()
            .max_capacity(8)
            // A completed warm must be admitted even when older entries have
            // higher historical frequency; the most recently used repositories
            // own the bounded set.
            .eviction_policy(moka::policy::EvictionPolicy::lru())
            .build()
    })
}

fn repo_commit_change_cache(repo_root: &Path) -> Arc<RepoCommitChangeCache> {
    let active = active_history_warms()
        .lock()
        .expect("active history warms mutex");
    if let Some(cache) = active.get(repo_root) {
        return Arc::clone(cache);
    }
    repo_commit_change_caches().get_with(repo_root.to_path_buf(), || {
        Arc::new(RepoCommitChangeCache::new(COMMIT_CHANGE_CACHE_MAX_ENTRIES))
    })
}

#[cfg(test)]
fn clear_repo_commit_change_cache_for_root(repo_root: &Path) {
    repo_commit_change_caches().invalidate(repo_root);
}

/// Discovered repo root cache, keyed by the caller-supplied (uncanonicalized) workspace root.
/// `Repository::discover`'s upward directory walk plus the workdir canonicalize only need to run
/// once per workspace; after that we just `Repository::open` the known path each call, which is
/// cheap (`git2::Repository` is not `Sync`, so we cannot cache the `Repository` handle itself
/// across calls/threads, only the path it lives at).
fn repo_root_cache() -> &'static Cache<PathBuf, PathBuf> {
    // A single session normally visits one workspace; 64 roots leave room for
    // multiple projects while bounding process-wide path retention.
    static CACHE: OnceLock<Cache<PathBuf, PathBuf>> = OnceLock::new();
    CACHE.get_or_init(|| Cache::new(64))
}

#[cfg(test)]
fn clear_repo_root_cache_for_project(project_root: &Path) {
    repo_root_cache().invalidate(project_root);
}

impl GitProjectContext {
    fn discover(project_root: &Path) -> Option<Self> {
        // Keep the caller's project_root as-given so ProjectFiles we build from
        // git output compare equal to ProjectFiles supplied by the analyzer.
        // Canonicalize only for repo discovery / prefix computation, since on
        // macOS temp dirs come in via /var -> /private/var symlinks.
        let project_root = project_root.to_path_buf();
        let canonical_project = project_root.canonicalize().ok()?;

        let cached_repo_root = repo_root_cache().get(&project_root);
        if let Some(cached_repo_root) = cached_repo_root
            && canonical_project.starts_with(&cached_repo_root)
            && let Ok(repo) = Repository::open(&cached_repo_root)
        {
            let repo_prefix = canonical_project
                .strip_prefix(&cached_repo_root)
                .ok()?
                .to_path_buf();
            return Some(Self {
                repo,
                repo_root: cached_repo_root,
                project_root,
                repo_prefix,
            });
        }
        // Cached path missing, out of scope for this project root, or no longer opens as a repo
        // (e.g. `.git` was removed or replaced): fall through to a fresh discover below, which
        // will also refresh the cache entry.

        let repo = Repository::discover(&canonical_project).ok()?;
        let repo_root = repo.workdir()?.canonicalize().ok()?;
        if !canonical_project.starts_with(&repo_root) {
            return None;
        }

        repo_root_cache().insert(project_root.clone(), repo_root.clone());

        let repo_prefix = canonical_project
            .strip_prefix(&repo_root)
            .ok()?
            .to_path_buf();
        Some(Self {
            repo,
            repo_root,
            project_root,
            repo_prefix,
        })
    }

    /// Peel HEAD to its tree once per call. Callers that need to test several candidates for
    /// HEAD-tracked status should hoist this once and reuse it (`is_tracked_in_tree`) rather than
    /// re-resolving `HEAD` and re-peeling per candidate.
    ///
    /// We intentionally stop at this per-call hoist rather than also caching a cross-call
    /// tracked-path set keyed by HEAD OID: callers only ever need the first tracked match
    /// (`Iterator::any`), so the expensive case — no candidate is tracked — still only pays one
    /// HEAD peel plus one `Tree::get_path` (bounded by path depth, not repo size) per candidate;
    /// a full recursive tree walk to materialize every tracked path up front would spend more
    /// work than it saves and would hold an unbounded-by-repo-size path set in memory for
    /// large repos.
    fn head_tree(&self) -> Option<git2::Tree<'_>> {
        self.repo.head().ok()?.peel_to_tree().ok()
    }

    fn is_tracked_in_tree(&self, file: &ProjectFile, tree: &git2::Tree<'_>) -> bool {
        let repo_rel = self.project_rel_to_repo_rel(file.rel_path());
        tree.get_path(&repo_rel).is_ok()
    }

    /// The commit OID HEAD currently resolves to, via libgit2 (no subprocess). `None` for an
    /// unborn HEAD (no commits yet); detached HEAD peels the same as an attached branch.
    fn head_commit_oid(&self) -> Option<Oid> {
        self.repo.head().ok()?.peel_to_commit().ok().map(|c| c.id())
    }

    fn recent_commit_changes(
        &self,
        limit: usize,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<CommitChange>>, String> {
        let cache = repo_commit_change_cache(&self.repo_root);
        self.recent_commit_changes_with_cache(limit, &cache, cancellation)
    }

    /// Return commit-change history only when both cache layers are already
    /// warm. Interactive cancellable queries use this path so ranking never
    /// starts an uninterruptible Git subprocess; a cold cache is a truthful
    /// incomplete ranking rather than a latency-budget violation.
    ///
    /// "Warm" means the cached OID list either already covers `limit` commits, or (issue #1333)
    /// is known to hold every first-parent commit reachable from `head` because a prior fill
    /// asked for at least `limit` and got back fewer — i.e. the effective warm threshold is
    /// `min(total_commits, limit)`, not `limit` itself. Without the second clause, any repo with
    /// fewer than `limit` total first-parent commits could never satisfy `oids.len() >= limit`
    /// and would report cold forever, even after a fill had captured its entire history.
    ///
    /// This method only reads. Filling is the caller's business, off the request path: see
    /// `schedule_background_history_warm`, which every cold hit here goes on to schedule so the
    /// degraded ranking lasts one request rather than the whole session (issue #2327).
    fn cached_recent_commit_changes(
        &self,
        limit: usize,
    ) -> Result<Option<Vec<CommitChange>>, String> {
        let cache = repo_commit_change_cache(&self.repo_root);
        let Some(head) = self.head_commit_oid() else {
            return Ok(Some(Vec::new()));
        };
        let Some((ordered_oids, boundaries)) =
            cached_recent_oids(&cache, &self.repo, &self.repo_root, head, limit)
        else {
            return Ok(None);
        };
        match self.collect_cached_commit_changes(&ordered_oids, &boundaries, &cache) {
            Ok(changes) => Ok(Some(changes)),
            Err(_) => Ok(None),
        }
    }

    /// Recent commit changes for a request that carries a time budget.
    ///
    /// A partial clone of a network remote is served from the warm cache only.
    /// Filling it would make Git fetch absent historical objects from the
    /// promisor remote one at a time, which is unbounded network work that no
    /// interactive budget can usefully cover (issue #1373). Reporting the
    /// history as unavailable lets the caller rank from the local import graph
    /// instead of spending the whole request, and keeps the answer a function
    /// of what this clone stores rather than of how the network behaved. A
    /// partial clone whose promisor remote is a local path is exempt: its lazy
    /// fetches read the source repository on the same filesystem, so the walk
    /// stays disk-bound like any ordinary clone.
    fn recent_commit_changes_for_request(
        &self,
        limit: usize,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<CommitChange>>, String> {
        if self.has_network_promisor_remote() {
            return self.cached_recent_commit_changes(limit);
        }
        self.recent_commit_changes(limit, cancellation)
    }

    /// Whether a background history warm may run for this clone, and the claim that makes it
    /// the only one in flight. `None` when a warm already holds this repo root, or when the
    /// clone resolves missing objects through a network promisor remote: filling that history
    /// is unbounded network work whoever waits for it, so the partial-clone guard of issue
    /// #1373 applies to a background walk exactly as it does to a budgeted request.
    fn claim_background_history_warm(&self) -> Option<HistoryWarmClaim> {
        if self.has_network_promisor_remote() {
            return None;
        }
        repo_commit_change_cache(&self.repo_root).claim_history_warm(self.repo_root.clone())
    }

    /// Schedule the history fill that an interactive request must not perform itself.
    ///
    /// A cold hit on `cached_recent_commit_changes` is also the staleness signal: the entry is
    /// keyed by the peeled HEAD oid, so a new commit, checkout, or reset misses it. Either way
    /// the request keeps the truthful incomplete ranking it already computed; the walk runs on
    /// its own thread so the next request finds history warm (issue #2327).
    ///
    /// Returns true when a warm is running for this repo root (newly spawned or already in
    /// flight), and false when none will run: a network promisor clone, or a failed spawn.
    fn schedule_background_history_warm(&self) -> bool {
        if self.has_network_promisor_remote() {
            return false;
        }
        let Some(claim) = self.claim_background_history_warm() else {
            return true;
        };
        let project_root = self.project_root.clone();
        // Spawn failure drops the claim along with the closure, leaving the next cold hit free
        // to schedule again. Either way this request's ranking is already decided.
        if let Err(error) = std::thread::Builder::new()
            .name(HISTORY_WARM_THREAD_NAME.to_string())
            .spawn(move || fill_history_cache_from_project_root(&project_root, claim))
        {
            eprintln!(
                "bifrost failed to spawn a commit-history warm thread for {}: {error}",
                self.repo_root.display()
            );
            return false;
        }
        true
    }

    /// Run the Git walks that fill this repository's commit-history
    /// cache, on the calling thread. Never call this from a request path: it passes an
    /// uncancelled token, so no budget can interrupt it.
    ///
    /// `claim` proves the caller is the single background warm for this repo root; it is
    /// dropped here, when the walk is done.
    fn fill_history_cache(&self, claim: HistoryWarmClaim) {
        debug_assert_eq!(
            self.repo_root, claim.repo_root,
            "a history warm claim belongs to the repository it was taken for"
        );
        let _scope = profiling::scope("relevance::background_history_warm");
        let head = self.head_commit_oid();
        let filled = self.recent_commit_changes_with_cache(
            COMMITS_TO_PROCESS,
            &claim.cache,
            &CancellationToken::default(),
        );
        if self.head_commit_oid() == head {
            *claim
                .cache
                .last_failed_warm_head
                .lock()
                .expect("history warm outcome mutex") = if matches!(filled, Ok(Some(_))) {
                None
            } else {
                head
            };
        }
        drop(claim);
        if let Err(error) = filled {
            eprintln!(
                "bifrost commit-history warm for {} failed: {error}",
                self.repo_root.display()
            );
        }
    }

    fn recent_commit_changes_with_cache(
        &self,
        limit: usize,
        cache: &RepoCommitChangeCache,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<CommitChange>>, String> {
        let Some(head) = self.head_commit_oid() else {
            return Ok(Some(Vec::new()));
        };
        if let Some((oids, boundaries)) =
            cached_recent_oids(cache, &self.repo, &self.repo_root, head, limit)
            && let Ok(changes) = self.collect_cached_commit_changes(&oids, &boundaries, cache)
        {
            return Ok(Some(changes));
        }
        let _guard = cache.fill_lock.lock().expect("repo fill mutex");
        if let Some((oids, boundaries)) =
            cached_recent_oids(cache, &self.repo, &self.repo_root, head, limit)
            && let Ok(changes) = self.collect_cached_commit_changes(&oids, &boundaries, cache)
        {
            return Ok(Some(changes));
        }
        // Retry once if a concurrent shallow-state change invalidates the walk.
        // No mixed window may be served, even when its immutable entries were cached.
        type FilledWindow = (Vec<Oid>, Vec<CommitChange>);
        for attempt in 0..2 {
            let shallow_before = shallow_fingerprint(&self.repo, &self.repo_root);
            let trusted_window = cache
                .recent_oids
                .lock()
                .expect("recent oids mutex")
                .as_ref()
                .filter(|window| Some(&window.shallow) == shallow_before.as_ref())
                .map(|window| (Arc::clone(&window.oids), window.boundaries.clone()));
            cache.recent_oid_fills.fetch_add(1, Ordering::Relaxed);
            let fill = (|| -> Result<Option<FilledWindow>, String> {
                let Some(oids) = self.recent_commit_oids(limit, head, cancellation)? else {
                    return Ok(None);
                };
                let mut fresh = HashMap::default();
                let mut start = None;
                // A cached commit's change is immutable. An uncached boundary is always
                // classified by its own log record; a cached terminal with raw parents
                // is also rechecked, since a new graft may have made it a boundary.
                // Mixing cached entries with fresh records remains valid even if grafts
                // change between commands: no boundary change is cached by OID.
                for index in 0..=oids.len() {
                    let missing = index < oids.len()
                        && (cache.commits.get(&oids[index]).is_none()
                            || (index + 1 == oids.len()
                                && !trusted_window.as_ref().is_some_and(
                                    |(window, boundaries)| {
                                        window.contains(&oids[index])
                                            && !boundaries.contains(&oids[index])
                                    },
                                )
                                && self.raw_has_parent(oids[index]).unwrap_or(true)));
                    if missing {
                        start.get_or_insert(index);
                    } else if let Some(first) = start.take() {
                        let expected = &oids[first..index];
                        let Some(changes) =
                            self.run_git_log_command(expected.len(), expected[0], cancellation)?
                        else {
                            return Ok(None);
                        };
                        if changes.len() != expected.len()
                            || changes
                                .iter()
                                .zip(expected)
                                .any(|(change, oid)| change.id != *oid)
                        {
                            return Ok(None);
                        }
                        cache
                            .fill_commits_scanned
                            .fetch_add(changes.len(), Ordering::Relaxed);
                        for change in changes {
                            if !change.boundary {
                                cache.commits.insert(change.id, Arc::new(change.clone()));
                            }
                            fresh.insert(change.id, change);
                        }
                    }
                }
                cache.commits.run_pending_tasks();
                let mut changes = Vec::with_capacity(oids.len());
                for oid in &oids {
                    if let Some(change) = fresh.remove(oid) {
                        changes.push(change);
                    } else if let Some(change) = cache.commits.get(oid) {
                        changes.push((*change).clone());
                    } else {
                        return Ok(None);
                    }
                }
                // If rev-list stopped at a graft that disappeared before log ran, it
                // omitted ancestors. Do not publish that shortened window as complete.
                if oids.len() < limit
                    && changes.last().is_some_and(|change| {
                        !change.boundary && self.raw_has_parent(change.id).unwrap_or(true)
                    })
                {
                    return Ok(None);
                }
                Ok(Some((oids, changes)))
            })();
            let shallow_after = shallow_fingerprint(&self.repo, &self.repo_root);
            let Some(shallow) =
                shallow_before.filter(|before| Some(before) == shallow_after.as_ref())
            else {
                if attempt == 0 {
                    continue;
                }
                return Ok(None);
            };
            let Some((oids, changes)) = fill? else {
                return Ok(None);
            };
            *cache.recent_oids.lock().expect("recent oids mutex") = Some(CachedRecentOids {
                head,
                oids: Arc::new(oids),
                exhausted: changes.len() < limit,
                boundaries: changes
                    .iter()
                    .filter(|change| change.boundary)
                    .map(|change| change.id)
                    .collect(),
                shallow,
            });
            return Ok(Some(changes));
        }
        unreachable!()
    }

    fn raw_has_parent(&self, oid: Oid) -> Option<bool> {
        let commit = self.repo.find_commit(oid).ok()?;
        Some(
            commit
                .raw_header_bytes()
                .split(|byte| *byte == b'\n')
                .any(|line| line.starts_with(b"parent ")),
        )
    }

    fn recent_commit_oids(
        &self,
        limit: usize,
        head: Oid,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<Oid>>, String> {
        let mut command = Command::new("git");
        command
            .arg("-C")
            .arg(&self.repo_root)
            .arg("rev-list")
            .arg("--topo-order")
            .arg("--first-parent")
            .arg("-n")
            .arg(limit.to_string())
            .arg(head.to_string());
        let Some(output) = run_git_command_with_cancellation(&mut command, cancellation)? else {
            return Ok(None);
        };
        if !output.status.success() {
            return Err(format!(
                "git rev-list exited with {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                Oid::from_str(line).map_err(|err| format!("invalid rev-list oid `{line}`: {err}"))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some)
    }

    #[cfg(test)]
    fn recent_commit_changes_uncached(&self, limit: usize) -> Result<Vec<CommitChange>, String> {
        let Some(head) = self.head_commit_oid() else {
            return Ok(Vec::new());
        };
        Ok(self
            .run_git_log_command(limit, head, &CancellationToken::default())?
            .expect("an uncancelled token cannot interrupt the history walk"))
    }

    fn collect_cached_commit_changes(
        &self,
        ordered_oids: &[Oid],
        boundaries: &[Oid],
        cache: &RepoCommitChangeCache,
    ) -> Result<Vec<CommitChange>, String> {
        ordered_oids
            .iter()
            .map(|oid| {
                if boundaries.contains(oid) {
                    return Ok(CommitChange {
                        id: *oid,
                        paths: Vec::new(),
                        renames: Vec::new(),
                        boundary: true,
                    });
                }
                cache
                    .commits
                    .get(oid)
                    .map(|change| (*change).clone())
                    .ok_or_else(|| format!("missing cached commit change for {oid}"))
            })
            .collect()
    }

    fn run_git_log_command(
        &self,
        limit: usize,
        head: Oid,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<CommitChange>>, String> {
        let mut command = Command::new("git");
        command
            .arg("-C")
            .arg(&self.repo_root)
            .arg("log")
            .arg("--topo-order")
            .arg("--first-parent")
            .arg("--no-color")
            .arg("-m")
            .arg(format!("-M{NATIVE_RENAME_THRESHOLD}"))
            .arg("--name-status")
            .arg("-z")
            .arg("--format=format:%x1e%H%x00%P%x00")
            .arg("-n")
            .arg(limit.to_string())
            .arg(head.to_string());
        let Some(output) = run_git_command_with_cancellation(&mut command, cancellation)? else {
            return Ok(None);
        };
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("git log exited with {}: {stderr}", output.status));
        }
        Ok(Some(self.parse_git_log_name_status(&output.stdout)))
    }

    /// Whether this repository resolves missing objects through a promisor
    /// remote reached over the network, i.e. it is a partial clone such as
    /// `git clone --filter=blob:none` of a network URL.
    ///
    /// The distinction decides whether walking recent history is local work.
    /// In an ordinary clone every historical object is on disk and the walk is
    /// disk-bound and bounded by repository size. In a partial clone of a
    /// network remote the same walk makes Git fetch each absent object it
    /// needs from the remote, one round trip at a time, so its cost is set by
    /// network latency and the number of missing objects rather than by
    /// anything the caller can see. Issue #1373 measured that difference as
    /// 1.2s versus 8m18s over the same thousand commits.
    ///
    /// A promisor remote whose URL is a local path (`file://` or a filesystem
    /// path, as the benchmark harness writes when it blobless-clones a local
    /// fixture) does not count: its lazy fetches read the source repository on
    /// the same filesystem, so the walk remains disk-bound and the honest
    /// answer is the history itself, not `HistoryUnavailable`.
    fn has_network_promisor_remote(&self) -> bool {
        // Failure to inspect the clone is the same safety outcome as finding
        // a network promisor: interactive history work must remain local.
        gitblob::has_network_promisor_remote(&self.repo).unwrap_or(true)
    }

    fn parse_git_log_name_status(&self, output: &[u8]) -> Vec<CommitChange> {
        output
            .split(|byte| *byte == 0x1e)
            .filter_map(|record| self.parse_git_log_record(record))
            .collect()
    }

    fn parse_git_log_record(&self, mut record: &[u8]) -> Option<CommitChange> {
        while matches!(record.first(), Some(b'\0' | b'\n' | b'\r')) {
            record = &record[1..];
        }
        if record.len() < 40 {
            return None;
        }

        let oid_text = std::str::from_utf8(&record[..40]).ok()?;
        let oid = Oid::from_str(oid_text).ok()?;
        GIT_COMMITS_SCANNED.fetch_add(1, Ordering::Relaxed);

        let parent_field = record.get(41..)?.split(|byte| *byte == 0).next()?;
        let mut rest = record.get(41 + parent_field.len()..)?;
        if parent_field.is_empty() {
            let mut change = CommitChange {
                id: oid,
                paths: Vec::new(),
                renames: Vec::new(),
                boundary: true,
            };
            if let Ok(commit) = self.repo.find_commit(oid)
                && !commit
                    .raw_header_bytes()
                    .split(|byte| *byte == b'\n')
                    .any(|line| line.starts_with(b"parent "))
                && let Ok(tree) = commit.tree()
                && let Ok(diff) = self.repo.diff_tree_to_tree(None, Some(&tree), None)
            {
                change.boundary = false;
                for delta in diff.deltas() {
                    if let Some(path) = delta.new_file().path_bytes() {
                        change.paths.push(pathbuf_from_git_log_token(path));
                        GIT_STATUS_ADDED.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            if !change.paths.is_empty() {
                GIT_COMMITS_WITH_CHURN.fetch_add(1, Ordering::Relaxed);
            }
            return Some(change);
        }
        while matches!(rest.first(), Some(b'\0' | b'\n' | b'\r')) {
            rest = &rest[1..];
        }

        let parent_oid = Oid::from_str(
            std::str::from_utf8(parent_field.split(|byte| *byte == b' ').next()?).ok()?,
        )
        .ok()?;
        let mut paths = Vec::new();
        let mut renames = Vec::new();
        let mut commit_has_churn = false;
        let mut tokens = rest
            .split(|byte| *byte == b'\0')
            .filter(|token| !token.is_empty());

        while let Some(status_token) = tokens.next() {
            let status_token = strip_git_log_token_prefix(status_token);
            if status_token.is_empty() {
                continue;
            }
            match status_token[0] {
                b'A' => {
                    if let Some(path) = tokens.next().map(pathbuf_from_git_log_token) {
                        commit_has_churn = true;
                        GIT_STATUS_ADDED.fetch_add(1, Ordering::Relaxed);
                        paths.push(path);
                    }
                }
                b'C' => {
                    let _old_path = tokens.next();
                    if let Some(path) = tokens.next().map(pathbuf_from_git_log_token) {
                        commit_has_churn = true;
                        GIT_STATUS_COPIED.fetch_add(1, Ordering::Relaxed);
                        paths.push(path);
                    }
                }
                b'D' => {
                    if let Some(path) = tokens.next().map(pathbuf_from_git_log_token) {
                        commit_has_churn = true;
                        GIT_STATUS_DELETED.fetch_add(1, Ordering::Relaxed);
                        paths.push(path);
                    }
                }
                b'M' | b'T' => {
                    if let Some(path) = tokens.next().map(pathbuf_from_git_log_token) {
                        paths.push(path);
                    }
                }
                b'R' => {
                    let Some(old_path) = tokens.next().map(pathbuf_from_git_log_token) else {
                        continue;
                    };
                    let Some(new_path) = tokens.next().map(pathbuf_from_git_log_token) else {
                        continue;
                    };
                    commit_has_churn = true;
                    GIT_STATUS_RENAMED.fetch_add(1, Ordering::Relaxed);
                    GIT_NATIVE_RENAME_CANDIDATES.fetch_add(1, Ordering::Relaxed);
                    if self.native_rename_paths_are_safe(oid, parent_oid, &old_path, &new_path) {
                        paths.push(new_path.clone());
                        renames.push((old_path, new_path));
                    } else {
                        paths.push(old_path);
                        paths.push(new_path);
                    }
                }
                _ => {
                    let _ = tokens.next();
                }
            }
        }

        if commit_has_churn {
            GIT_COMMITS_WITH_CHURN.fetch_add(1, Ordering::Relaxed);
        }

        Some(CommitChange {
            id: oid,
            paths,
            renames,
            boundary: false,
        })
    }

    fn repo_path_to_project_file(
        &self,
        project: &dyn Project,
        repo_rel: &Path,
    ) -> Option<ProjectFile> {
        let project_rel = if self.repo_prefix.as_os_str().is_empty() {
            repo_rel.to_path_buf()
        } else {
            repo_rel.strip_prefix(&self.repo_prefix).ok()?.to_path_buf()
        };
        let file = ProjectFile::new(self.project_root.clone(), project_rel);
        brokk_bifrost_analysis::path_utils::project_path_present(project, file.rel_path())
            .then_some(file)
    }

    fn project_rel_to_repo_rel(&self, project_rel: &Path) -> PathBuf {
        if self.repo_prefix.as_os_str().is_empty() {
            project_rel.to_path_buf()
        } else {
            self.repo_prefix.join(project_rel)
        }
    }

    fn native_rename_paths_are_safe(
        &self,
        oid: Oid,
        parent: Oid,
        old_path: &Path,
        new_path: &Path,
    ) -> bool {
        let Some((parent_tree, current_tree)) = self.commit_parent_and_current_trees(oid, parent)
        else {
            return false;
        };
        native_rename_replaces_path(Some(&parent_tree), &current_tree, old_path, new_path)
            && native_rename_path_keys_match(old_path, new_path)
            && tree_path_token_overlap_ratio(
                &self.repo,
                &parent_tree,
                &current_tree,
                old_path,
                new_path,
            )
            .is_some_and(|ratio| ratio >= NATIVE_RENAME_TOKEN_OVERLAP_THRESHOLD)
    }

    fn commit_parent_and_current_trees(
        &self,
        oid: Oid,
        parent: Oid,
    ) -> Option<(git2::Tree<'_>, git2::Tree<'_>)> {
        let commit = self.repo.find_commit(oid).ok()?;
        let parent_tree = self.repo.find_commit(parent).ok()?.tree().ok()?;
        let current_tree = commit.tree().ok()?;
        Some((parent_tree, current_tree))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CommitChange {
    #[allow(dead_code)]
    id: Oid,
    paths: Vec<PathBuf>,
    renames: Vec<(PathBuf, PathBuf)>,
    boundary: bool,
}

fn changes_status(changes: &[CommitChange]) -> HistoryRankingStatus {
    if changes.iter().any(|change| change.boundary) {
        HistoryRankingStatus::HistoryPartial
    } else {
        HistoryRankingStatus::Complete
    }
}

fn native_rename_replaces_path(
    parent_tree: Option<&git2::Tree<'_>>,
    current_tree: &git2::Tree<'_>,
    old_path: &Path,
    new_path: &Path,
) -> bool {
    let old_survives = current_tree.get_path(old_path).is_ok();
    let new_preexisted = parent_tree.is_some_and(|tree| tree.get_path(new_path).is_ok());
    !old_survives && !new_preexisted
}

fn native_rename_path_keys_match(old_path: &Path, new_path: &Path) -> bool {
    let old_key = compact_stem_key(old_path);
    let new_key = compact_stem_key(new_path);
    !old_key.is_empty() && old_key == new_key
}

fn tree_path_token_overlap_ratio(
    repo: &Repository,
    parent_tree: &git2::Tree<'_>,
    current_tree: &git2::Tree<'_>,
    old_path: &Path,
    new_path: &Path,
) -> Option<f64> {
    let old_blob = parent_tree
        .get_path(old_path)
        .ok()?
        .to_object(repo)
        .ok()?
        .peel_to_blob()
        .ok()?;
    let new_blob = current_tree
        .get_path(new_path)
        .ok()?
        .to_object(repo)
        .ok()?
        .peel_to_blob()
        .ok()?;
    blob_token_overlap_ratio(&old_blob, &new_blob)
}

fn blob_token_overlap_ratio(old_blob: &git2::Blob<'_>, new_blob: &git2::Blob<'_>) -> Option<f64> {
    let old_tokens = blob_token_set(old_blob);
    let new_tokens = blob_token_set(new_blob);
    let max_tokens = old_tokens.len().max(new_tokens.len());
    if max_tokens == 0 {
        return Some(1.0);
    }
    let overlap = old_tokens.intersection(&new_tokens).count();
    Some(overlap as f64 / max_tokens as f64)
}

fn strip_git_log_token_prefix(mut token: &[u8]) -> &[u8] {
    while matches!(token.first(), Some(b'\0' | b'\n' | b'\r')) {
        token = &token[1..];
    }
    token
}

fn pathbuf_from_git_log_token(token: &[u8]) -> PathBuf {
    // In -z name-status output the status and pathname are separate NUL tokens.
    // The newline preceding a status is Git's record separator; a newline in
    // this pathname token is part of the filename.
    PathBuf::from(String::from_utf8_lossy(token).into_owned())
}

// Rename guards keep identifier characters (XID_Continue, so combining marks
// stay part of a word) except `_`, which separates words, and compare them
// with the same simple case folding as symbol search, so a case-only change
// (including Greek final sigma) matches.
fn rename_word_char(ch: char) -> bool {
    ch != '_' && brokk_bifrost_core::text_utils::is_unicode_identifier_char(ch)
}

fn blob_token_set(blob: &git2::Blob<'_>) -> HashSet<String> {
    let mut folder = SimpleCaseFolder::default();
    String::from_utf8_lossy(blob.content())
        .split(|ch: char| !rename_word_char(ch))
        .filter(|token| !token.is_empty())
        .map(|token| folder.fold(token))
        .collect()
}

fn compact_stem_key(path: &Path) -> String {
    let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
        return String::new();
    };
    let stem = file_name
        .rsplit_once('.')
        .map(|(stem, _)| stem)
        .unwrap_or(file_name);
    let mut folder = SimpleCaseFolder::default();
    stem.chars()
        .filter(|&ch| rename_word_char(ch))
        .map(|ch| folder.fold_char(ch))
        .collect()
}

#[derive(Default)]
struct RenameCanonicalizer {
    repo_rel_map: HashMap<PathBuf, PathBuf>,
}

impl RenameCanonicalizer {
    fn record_renames(&mut self, renames: &[(PathBuf, PathBuf)]) {
        for (old_path, new_path) in renames {
            let canonical_new = self.canonicalize(new_path);
            self.repo_rel_map.insert(old_path.clone(), canonical_new);
        }
    }

    fn canonicalize(&self, path: &Path) -> PathBuf {
        let mut current = path.to_path_buf();
        let mut seen = HashSet::default();
        while seen.insert(current.clone()) {
            let Some(next) = self.repo_rel_map.get(&current) else {
                break;
            };
            current = next.clone();
        }
        current
    }
}

fn normalized_rel_path(file: &ProjectFile) -> String {
    brokk_bifrost_core::path_utils::rel_path_string(file).to_ascii_lowercase()
}

fn score_bucket(score: f64) -> i64 {
    (score * SCORE_BUCKET_SCALE).round() as i64
}

fn compare_file_relevance(left: &FileRelevance, right: &FileRelevance) -> std::cmp::Ordering {
    score_bucket(right.score)
        .cmp(&score_bucket(left.score))
        .then_with(|| normalized_rel_path(&left.file).cmp(&normalized_rel_path(&right.file)))
}

mod cascade;

#[cfg(test)]
mod history_contract_tests;

#[cfg(test)]
mod tests {

    use crate::relevance::{
        DEFAULT_RECENCY_HALF_LIFE, canonical_commit_files, score_git_co_change,
    };

    use crate::relevance::FileRelevance;

    use crate::relevance::{CommitChange, GitProjectContext, HistoryRankingStatus, changes_status};

    use crate::relevance::RepoCommitChangeCache;

    use crate::relevance::UsageReferenceWeights;

    use crate::relevance::clear_repo_commit_change_cache_for_root;

    use crate::relevance::clear_repo_root_cache_for_project;

    use crate::relevance::most_important_project_files;

    use crate::relevance::most_relevant_project_files_with_half_life;

    use crate::relevance::related_files_by_git;

    use crate::relevance::related_files_by_imports;

    use crate::relevance::repo_commit_change_cache;

    use crate::relevance::repo_root_cache;

    use crate::relevance::weighted_page_rank;

    use brokk_bifrost_core::analyzer::model::ProjectFile;

    use brokk_bifrost_core::analyzer::project::TestProject;

    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

    use brokk_bifrost_core::analyzer::query_token::QueryScope;

    use brokk_bifrost_core::hash::HashMap;

    use crate::language_test_support::java_analyzer;

    use brokk_bifrost_core::cancellation::CancellationToken;
    use brokk_bifrost_core::test_support::write_file;
    use git2::{Repository, Signature};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};
    use tempfile::TempDir;

    fn hash_map<K, V, const N: usize>(entries: [(K, V); N]) -> HashMap<K, V>
    where
        K: Eq + std::hash::Hash,
    {
        entries.into_iter().collect()
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22067: shadowed Java wildcard imports added unrelated relevance neighbours"
    )]
    fn java_shadowed_wildcard_does_not_add_relevance_neighbour() {
        use brokk_bifrost_core::hash::HashSet;

        let temp = TempDir::new().unwrap();
        let root = temp.path();
        let shadowed = write_file(root, "p/Widget.java", "package p; public class Widget {}");
        let selected = write_file(root, "q/Widget.java", "package q; public class Widget {}");
        let importer = write_file(
            root,
            "u/Use.java",
            "package u; import p.*; import q.Widget; class Use { Widget w; }",
        );
        let wildcard_importer = write_file(
            root,
            "u/Wildcard.java",
            "package u; import q.*; import p.*; class Wildcard { Widget w; }",
        );
        let analyzer = java_analyzer(root);
        let cancellation = CancellationToken::new();
        for (seed, expected) in [(shadowed, false), (selected, true)] {
            let (neighbours, complete) = super::import_neighbourhood(
                &analyzer,
                Some(&analyzer),
                &HashSet::from_iter([seed]),
                &cancellation,
            );
            assert!(complete);
            assert_eq!(neighbours.contains(&importer), expected);
            assert_eq!(neighbours.contains(&wildcard_importer), expected);
        }
    }

    #[test]
    fn binderless_imports_remain_relevance_neighbours() {
        use brokk_bifrost_analysis::inline_project::InlineTestProject;
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_core::hash::HashSet;

        for (language, ext) in [(Language::JavaScript, "js"), (Language::TypeScript, "ts")] {
            let main = format!("main.{ext}");
            let side = format!("side.{ext}");
            let project = InlineTestProject::with_language(language)
                .file(&main, "import './side';")
                .file(&side, "export function visible() {} function hidden() {}")
                .build();
            let workspace = project.workspace_analyzer(Default::default());
            let analyzer = workspace.analyzer();
            let source = project.file(&main);
            let target = project.file(&side);
            let provider = analyzer.import_analysis_provider().unwrap();
            let cancellation = CancellationToken::new();
            let (neighbours, complete) = super::import_neighbourhood(
                analyzer,
                Some(provider),
                &HashSet::from_iter([source.clone()]),
                &cancellation,
            );
            assert!(complete);
            assert!(neighbours.contains(&target));
            let (files, complete) = super::imported_files_for(
                analyzer,
                &source,
                &mut HashMap::default(),
                &cancellation,
            )
            .unwrap();
            assert!(complete);
            assert!(files.contains(&target));
        }
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#17665: incomplete reverse imports must not produce a complete cascade ranking"
    )]
    #[test]
    fn cascade_surfaces_incomplete_reverse_imports() {
        use brokk_bifrost_core::analyzer::capabilities::{
            ImportAnalysisProvider, uncharged_imported_code_units,
        };
        use brokk_bifrost_core::analyzer::model::CodeUnit;
        use brokk_bifrost_core::hash::HashSet;
        struct Partial(AtomicUsize, ProjectFile);
        impl ImportAnalysisProvider for Partial {
            fn imported_code_units_of(
                &self,
                _: &ProjectFile,
            ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>>
            {
                uncharged_imported_code_units(HashSet::default)
            }
            fn referencing_files_of(&self, _: &ProjectFile) -> HashSet<ProjectFile> {
                panic!("batch expected")
            }
            fn referencing_files_of_targets(
                &self,
                seeds: &HashSet<ProjectFile>,
                _: &CancellationToken,
            ) -> (HashMap<ProjectFile, HashSet<ProjectFile>>, bool) {
                self.0.fetch_add(1, Ordering::SeqCst);
                (
                    seeds
                        .iter()
                        .cloned()
                        .map(|seed| (seed, [self.1.clone()].into_iter().collect()))
                        .collect(),
                    false,
                )
            }
        }
        let temp = TempDir::new().unwrap();
        let seed = write_file(temp.path(), "test/Seed.java", "package test; class Seed {}");
        let neighbour = write_file(
            temp.path(),
            "test/Neighbour.java",
            "package test; class Neighbour {}",
        );
        let analyzer = java_analyzer(temp.path());
        let provider = Partial(AtomicUsize::new(0), neighbour.clone());
        let run = || {
            super::most_relevant_project_files_cascade_with_provider(
                &analyzer,
                &[(seed.clone(), 1.0)],
                10,
                None,
                &CancellationToken::new(),
                Some(&provider),
            )
        };
        match run() {
            super::MostRelevantProjectFilesOutcome::ImportNeighbourhoodIncompleteAndHistoryUnavailable(files) => assert!(files.contains(&neighbour)),
            _ => panic!("expected incomplete imports and unavailable history"),
        }
        assert_eq!(provider.0.load(Ordering::SeqCst), 1);
        let repo = Repository::init(temp.path()).unwrap();
        let mut index = repo.index().unwrap();
        index
            .add_all(["*"], git2::IndexAddOption::DEFAULT, None)
            .unwrap();
        let tree_id = index.write_tree().unwrap();
        let tree = repo.find_tree(tree_id).unwrap();
        let sig = Signature::now("test", "test@example.com").unwrap();
        repo.commit(Some("HEAD"), &sig, &sig, "initial", &tree, &[])
            .unwrap();
        match run() {
            super::MostRelevantProjectFilesOutcome::ImportNeighbourhoodIncomplete(files) => {
                assert!(files.contains(&neighbour))
            }
            _ => panic!("expected incomplete imports"),
        }
        assert_eq!(provider.0.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn unprepared_forward_import_provider_marks_the_ranking_incomplete() {
        use brokk_bifrost_jvm_analysis::analyzer::jvm::external::with_external_data_stop_for_test;
        let temp = TempDir::new().unwrap();
        let seed = write_file(
            temp.path(),
            "test/Seed.java",
            "package test; import dep.Missing; class Seed { Missing value; }",
        );
        write_file(
            temp.path(),
            "test/Other.java",
            "package test; class Other {}",
        );
        let analyzer = java_analyzer(temp.path());
        let rank = || {
            super::related_files_by_imports_with_cancellation(
                &analyzer,
                &HashMap::from_iter([(seed.clone(), 1.0)]),
                10,
                false,
                &CancellationToken::new(),
            )
        };
        let stopped = with_external_data_stop_for_test(rank);
        assert!(
            matches!(stopped, super::Cancellable::Incomplete(_)),
            "a stopped forward import lookup must not publish a complete ranking"
        );
        assert!(
            matches!(rank(), super::Cancellable::Complete(_)),
            "an unstopped lookup is complete"
        );
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#17843: default referencing_files_of_targets certified a failed single-target importer read as complete"
    )]
    #[test]
    fn cascade_attributes_default_batch_read_failure_to_imports() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
        use brokk_bifrost_core::analyzer::capabilities::{
            ImportAnalysisProvider, uncharged_imported_code_units,
        };
        use brokk_bifrost_core::analyzer::model::CodeUnit;
        use brokk_bifrost_core::hash::HashSet;
        struct Failed<'a>(&'a dyn IAnalyzer, AtomicUsize);
        impl ImportAnalysisProvider for Failed<'_> {
            fn imported_code_units_of(
                &self,
                _: &ProjectFile,
            ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>>
            {
                uncharged_imported_code_units(HashSet::default)
            }
            fn referencing_files_of(&self, file: &ProjectFile) -> HashSet<ProjectFile> {
                self.1.fetch_add(1, Ordering::SeqCst);
                self.0.record_query_incomplete(brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(format!("failed importer read: {file:?}").into()));
                HashSet::default()
            }
        }
        let temp = TempDir::new().unwrap();
        let seed = write_file(temp.path(), "test/Seed.java", "package test; class Seed {}");
        let repo = Repository::init(temp.path()).unwrap();
        let mut index = repo.index().unwrap();
        index
            .add_all(["*"], git2::IndexAddOption::DEFAULT, None)
            .unwrap();
        let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
        let sig = Signature::now("test", "test@example.com").unwrap();
        repo.commit(Some("HEAD"), &sig, &sig, "initial", &tree, &[])
            .unwrap();
        let analyzer = java_analyzer(temp.path());
        let provider = Failed(&analyzer, AtomicUsize::new(0));
        let result = super::most_relevant_project_files_cascade_with_provider(
            &analyzer,
            &[(seed, 1.0)],
            10,
            None,
            &CancellationToken::new(),
            Some(&provider),
        );
        assert!(matches!(
            result,
            super::MostRelevantProjectFilesOutcome::ImportNeighbourhoodIncomplete(_)
        ));
        assert_eq!(provider.1.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn usage_graph_and_history_incompleteness_are_both_preserved() {
        assert!(matches!(
            super::usage_graph_history_outcome(
                Vec::new(),
                true,
                super::HistoryRankingStatus::HistoryUnavailable,
            ),
            super::MostRelevantProjectFilesOutcome::UsageGraphIncompleteAndHistoryUnavailable(
                files
            ) if files.is_empty()
        ));
        assert!(matches!(
            super::usage_graph_history_outcome(
                Vec::new(),
                true,
                super::HistoryRankingStatus::Complete,
            ),
            super::MostRelevantProjectFilesOutcome::UsageGraphIncomplete(files)
                if files.is_empty()
        ));
    }

    #[test]
    fn near_tie_scores_sort_by_normalized_path_name() {
        let temp = TempDir::new().unwrap();
        let left = write_file(temp.path(), "Zed.java", "class Zed {}");
        let right = write_file(temp.path(), "Alpha.java", "class Alpha {}");

        let ordering = crate::relevance::compare_file_relevance(
            &crate::relevance::FileRelevance {
                file: left,
                score: 1.0,
            },
            &crate::relevance::FileRelevance {
                file: right,
                score: 1.0 + 5.0e-10,
            },
        );

        assert_eq!(std::cmp::Ordering::Greater, ordering);
    }

    #[test]
    fn score_bucket_order_is_transitive_for_near_tie_chain() {
        let temp = TempDir::new().unwrap();
        let alpha = write_file(temp.path(), "Alpha.java", "class Alpha {}");
        let beta = write_file(temp.path(), "Beta.java", "class Beta {}");
        let zed = write_file(temp.path(), "Zed.java", "class Zed {}");
        let mut ranked = [
            crate::relevance::FileRelevance {
                file: zed,
                score: 1.0 + 1.4e-10,
            },
            crate::relevance::FileRelevance {
                file: beta,
                score: 1.0 + 0.9e-10,
            },
            crate::relevance::FileRelevance {
                file: alpha,
                score: 1.0,
            },
        ];

        ranked.sort_by(crate::relevance::compare_file_relevance);

        let paths = ranked
            .iter()
            .map(|item| item.file.rel_path().to_string_lossy().to_string())
            .collect::<Vec<_>>();
        assert_eq!(vec!["Alpha.java", "Beta.java", "Zed.java"], paths);
    }

    fn commit_paths(repo: &Repository, message: &str, add: &[&str], remove: &[&str]) {
        let signature = Signature::now("Test User", "test@example.com").unwrap();
        brokk_bifrost_analysis::test_support::shared_git::commit_paths_with_removals(
            repo, add, remove, message, &signature,
        );
    }

    fn commit_paths_at(
        repo: &Repository,
        message: &str,
        add: &[&str],
        remove: &[&str],
        seconds: i64,
    ) {
        let signature = Signature::new(
            "Test User",
            "test@example.com",
            &git2::Time::new(seconds, 0),
        )
        .unwrap();
        brokk_bifrost_analysis::test_support::shared_git::commit_paths_with_removals(
            repo, add, remove, message, &signature,
        );
    }

    fn git_context(root: &Path) -> GitProjectContext {
        GitProjectContext::discover(root).expect("git project context")
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19212: shallow boundary was diffed against the empty tree and counted untouched files"
    )]
    fn shallow_boundary_history_changes() {
        let temp = TempDir::new().unwrap();
        let source = temp.path().join("source");
        fs::create_dir(&source).unwrap();
        write_file(&source, "a.rs", "initial\n");
        write_file(&source, "b.rs", "untouched\n");
        let repo = Repository::init(&source).unwrap();
        commit_paths(&repo, "root", &["a.rs", "b.rs"], &[]);
        write_file(&source, "a.rs", "second\n");
        commit_paths(&repo, "second", &["a.rs"], &[]);
        write_file(&source, "a.rs", "third\n");
        commit_paths(&repo, "third", &["a.rs"], &[]);
        let clone = |depth: &str, name: &str| {
            let path = temp.path().join(name);
            assert!(
                std::process::Command::new("git")
                    .args(["clone", "--no-local", "--depth", depth])
                    .arg(&source)
                    .arg(&path)
                    .status()
                    .unwrap()
                    .success()
            );
            path
        };
        let d1 = clone("1", "d1");
        let d2 = clone("2", "d2");
        let d3 = clone("3", "d3");
        let linked = temp.path().join("linked");
        assert!(
            std::process::Command::new("git")
                .arg("-C")
                .arg(&d1)
                .args(["worktree", "add", "--detach"])
                .arg(&linked)
                .status()
                .unwrap()
                .success()
        );
        let changes = |path: &Path| {
            let ctx = git_context(path);
            let uncached = ctx.recent_commit_changes_uncached(10).unwrap();
            let cached = ctx
                .recent_commit_changes(10, &CancellationToken::default())
                .unwrap()
                .unwrap();
            assert_eq!(cached, uncached);
            cached
        };
        let one = changes(&d1);
        assert_eq!(one.len(), 1);
        assert!(one[0].paths.is_empty(), "depth 1: {one:?}");
        assert_eq!(changes_status(&one), HistoryRankingStatus::HistoryPartial);
        assert_eq!(
            git_context(&d1).cached_recent_commit_changes(10).unwrap(),
            Some(one.clone())
        );
        let two = changes(&d2);
        assert_eq!(two.len(), 2);
        assert_eq!(two[0].paths, vec![Path::new("a.rs").to_path_buf()]);
        assert!(two[1].paths.is_empty(), "depth 2: {two:?}");
        let three = changes(&d3);
        assert_eq!(three.len(), 3);
        assert!(!three[2].boundary);
        assert_eq!(three[2].paths.len(), 2);
        assert_eq!(changes_status(&three), HistoryRankingStatus::Complete);
        let linked_changes = changes(&linked);
        assert_eq!(linked_changes, one);
        let full = changes(&source);
        assert_eq!(full.len(), 3);
        assert_eq!(full[2].paths.len(), 2);
        assert!(full[2].paths.contains(&Path::new("a.rs").to_path_buf()));
        assert!(full[2].paths.contains(&Path::new("b.rs").to_path_buf()));

        // Making an already partial clone shallower invalidates the cached window.
        let partial_head = Repository::open(&d2)
            .unwrap()
            .head()
            .unwrap()
            .target()
            .unwrap();
        assert!(
            std::process::Command::new("git")
                .arg("-C")
                .arg(&d2)
                .args(["fetch", "--depth", "1"])
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(
            partial_head,
            Repository::open(&d2)
                .unwrap()
                .head()
                .unwrap()
                .target()
                .unwrap()
        );
        assert!(
            git_context(&d2)
                .cached_recent_commit_changes(10)
                .unwrap()
                .is_none()
        );
        let shallower = changes(&d2);
        assert_eq!(shallower.len(), 1);
        assert_eq!(
            changes_status(&shallower),
            HistoryRankingStatus::HistoryPartial
        );

        // A shallow boundary on an unrelated branch must not hide this root.
        let tree = repo.head().unwrap().peel_to_tree().unwrap();
        let sig = Signature::now("Test User", "test@example.com").unwrap();
        let unrelated = repo
            .commit(None, &sig, &sig, "unrelated", &tree, &[])
            .unwrap();
        fs::write(repo.commondir().join("shallow"), format!("{unrelated}\n")).unwrap();
        let still_full = changes(&source);
        assert_eq!(still_full[2].paths.len(), 2);
        assert!(!still_full[2].boundary);

        fs::remove_file(repo.commondir().join("shallow")).unwrap();

        // Warming a partial window must not hide history fetched under the same HEAD.
        let before = Repository::open(&d1)
            .unwrap()
            .head()
            .unwrap()
            .target()
            .unwrap();
        assert!(
            std::process::Command::new("git")
                .arg("-C")
                .arg(&d1)
                .args(["fetch", "--unshallow"])
                .status()
                .unwrap()
                .success()
        );
        let after = Repository::open(&d1)
            .unwrap()
            .head()
            .unwrap()
            .target()
            .unwrap();
        assert_eq!(before, after);
        assert!(
            git_context(&d1)
                .cached_recent_commit_changes(10)
                .unwrap()
                .is_none()
        );
        let deepened = changes(&d1);
        assert_eq!(deepened.len(), 3);
        assert_eq!(deepened[0].paths, vec![Path::new("a.rs").to_path_buf()]);
        assert_eq!(changes_status(&deepened), HistoryRankingStatus::Complete);

        // A parent object can exist locally while Git treats its child as a root.
        let uncollected = temp.path().join("uncollected");
        assert!(
            std::process::Command::new("git")
                .args(["clone", "--no-local"])
                .arg(&source)
                .arg(&uncollected)
                .status()
                .unwrap()
                .success()
        );
        let previously_full = changes(&uncollected);
        assert_eq!(
            changes_status(&previously_full),
            HistoryRankingStatus::Complete
        );
        let uncollected_repo = Repository::open(&uncollected).unwrap();
        let head = uncollected_repo.head().unwrap().peel_to_commit().unwrap();
        assert!(
            uncollected_repo
                .find_commit(head.parent_id(0).unwrap())
                .is_ok()
        );
        fs::write(
            uncollected_repo.commondir().join("shallow"),
            format!("{}\n", head.id()),
        )
        .unwrap();
        assert!(
            git_context(&uncollected)
                .cached_recent_commit_changes(10)
                .unwrap()
                .is_none()
        );
        let truncated = changes(&uncollected);
        assert_eq!(truncated.len(), 1);
        assert!(truncated[0].boundary && truncated[0].paths.is_empty());
        assert_eq!(
            changes_status(&truncated),
            HistoryRankingStatus::HistoryPartial
        );

        // A zero-file commit with a visible parent is not a boundary.
        assert!(
            std::process::Command::new("git")
                .arg("-C")
                .arg(&source)
                .args([
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.com",
                    "-c",
                    "commit.gpgSign=false",
                    "commit",
                    "--allow-empty",
                    "-m",
                    "empty"
                ])
                .status()
                .unwrap()
                .success()
        );
        let empty = changes(&source);
        assert!(empty[0].paths.is_empty() && !empty[0].boundary);
        assert_eq!(changes_status(&empty), HistoryRankingStatus::Complete);
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19212: genuine shallow roots must retain git path and submodule semantics"
    )]
    fn shallow_root_paths_include_gitlinks_and_unquoted_names() {
        let temp = TempDir::new().unwrap();
        let module = temp.path().join("module");
        let source = temp.path().join("source");
        fs::create_dir(&module).unwrap();
        fs::create_dir(&source).unwrap();
        write_file(&module, "inner", "content");
        let module_repo = Repository::init(&module).unwrap();
        commit_paths(&module_repo, "module", &["inner"], &[]);
        let module_head = module_repo.head().unwrap().target().unwrap();
        let repo = Repository::init(&source).unwrap();
        write_file(&source, "\nquoted name", "content");
        assert!(
            std::process::Command::new("git")
                .arg("-C")
                .arg(&source)
                .args(["update-index", "--add", "--cacheinfo"])
                .arg(format!("160000,{module_head},submodule"))
                .status()
                .unwrap()
                .success()
        );
        commit_paths(&repo, "root", &["\nquoted name"], &[]);
        let clone = temp.path().join("clone");
        assert!(
            std::process::Command::new("git")
                .args(["clone", "--no-local", "--depth", "1"])
                .arg(&source)
                .arg(&clone)
                .status()
                .unwrap()
                .success()
        );
        let context = git_context(&clone);
        let uncached = context.recent_commit_changes_uncached(10).unwrap();
        let cached = context
            .recent_commit_changes(10, &CancellationToken::default())
            .unwrap()
            .unwrap();
        assert_eq!(cached, uncached);
        assert_eq!(cached.len(), 1);
        assert_eq!(changes_status(&cached), HistoryRankingStatus::Complete);
        assert_eq!(cached[0].paths.len(), 2);
        assert!(
            cached[0]
                .paths
                .contains(&Path::new("\nquoted name").to_path_buf())
        );
        assert!(
            cached[0]
                .paths
                .contains(&Path::new("submodule").to_path_buf())
        );
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "488bdf93ae04: git history removed a leading newline from a pathname"
    )]
    fn git_history_preserves_leading_newline_in_pathname() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        write_file(root, "Seed.java", "class Seed {}");
        write_file(root, "\nPeer.java", "class Peer {}");
        let repo = Repository::init(root).unwrap();
        commit_paths(&repo, "seed and peer", &["Seed.java", "\nPeer.java"], &[]);

        write_file(root, "Seed.java", "class Seed { int value = 1; }");
        write_file(root, "\nPeer.java", "class Peer { int value = 1; }");
        commit_paths(&repo, "second cochange", &["Seed.java", "\nPeer.java"], &[]);

        let analyzer = java_analyzer(root);
        let peer = ProjectFile::new(root.to_path_buf(), "\nPeer.java");
        let (ranked, status) = crate::relevance::most_relevant_project_files_history_only(
            &analyzer,
            &[(ProjectFile::new(root.to_path_buf(), "Seed.java"), 1.0)],
            5,
            None,
            &CancellationToken::default(),
        );
        assert_eq!(status, crate::relevance::HistoryRankingStatus::Complete);
        assert!(
            ranked.contains(&peer),
            "history ranking lost {peer:?}: {ranked:?}"
        );
    }

    #[test]
    fn git_history_ranks_cochange_inside_nested_project() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        let project_root = root.join("app");
        write_file(root, "app/Seed.java", "class Seed {}");
        write_file(root, "app/Peer.java", "class Peer {}");
        let repo = Repository::init(root).unwrap();
        commit_paths(&repo, "initial", &["app/Seed.java", "app/Peer.java"], &[]);
        write_file(root, "app/Seed.java", "class Seed { int value = 1; }");
        write_file(root, "app/Peer.java", "class Peer { int value = 1; }");
        commit_paths(
            &repo,
            "second cochange",
            &["app/Seed.java", "app/Peer.java"],
            &[],
        );

        let analyzer = java_analyzer(&project_root);
        let peer = ProjectFile::new(project_root.clone(), "Peer.java");
        let (ranked, status) = crate::relevance::most_relevant_project_files_history_only(
            &analyzer,
            &[(ProjectFile::new(project_root, "Seed.java"), 1.0)],
            5,
            None,
            &CancellationToken::default(),
        );
        assert_eq!(status, crate::relevance::HistoryRankingStatus::Complete);
        assert!(
            ranked.contains(&peer),
            "history ranking lost {peer:?}: {ranked:?}"
        );
    }

    fn file_by_name<'a>(result: &'a [FileRelevance], file_name: &str) -> Option<&'a FileRelevance> {
        result.iter().find(|entry| {
            entry
                .file
                .rel_path()
                .file_name()
                .and_then(|value| value.to_str())
                == Some(file_name)
        })
    }

    #[test]
    fn import_ranking_cancellation_after_structured_lookup_publishes_no_prefix_and_retries() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        let seed = write_file(
            root,
            "test/Seed.java",
            "package test; import test.Target; public class Seed { Target target; }",
        );
        let target = write_file(
            root,
            "test/Target.java",
            "package test; public class Target {}",
        );
        let analyzer = java_analyzer(root);
        let seed_weights = hash_map([(seed, 1.0)]);
        // Entry, seed, graph-frontier, and provider-boundary checks reach the
        // structured imported-code-unit lookup before cancellation wins.
        let cancellation =
            brokk_bifrost_core::cancellation::CancellationToken::cancel_after_checks_for_test(8);

        let cancelled = crate::relevance::related_files_by_imports_with_cancellation(
            &analyzer,
            &seed_weights,
            10,
            false,
            &cancellation,
        );

        assert!(matches!(
            cancelled,
            crate::relevance::Cancellable::Cancelled
        ));
        let retry = related_files_by_imports(&analyzer, &seed_weights, 10, false);
        assert!(retry.iter().any(|candidate| candidate.file == target));
    }

    #[test]
    fn page_rank_handles_circular_imports() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        let a = write_file(
            root,
            "test/A.java",
            "package test; import test.B; public class A {}",
        );
        let b = write_file(
            root,
            "test/B.java",
            "package test; import test.C; public class B {}",
        );
        let c = write_file(
            root,
            "test/C.java",
            "package test; import test.A; public class C {}",
        );

        let analyzer = java_analyzer(root);
        let results = related_files_by_imports(&analyzer, &hash_map([(a.clone(), 1.0)]), 10, false);
        let result_files = results
            .iter()
            .map(|entry| entry.file.clone())
            .collect::<Vec<_>>();

        assert!(!result_files.contains(&a));
        assert!(result_files.contains(&b));
        assert!(result_files.contains(&c));
        assert!(
            results
                .iter()
                .all(|entry| entry.score > 0.0 && entry.score < 1.0)
        );
    }

    #[test]
    fn weighted_page_rank_supports_uniform_global_centrality() {
        let scores = weighted_page_rank(&[vec![(1, 1.0)], Vec::new()], &[]);

        assert_eq!(scores.len(), 2);
        assert!((scores.iter().sum::<f64>() - 1.0).abs() < 1.0e-6);
        assert!(scores[1] > scores[0], "scores: {scores:?}");
    }

    #[test]
    fn issue_1304_weighted_page_rank_stops_on_cancellation() {
        let cancellation =
            brokk_bifrost_core::cancellation::CancellationToken::cancel_after_checks_for_test(2);

        let scores = crate::relevance::weighted_page_rank_with_cancellation(
            &[vec![(1, 1.0)], vec![(0, 1.0)]],
            &[1.0, 0.0],
            &cancellation,
        );

        assert!(scores.is_none());
    }

    #[brokk_bifrost_test_macros::hardwon(
        "d57e0ee72ded: Cancels a real analyzer-backed usage-graph query and verifies callers receive the typed Cancelled outcome"
    )]
    #[test]
    fn issue_1304_cancelled_usage_graph_is_a_typed_outcome() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        let seed = write_file(
            root,
            "test/Seed.java",
            "package test; public class Seed { void run() { Target.work(); } }",
        );
        write_file(
            root,
            "test/Target.java",
            "package test; public class Target { static void work() {} }",
        );
        let analyzer = java_analyzer(root);
        let cancellation =
            brokk_bifrost_core::cancellation::CancellationToken::cancel_after_checks_for_test(3);

        let scope = AnalyzerQueryScope::new(&analyzer);
        let token = scope.token();
        let outcome =
            crate::relevance::most_relevant_project_files_with_ranking_mode_and_cancellation(
                &analyzer,
                token,
                &[(seed, 1.0)],
                1,
                Some(DEFAULT_RECENCY_HALF_LIFE),
                crate::relevance::MostRelevantFilesRankingMode::UsageGraph,
                &cancellation,
            );

        assert!(matches!(
            outcome,
            crate::relevance::MostRelevantProjectFilesOutcome::Cancelled
        ));
    }

    #[brokk_bifrost_test_macros::hardwon(
        "d57e0ee72ded: Compares selected Rust-ecosystem graph construction with all-language construction to prove pruning preserves exact ranking output"
    )]
    #[test]
    fn issue_1304_seed_ecosystem_pruning_preserves_exact_ranking() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        let rust_seed = write_file(
            root,
            "src/caller.rs",
            "use crate::target::target;\npub fn seed() { target(); }\n",
        );
        // Native Rust resolution places a file through its Cargo target, so a
        // manifest-less tree has no crate root to place these modules in and
        // the selected workspace context is honestly unavailable. The fixture
        // is about seed ecosystem pruning, not about manifest discovery.
        write_file(
            root,
            "Cargo.toml",
            "[package]\nname = \"pruning\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\npath = \"src/lib.rs\"\n",
        );
        write_file(root, "src/lib.rs", "pub mod caller;\npub mod target;\n");
        let rust_target = write_file(
            root,
            "src/target.rs",
            "pub fn target() { leaf(); }\npub fn leaf() {}\n",
        );
        write_file(
            root,
            "py_source.py",
            "from py_target import target\n\ndef source():\n    target()\n",
        );
        write_file(root, "py_target.py", "def target():\n    pass\n");

        // This direct API test prepares lazy Python resolution explicitly;
        // production enters through most_relevant_files_with_cancellation, which ensures it.
        let project = TestProject::from_root_with_inferred_languages(root).unwrap();
        let workspace =
            brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer::build_ephemeral_footgun(
                Arc::new(project),
                brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
            )
            .unwrap();
        crate::engine_tests::prepare_python_resolution(&workspace);
        crate::engine_tests::prepare_rust_resolution(&workspace);
        let analyzer = workspace.analyzer();
        let seed_weights = hash_map([(rust_seed.clone(), 1.0)]);

        let selected_graph = match crate::relevance::build_usage_ranking_graph_with_cancellation(
            analyzer,
            &seed_weights,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        ) {
            crate::relevance::Cancellable::Complete(graph) => graph,
            crate::relevance::Cancellable::Incomplete(graph) => graph,
            crate::relevance::Cancellable::Cancelled => panic!("uncancelled selected graph build"),
        };
        let warm_graph = match crate::relevance::build_usage_ranking_graph_with_cancellation(
            analyzer,
            &seed_weights,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        ) {
            crate::relevance::Cancellable::Complete(graph) => graph,
            crate::relevance::Cancellable::Incomplete(graph) => graph,
            crate::relevance::Cancellable::Cancelled => {
                panic!("uncancelled warm graph acquisition")
            }
        };
        assert!(Arc::ptr_eq(&selected_graph, &warm_graph));
        let all_graph = crate::relevance::build_usage_ranking_graph(analyzer);

        assert_eq!(
            vec![brokk_bifrost_analysis::analyzer::usages::workspace_graph::UsageEcosystem::Rust],
            selected_graph.resolved_ecosystems
        );
        assert!(all_graph.resolved_ecosystems.contains(
            &brokk_bifrost_analysis::analyzer::usages::workspace_graph::UsageEcosystem::Python
        ));
        let selected = crate::relevance::related_files_by_usage_graph(
            &selected_graph,
            &seed_weights,
            10,
            UsageReferenceWeights::CALIBRATED,
        );
        let all = crate::relevance::related_files_by_usage_graph(
            &all_graph,
            &seed_weights,
            10,
            UsageReferenceWeights::CALIBRATED,
        );

        assert_eq!(all, selected);
        assert!(
            selected
                .iter()
                .any(|candidate| candidate.file == rust_target)
        );
    }

    #[test]
    fn weighted_page_rank_returns_dangling_mass_to_personalized_seeds() {
        let scores = weighted_page_rank(&[vec![(1, 1.0)], Vec::new()], &[2.0, 0.0]);

        assert!(scores[0] > 0.0 && scores[1] > 0.0, "scores: {scores:?}");
        assert!((scores.iter().sum::<f64>() - 1.0).abs() < 1.0e-6);
    }

    #[test]
    fn weighted_page_rank_converges_deterministically_on_a_cycle() {
        let outgoing = [vec![(1, 1.0)], vec![(2, 1.0)], vec![(0, 1.0)]];
        let first = weighted_page_rank(&outgoing, &[3.0, 1.0, 0.0]);
        let second = weighted_page_rank(&outgoing, &[3.0, 1.0, 0.0]);

        assert_eq!(first, second);
        assert!((first.iter().sum::<f64>() - 1.0).abs() < 1.0e-6);
        assert!(first.iter().all(|score| score.is_finite() && *score > 0.0));
    }

    /// Build a repository whose `Seed.java` and `Target.java` co-change, so the
    /// git leg has a co-change edge to find (or to be seen not looking for).
    fn cochanging_seed_and_target_repo(root: &Path) -> Repository {
        write_file(root, "Seed.java", "public class Seed { }");
        write_file(root, "Target.java", "public class Target { }");
        let repo = Repository::init(root).unwrap();
        commit_paths(&repo, "initial seed", &["Seed.java"], &[]);
        commit_paths(&repo, "add target", &["Target.java"], &[]);
        fs::write(
            root.join("Seed.java"),
            "public class Seed { int use() { return 1; } }",
        )
        .unwrap();
        fs::write(
            root.join("Target.java"),
            "public class Target { int value() { return 1; } }",
        )
        .unwrap();
        commit_paths(&repo, "cochange", &["Seed.java", "Target.java"], &[]);
        repo
    }

    /// A partial clone must not start a history fill for a request that carries a
    /// budget: the walk would make Git refetch absent objects from the promisor
    /// remote one round trip at a time (1.2s versus 8m18s on the corpus in
    /// issue #1373). The truthful answer is that history is unavailable.
    #[brokk_bifrost_test_macros::hardwon(
        "#1373: Marks a network promisor repository and verifies bounded history ranking reports unavailable without scanning or fetching commits"
    )]
    #[test]
    fn issue_1373_partial_clone_reports_history_unavailable_without_filling() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        let repo = cochanging_seed_and_target_repo(root);
        // The marker `git clone --filter=blob:none` writes for its promisor remote.
        repo.remote("origin", "https://example.invalid/repo.git")
            .unwrap();
        repo.config()
            .unwrap()
            .set_bool("remote.origin.promisor", true)
            .unwrap();

        clear_repo_commit_change_cache_for_root(root);
        let analyzer = java_analyzer(root);
        let seed = ProjectFile::new(root.to_path_buf(), "Seed.java");
        let (candidates, status) = related_files_by_git(
            &analyzer,
            &hash_map([(seed, 1.0)]),
            10,
            Some(DEFAULT_RECENCY_HALF_LIFE),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .unwrap();

        assert_eq!(
            crate::relevance::HistoryRankingStatus::HistoryUnavailable,
            status
        );
        assert!(candidates.is_empty(), "{candidates:?}");
        // Nothing was fetched or scanned: the cold cache was reported, not filled.
        let cache = repo_commit_change_cache(root);
        assert_eq!(0, cache.fill_commits_scanned.load(Ordering::Relaxed));
        assert_eq!(0, cache.recent_oid_fills.load(Ordering::Relaxed));
    }

    /// A promisor remote that is a local path keeps the history walk: lazy
    /// fetches from it are filesystem reads, not the unbounded network work
    /// the #1373 guard exists for. This is exactly the clone the benchmark
    /// harness produces when it blobless-clones a local fixture repository.
    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[brokk_bifrost_test_macros::hardwon(
        "8bc6970d53cf: Verifies a local-path promisor clone may fill history and still ranks a co-changed file, unlike network remotes"
    )]
    #[test]
    fn local_promisor_partial_clone_still_ranks_by_commit_history() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        let repo = cochanging_seed_and_target_repo(root);
        repo.remote("origin", &root.display().to_string()).unwrap();
        repo.config()
            .unwrap()
            .set_bool("remote.origin.promisor", true)
            .unwrap();

        clear_repo_commit_change_cache_for_root(root);
        let analyzer = java_analyzer(root);
        let seed = ProjectFile::new(root.to_path_buf(), "Seed.java");
        let (candidates, status) = related_files_by_git(
            &analyzer,
            &hash_map([(seed, 1.0)]),
            10,
            Some(DEFAULT_RECENCY_HALF_LIFE),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .unwrap();

        assert_eq!(crate::relevance::HistoryRankingStatus::Complete, status);
        assert!(
            file_by_name(&candidates, "Target.java").is_some(),
            "{candidates:?}"
        );
    }

    /// The partial-clone rule keys off the clone, so an ordinary repository keeps
    /// filling its history and ranking at full quality.
    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[brokk_bifrost_test_macros::hardwon(
        "#1373: Confirms the partial-clone guard leaves ordinary repositories able to fill history and return their co-change candidate"
    )]
    #[test]
    fn issue_1373_ordinary_clone_still_ranks_by_commit_history() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        cochanging_seed_and_target_repo(root);

        clear_repo_commit_change_cache_for_root(root);
        let analyzer = java_analyzer(root);
        let seed = ProjectFile::new(root.to_path_buf(), "Seed.java");
        let (candidates, status) = related_files_by_git(
            &analyzer,
            &hash_map([(seed, 1.0)]),
            10,
            Some(DEFAULT_RECENCY_HALF_LIFE),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .unwrap();

        assert_eq!(crate::relevance::HistoryRankingStatus::Complete, status);
        assert!(
            file_by_name(&candidates, "Target.java").is_some(),
            "{candidates:?}"
        );
    }

    /// The history leg is cancellable end to end. Before issue #1373 the walk ran
    /// inside a blocking `Command::output`, so a request-wide deadline could not
    /// stop it and the tool blew its budget instead of reporting the interruption.
    #[brokk_bifrost_test_macros::hardwon(
        "#1373: Pre-cancels a Git ranking request and checks history traversal returns Cancelled with no candidate prefix"
    )]
    #[test]
    fn issue_1373_cancelled_request_stops_the_history_walk() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        cochanging_seed_and_target_repo(root);

        clear_repo_commit_change_cache_for_root(root);
        let analyzer = java_analyzer(root);
        let seed = ProjectFile::new(root.to_path_buf(), "Seed.java");
        let cancelled = brokk_bifrost_core::cancellation::CancellationToken::default();
        cancelled.cancel();
        let (candidates, status) = related_files_by_git(
            &analyzer,
            &hash_map([(seed, 1.0)]),
            10,
            Some(DEFAULT_RECENCY_HALF_LIFE),
            &cancelled,
        )
        .unwrap();

        assert_eq!(crate::relevance::HistoryRankingStatus::Cancelled, status);
        assert!(candidates.is_empty(), "{candidates:?}");
    }

    /// One background history warm per repository root. A burst of cold-cache requests would
    /// otherwise launch one history walk each, all filling the same HEAD-keyed entry
    /// (issue #2327). The fake filler below stands in for that walk so the dedup is observed
    /// without any Git process, and the barrier keeps the second schedule inside the first
    /// warm's lifetime instead of racing it.
    #[brokk_bifrost_test_macros::hardwon(
        "#2327: Uses a barrier-controlled concurrent warm to prove a second scheduler is dropped for the same repository until the first releases its claim"
    )]
    #[test]
    fn issue_2327_a_second_history_warm_is_dropped_while_one_is_in_flight() {
        let cache = Arc::new(RepoCommitChangeCache::new(8));
        let repo_root = Path::new("/bifrost-history-warm-test-root").to_path_buf();
        let runs = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Barrier::new(2));

        let warm = {
            let cache = Arc::clone(&cache);
            let repo_root = repo_root.clone();
            let runs = Arc::clone(&runs);
            let gate = Arc::clone(&gate);
            std::thread::spawn(move || {
                let claim = cache
                    .claim_history_warm(repo_root)
                    .expect("the first schedule claims the warm");
                runs.fetch_add(1, Ordering::Relaxed);
                gate.wait();
                gate.wait();
                drop(claim);
            })
        };

        gate.wait();
        assert!(cache.history_warm_in_flight());
        assert!(
            cache.claim_history_warm(repo_root.clone()).is_none(),
            "a schedule arriving during a warm must be dropped, not run a second walk"
        );
        assert_eq!(1, runs.load(Ordering::Relaxed));

        gate.wait();
        warm.join().expect("the fake warm thread");
        assert!(!cache.history_warm_in_flight());
        // A later cold hit -- HEAD moved, or the walk failed -- warms again.
        assert!(cache.claim_history_warm(repo_root).is_some());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19212: eviction during a background history warm detached the fill from later requests"
    )]
    fn history_warm_cache_remains_available_through_eviction() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        cochanging_seed_and_target_repo(root);
        let context = git_context(root);
        let cache = repo_commit_change_cache(&context.repo_root);
        let claim = cache.claim_history_warm(context.repo_root.clone()).unwrap();
        // Force the bounded outer cache to evict the entry during the walk.
        clear_repo_commit_change_cache_for_root(&context.repo_root);
        assert!(Arc::ptr_eq(
            &cache,
            &repo_commit_change_cache(&context.repo_root)
        ));
        context.fill_history_cache(claim);
        assert!(Arc::ptr_eq(
            &cache,
            &repo_commit_change_cache(&context.repo_root)
        ));
        assert!(
            context
                .cached_recent_commit_changes(crate::relevance::COMMITS_TO_PROCESS)
                .unwrap()
                .is_some()
        );
    }

    /// A cancellable ranking on a cold cache tells the truth now and fixes itself for later:
    /// the request reports `HistoryUnavailable` without starting a Git subprocess, and the
    /// fill it could not afford runs on its own thread, so the next identical request ranks
    /// with the history tier (issue #2327).
    #[brokk_bifrost_test_macros::hardwon(
        "#2327: Verifies a cold cancellable request reports warming promptly, warms history asynchronously, and ranks on retry"
    )]
    #[test]
    fn issue_2327_a_cold_cancellable_ranking_warms_history_in_the_background() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        cochanging_seed_and_target_repo(root);
        let repo_root = root.canonicalize().unwrap();
        clear_repo_root_cache_for_project(root);
        clear_repo_commit_change_cache_for_root(&repo_root);

        let analyzer = java_analyzer(root);
        let candidates = [
            ProjectFile::new(root.to_path_buf(), "Seed.java"),
            ProjectFile::new(root.to_path_buf(), "Target.java"),
        ];
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();

        let (ranked, status) = crate::relevance::most_important_project_files_with_cancellation(
            &analyzer,
            &candidates,
            candidates.len(),
            Some(&cancellation),
        );
        assert_eq!(
            crate::relevance::HistoryRankingStatus::HistoryWarming,
            status
        );
        assert!(ranked.is_empty(), "{ranked:?}");

        // The claim is taken on this thread before the warm thread starts, so the wait cannot
        // miss a warm that is still being scheduled.
        let cache = repo_commit_change_cache(&repo_root);
        cache.wait_for_history_warm();
        assert!(
            git_context(root)
                .cached_recent_commit_changes(crate::relevance::COMMITS_TO_PROCESS)
                .unwrap()
                .is_some(),
            "the background warm must leave the cache readable by the warm-only path"
        );

        let (ranked, status) = crate::relevance::most_important_project_files_with_cancellation(
            &analyzer,
            &candidates,
            candidates.len(),
            Some(&cancellation),
        );
        assert_eq!(crate::relevance::HistoryRankingStatus::Complete, status);
        assert!(!ranked.is_empty(), "{ranked:?}");
    }

    #[test]
    fn issue_2327_failed_history_warm_reports_unavailable() {
        use crate::relevance::HistoryRankingStatus;
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        let repo = cochanging_seed_and_target_repo(root);
        let parent = repo
            .head()
            .unwrap()
            .peel_to_commit()
            .unwrap()
            .parent_id(0)
            .unwrap()
            .to_string();
        let object = root
            .join(".git/objects")
            .join(&parent[..2])
            .join(&parent[2..]);
        let saved = fs::read(&object).unwrap();
        fs::remove_file(&object).unwrap();
        drop(repo);
        let analyzer = java_analyzer(root);
        let candidates = [ProjectFile::new(root.to_path_buf(), "Seed.java")];
        let cancellation = CancellationToken::default();
        let rank = || {
            crate::relevance::most_important_project_files_with_cancellation(
                &analyzer,
                &candidates,
                1,
                Some(&cancellation),
            )
            .1
        };
        assert_eq!(rank(), HistoryRankingStatus::HistoryWarming);
        let cache = repo_commit_change_cache(&root.canonicalize().unwrap());
        cache.wait_for_history_warm();
        assert_eq!(rank(), HistoryRankingStatus::HistoryUnavailable);
        cache.wait_for_history_warm();
        fs::write(&object, saved).unwrap();
        assert_eq!(rank(), HistoryRankingStatus::HistoryUnavailable);
        cache.wait_for_history_warm();
        assert_eq!(rank(), HistoryRankingStatus::Complete);
    }

    /// The startup warm fills a cold cache from its own thread, which is what a session that
    /// only calls cancellable navigation tools depends on (issue #2327).
    #[brokk_bifrost_test_macros::hardwon(
        "#2327: Runs the startup warm thread against a cold Git repo and checks cached history is readable after join"
    )]
    #[test]
    fn issue_2327_the_startup_history_warm_fills_a_cold_cache() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        cochanging_seed_and_target_repo(root);
        let repo_root = root.canonicalize().unwrap();
        clear_repo_root_cache_for_project(root);
        clear_repo_commit_change_cache_for_root(&repo_root);

        crate::relevance::spawn_commit_history_warm(root.to_path_buf())
            .expect("spawn the startup commit-history warm")
            .join()
            .expect("the startup commit-history warm thread");

        assert!(
            git_context(root)
                .cached_recent_commit_changes(crate::relevance::COMMITS_TO_PROCESS)
                .unwrap()
                .is_some()
        );
        assert!(!repo_commit_change_cache(&repo_root).history_warm_in_flight());
    }

    /// The partial-clone guard of issue #1373 covers the background warm too: filling a
    /// network promisor clone's history is unbounded network work whoever waits for it, so a
    /// cold hit on such a repository must schedule nothing at all.
    #[brokk_bifrost_test_macros::hardwon(
        "#2327: Checks the network-promisor guard also suppresses background warm scheduling and all associated history fills"
    )]
    #[test]
    fn issue_2327_a_network_partial_clone_never_schedules_a_background_warm() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        let repo = cochanging_seed_and_target_repo(root);
        // The marker `git clone --filter=blob:none` writes for its promisor remote.
        repo.remote("origin", "https://example.invalid/repo.git")
            .unwrap();
        repo.config()
            .unwrap()
            .set_bool("remote.origin.promisor", true)
            .unwrap();
        let repo_root = root.canonicalize().unwrap();
        clear_repo_root_cache_for_project(root);
        clear_repo_commit_change_cache_for_root(&repo_root);

        let analyzer = java_analyzer(root);
        let candidates = [ProjectFile::new(root.to_path_buf(), "Seed.java")];
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
        let (ranked, status) = crate::relevance::most_important_project_files_with_cancellation(
            &analyzer,
            &candidates,
            candidates.len(),
            Some(&cancellation),
        );

        assert_eq!(
            crate::relevance::HistoryRankingStatus::HistoryUnavailable,
            status
        );
        assert!(ranked.is_empty(), "{ranked:?}");
        let cache = repo_commit_change_cache(&repo_root);
        assert!(
            !cache.history_warm_in_flight(),
            "a network partial clone must not be warmed in the background"
        );
        assert_eq!(0, cache.recent_oid_fills.load(Ordering::Relaxed));
        assert_eq!(0, cache.fill_commits_scanned.load(Ordering::Relaxed));
    }

    #[test]
    fn cached_commit_window_matches_uncached_history_with_renames_and_merge_commit() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        write_file(root, "Seed.java", "public class Seed { }");
        fs::create_dir_all(root.join("legacy")).unwrap();
        write_file(
            root,
            "legacy/RenameTarget.java",
            "public class RenameTarget { }",
        );
        write_file(root, "MergeTarget.java", "public class MergeTarget { }");

        let repo = Repository::init(root).unwrap();
        commit_paths(
            &repo,
            "initial",
            &["Seed.java", "legacy/RenameTarget.java", "MergeTarget.java"],
            &[],
        );

        std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["checkout", "-b", "feature"])
            .status()
            .unwrap()
            .success()
            .then_some(())
            .expect("create feature branch");
        fs::write(
            root.join("MergeTarget.java"),
            "public class MergeTarget { int feature() { return 1; } }",
        )
        .unwrap();
        commit_paths(&repo, "feature change", &["MergeTarget.java"], &[]);

        std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["checkout", "-"])
            .status()
            .unwrap()
            .success()
            .then_some(())
            .expect("checkout original branch");
        fs::write(
            root.join("Seed.java"),
            "public class Seed { int main() { return 1; } }",
        )
        .unwrap();
        fs::write(
            root.join("legacy/RenameTarget.java"),
            "public class RenameTarget { int main() { return 1; } }",
        )
        .unwrap();
        commit_paths(
            &repo,
            "main cochange before rename",
            &["Seed.java", "legacy/RenameTarget.java"],
            &[],
        );

        fs::create_dir_all(root.join("modern")).unwrap();
        fs::rename(
            root.join("legacy/RenameTarget.java"),
            root.join("modern/RenameTarget.java"),
        )
        .unwrap();
        commit_paths(
            &repo,
            "rename",
            &["modern/RenameTarget.java"],
            &["legacy/RenameTarget.java"],
        );

        std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args([
                "-c",
                "user.name=Test User",
                "-c",
                "user.email=test@example.com",
                "-c",
                "commit.gpgSign=false",
                "merge",
                "--no-ff",
                "feature",
                "-m",
                "merge feature",
            ])
            .status()
            .unwrap()
            .success()
            .then_some(())
            .expect("merge feature branch");

        let context = git_context(root);
        let uncached = context.recent_commit_changes_uncached(10).unwrap();
        let cache = Arc::new(RepoCommitChangeCache::new(64));
        let cached = context
            .recent_commit_changes_with_cache(
                10,
                &cache,
                &brokk_bifrost_core::cancellation::CancellationToken::default(),
            )
            .unwrap()
            .expect("an uncancelled token cannot interrupt the history walk");

        assert_eq!(uncached, cached);
        assert!(cached.iter().any(|change| {
            change.renames.iter().any(|(old_path, new_path)| {
                old_path == Path::new("legacy/RenameTarget.java")
                    && new_path == Path::new("modern/RenameTarget.java")
            })
        }));
        assert!(cached.iter().any(|change| {
            change
                .paths
                .iter()
                .any(|path| path == Path::new("MergeTarget.java"))
        }));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19212: shallow boundary distorted IDF and depth-one scoring"
    )]
    fn boundary_is_excluded_from_idf_and_depth_one_is_finite() {
        let temp = TempDir::new().unwrap();
        let source = temp.path().join("source");
        fs::create_dir(&source).unwrap();
        let root = source.as_path();
        write_file(root, "Seed.java", "class Seed {} ");
        write_file(root, "Peer.java", "class Peer {} ");
        let repo = Repository::init(root).unwrap();
        commit_paths(&repo, "root", &["Seed.java", "Peer.java"], &[]);
        for n in 0..3 {
            write_file(root, "Seed.java", &format!("class Seed {{ int n = {n}; }}"));
            write_file(root, "Peer.java", &format!("class Peer {{ int n = {n}; }}"));
            commit_paths(&repo, "change", &["Seed.java", "Peer.java"], &[]);
        }
        let clone = |depth: &str| {
            let path = temp.path().join(format!("clone-{depth}"));
            assert!(
                std::process::Command::new("git")
                    .args(["clone", "--no-local", "--depth", depth])
                    .arg(root)
                    .arg(&path)
                    .status()
                    .unwrap()
                    .success()
            );
            path
        };
        let shallow = clone("3");
        let project = TestProject::from_root_with_inferred_languages(&shallow).unwrap();
        let ctx = git_context(&shallow);
        let changes = ctx.recent_commit_changes_uncached(10).unwrap();
        assert_eq!(
            changes_status(&changes),
            HistoryRankingStatus::HistoryPartial
        );
        assert_eq!(changes.len(), 3);
        assert!(changes.last().unwrap().boundary);
        let files = canonical_commit_files(
            &ctx,
            &project,
            changes.clone(),
            &CancellationToken::default(),
        )
        .unwrap();
        assert_eq!(files.len(), 2);
        let seed = ProjectFile::new(shallow.clone(), "Seed.java");
        let weights = hash_map([(seed, 1.0)]);
        let (scores, _) = score_git_co_change(
            &files,
            &weights,
            10,
            HistoryRankingStatus::HistoryPartial,
            None,
            &CancellationToken::default(),
        );
        assert_eq!(scores.len(), 1);
        assert!((scores[0].score - (2.0_f64.ln() / 2.0)).abs() < 1e-9);
        let depth_one = clone("1");
        let ctx = git_context(&depth_one);
        let project = TestProject::from_root_with_inferred_languages(&depth_one).unwrap();
        let changes = ctx.recent_commit_changes_uncached(10).unwrap();
        assert_eq!(
            changes_status(&changes),
            HistoryRankingStatus::HistoryPartial
        );
        assert_eq!(changes.len(), 1);
        let files =
            canonical_commit_files(&ctx, &project, changes, &CancellationToken::default()).unwrap();
        assert!(files.is_empty());
        let (scores, _) = score_git_co_change(
            &files,
            &weights,
            10,
            HistoryRankingStatus::HistoryPartial,
            None,
            &CancellationToken::default(),
        );
        assert!(scores.iter().all(|entry| entry.score.is_finite()));
        assert!(scores.is_empty());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19212: extending a full history window repeated its oldest diff"
    )]
    fn full_window_extension_logs_only_new_commit() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        write_file(root, "a", "0");
        let repo = Repository::init(root).unwrap();
        for n in 0..4 {
            write_file(root, "a", &n.to_string());
            commit_paths_at(&repo, "change", &["a"], &[], n + 1);
        }
        let ctx = git_context(root);
        let cache = RepoCommitChangeCache::new(64);
        let cancel = CancellationToken::default();
        assert_eq!(
            ctx.recent_commit_changes_with_cache(2, &cache, &cancel)
                .unwrap()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(cache.fill_commits_scanned.load(Ordering::Relaxed), 2);
        write_file(root, "a", "new");
        commit_paths_at(&repo, "new", &["a"], &[], 5);
        assert_eq!(
            ctx.recent_commit_changes_with_cache(2, &cache, &cancel)
                .unwrap()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(cache.fill_commits_scanned.load(Ordering::Relaxed), 3);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "7b1873d92f5b: shallow window with one genuine diff lost its co-change ranking"
    )]
    fn shallow_single_diff_ranking_survives_cached_window_reuse() {
        let temp = TempDir::new().unwrap();
        let source = temp.path().join("source");
        fs::create_dir(&source).unwrap();
        write_file(&source, "Seed.java", "class Seed {} ");
        write_file(&source, "Peer.java", "class Peer {} ");
        let repo = Repository::init(&source).unwrap();
        commit_paths(&repo, "root", &["Seed.java", "Peer.java"], &[]);
        for n in 0..2 {
            write_file(
                &source,
                "Seed.java",
                &format!("class Seed {{ int n = {n}; }}"),
            );
            write_file(
                &source,
                "Peer.java",
                &format!("class Peer {{ int n = {n}; }}"),
            );
            commit_paths(&repo, "change", &["Seed.java", "Peer.java"], &[]);
        }
        let shallow = temp.path().join("shallow");
        assert!(
            std::process::Command::new("git")
                .args(["clone", "--no-local", "--depth", "2"])
                .arg(&source)
                .arg(&shallow)
                .status()
                .unwrap()
                .success()
        );
        let ctx = git_context(&shallow);
        let project = TestProject::from_root_with_inferred_languages(&shallow).unwrap();
        let cache = RepoCommitChangeCache::new(64);
        let cancel = CancellationToken::default();
        let weights = hash_map([(ProjectFile::new(shallow.clone(), "Seed.java"), 1.0)]);
        let rank = |changes: Vec<CommitChange>| {
            let status = changes_status(&changes);
            let files = canonical_commit_files(&ctx, &project, changes, &cancel).unwrap();
            let (scores, _) = score_git_co_change(&files, &weights, 10, status, None, &cancel);
            (
                status,
                scores
                    .into_iter()
                    .map(|entry| entry.file)
                    .collect::<Vec<_>>(),
            )
        };
        let first = ctx
            .recent_commit_changes_with_cache(10, &cache, &cancel)
            .unwrap()
            .unwrap();
        assert_eq!(first.len(), 2);
        assert!(first[1].boundary);
        let first = rank(first);
        assert_eq!(first.0, HistoryRankingStatus::HistoryPartial);
        assert_eq!(first.1, vec![ProjectFile::new(shallow, "Peer.java")]);
        let cached = ctx
            .recent_commit_changes_with_cache(10, &cache, &cancel)
            .unwrap()
            .unwrap();
        assert_eq!(cache.recent_oid_fills.load(Ordering::Relaxed), 1);
        assert_eq!(rank(cached), first);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19212: cached full diff replaced a later shallow boundary on extension"
    )]
    fn extension_preserves_boundary_over_older_cached_diff() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        let repo = Repository::init(root).unwrap();
        for n in 0..3 {
            write_file(root, "a", &n.to_string());
            commit_paths_at(&repo, "change", &["a"], &[], n + 1);
        }
        let ctx = git_context(root);
        let cache = RepoCommitChangeCache::new(64);
        let cancel = CancellationToken::default();
        let full = ctx
            .recent_commit_changes_with_cache(2, &cache, &cancel)
            .unwrap()
            .unwrap();
        assert!(!full[0].boundary);
        fs::write(
            repo.commondir().join("shallow"),
            format!("{}\n", full[0].id),
        )
        .unwrap();
        let shallow = ctx
            .recent_commit_changes_with_cache(2, &cache, &cancel)
            .unwrap()
            .unwrap();
        assert!(shallow[0].boundary);
        write_file(root, "a", "new");
        commit_paths_at(&repo, "new", &["a"], &[], 4);
        let extended = ctx
            .recent_commit_changes_with_cache(2, &cache, &cancel)
            .unwrap()
            .unwrap();
        assert_eq!(extended.len(), 2);
        assert!(!extended[0].boundary);
        assert!(extended[1].boundary);
        assert_eq!(
            changes_status(&extended),
            HistoryRankingStatus::HistoryPartial
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#19212: shallow override prevented warm history reuse")]
    fn shallow_override_cached_in_isolated_process() {
        const CHILD: &str = "BIFROST_19212_OVERRIDE_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let root = PathBuf::from(std::env::var_os(CHILD).unwrap());
            let ctx = git_context(&root);
            let cache = RepoCommitChangeCache::new(64);
            let cancel = CancellationToken::default();
            let warm = ctx
                .recent_commit_changes_with_cache(10, &cache, &cancel)
                .unwrap()
                .unwrap();
            assert_eq!(changes_status(&warm), HistoryRankingStatus::HistoryPartial);
            let cached = ctx
                .recent_commit_changes_with_cache(10, &cache, &cancel)
                .unwrap()
                .unwrap();
            assert_eq!(warm, cached);
            assert_eq!(cache.recent_oid_fills.load(Ordering::Relaxed), 1);
            fs::write(root.join("child-ran"), "yes").unwrap();
            return;
        }
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        write_file(root, "a", "0");
        let repo = Repository::init(root).unwrap();
        commit_paths(&repo, "root", &["a"], &[]);
        write_file(root, "a", "1");
        commit_paths(&repo, "next", &["a"], &[]);
        fs::write(
            root.join("override"),
            format!("{}\n", repo.head().unwrap().target().unwrap()),
        )
        .unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "relevance::tests::shallow_override_cached_in_isolated_process",
                "--nocapture",
            ])
            .env(CHILD, root)
            .env("GIT_SHALLOW_FILE", "override")
            .status()
            .unwrap();
        assert!(status.success());
        assert!(root.join("child-ran").exists());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "28d1ff9d2880: missing shallow override discarded successful history walks"
    )]
    fn missing_shallow_override_invalidates_when_created() {
        const CHILD: &str = "BIFROST_19458_MISSING_OVERRIDE_CHILD";
        if let Some(root) = std::env::var_os(CHILD) {
            let root = PathBuf::from(root);
            let ctx = git_context(&root);
            let cache = repo_commit_change_cache(&ctx.repo_root);
            let analyzer = java_analyzer(&root);
            let seed = ProjectFile::new(root.clone(), "Seed.java");
            let weights = hash_map([(seed, 1.0)]);
            let cancel = CancellationToken::default();
            let (ranked, status) =
                related_files_by_git(&analyzer, &weights, 10, None, &cancel).unwrap();
            assert_eq!(status, HistoryRankingStatus::Complete);
            assert!(
                ranked
                    .iter()
                    .any(|entry| entry.file == ProjectFile::new(root.clone(), "Target.java"))
            );
            assert_eq!(cache.recent_oid_fills.load(Ordering::Relaxed), 1);
            fs::write(
                root.join("override"),
                format!("{}\n", ctx.head_commit_oid().unwrap()),
            )
            .unwrap();
            let (ranked, status) =
                related_files_by_git(&analyzer, &weights, 10, None, &cancel).unwrap();
            assert_eq!(status, HistoryRankingStatus::HistoryPartial);
            assert!(ranked.is_empty());
            assert_eq!(cache.recent_oid_fills.load(Ordering::Relaxed), 2);
            fs::write(root.join("child-ran"), "yes").unwrap();
            return;
        }
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        cochanging_seed_and_target_repo(root);
        assert!(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "relevance::tests::missing_shallow_override_invalidates_when_created",
                    "--nocapture"
                ])
                .env(CHILD, root)
                .env("GIT_SHALLOW_FILE", "override")
                .status()
                .unwrap()
                .success()
        );
        assert!(root.join("child-ran").exists());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "28d1ff9d2880: unpublished background history fill repeatedly reported warming"
    )]
    fn unpublished_history_warm_retries_without_claiming_warming() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        let repo = cochanging_seed_and_target_repo(root);
        let head = repo.head().unwrap().target().unwrap();
        fs::write(
            repo.commondir().join("shallow"),
            format!("{head}\n").repeat(26_000),
        )
        .unwrap();
        let analyzer = java_analyzer(root);
        let candidates = [ProjectFile::new(root.to_path_buf(), "Seed.java")];
        let cancel = CancellationToken::default();
        let rank = || {
            crate::relevance::most_important_project_files_with_cancellation(
                &analyzer,
                &candidates,
                1,
                Some(&cancel),
            )
            .1
        };
        assert_eq!(rank(), HistoryRankingStatus::HistoryWarming);
        let cache = repo_commit_change_cache(&root.canonicalize().unwrap());
        cache.wait_for_history_warm();
        assert_eq!(*cache.last_failed_warm_head.lock().unwrap(), Some(head));
        let fills = cache.recent_oid_fills.load(Ordering::Relaxed);
        assert!(fills > 0);
        assert_eq!(rank(), HistoryRankingStatus::HistoryUnavailable);
        cache.wait_for_history_warm();
        assert!(cache.recent_oid_fills.load(Ordering::Relaxed) > fills);
        fs::remove_file(repo.commondir().join("shallow")).unwrap();
        assert_eq!(rank(), HistoryRankingStatus::HistoryUnavailable);
        cache.wait_for_history_warm();
        assert_eq!(rank(), HistoryRankingStatus::Complete);
    }

    #[test]
    fn incremental_fill_scans_only_new_commits() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        write_file(root, "Seed.java", "public class Seed { }");
        write_file(root, "Target.java", "public class Target { }");

        let repo = Repository::init(root).unwrap();
        commit_paths_at(&repo, "initial", &["Seed.java", "Target.java"], &[], 1);
        fs::write(
            root.join("Seed.java"),
            "public class Seed { int one() { return 1; } }",
        )
        .unwrap();
        commit_paths_at(&repo, "seed one", &["Seed.java"], &[], 2);
        fs::write(
            root.join("Target.java"),
            "public class Target { int one() { return 1; } }",
        )
        .unwrap();
        commit_paths_at(&repo, "target one", &["Target.java"], &[], 3);

        let context = git_context(root);
        let cache = RepoCommitChangeCache::new(64);

        context
            .recent_commit_changes_with_cache(
                10,
                &cache,
                &brokk_bifrost_core::cancellation::CancellationToken::default(),
            )
            .unwrap()
            .expect("an uncancelled token cannot interrupt the history walk");
        assert_eq!(3, cache.fill_commits_scanned.load(Ordering::Relaxed));

        context
            .recent_commit_changes_with_cache(
                10,
                &cache,
                &brokk_bifrost_core::cancellation::CancellationToken::default(),
            )
            .unwrap()
            .expect("an uncancelled token cannot interrupt the history walk");
        assert_eq!(3, cache.fill_commits_scanned.load(Ordering::Relaxed));

        fs::write(
            root.join("Seed.java"),
            "public class Seed { int two() { return 2; } }",
        )
        .unwrap();
        commit_paths_at(&repo, "seed two", &["Seed.java"], &[], 4);
        fs::write(
            root.join("Target.java"),
            "public class Target { int two() { return 2; } }",
        )
        .unwrap();
        commit_paths_at(&repo, "target two", &["Target.java"], &[], 5);

        context
            .recent_commit_changes_with_cache(
                10,
                &cache,
                &brokk_bifrost_core::cancellation::CancellationToken::default(),
            )
            .unwrap()
            .expect("an uncancelled token cannot interrupt the history walk");
        assert_eq!(5, cache.fill_commits_scanned.load(Ordering::Relaxed));
    }

    #[test]
    fn commit_change_cache_eviction_respects_bound() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        write_file(root, "File.java", "class File {}");

        let repo = Repository::init(root).unwrap();
        commit_paths_at(&repo, "initial", &["File.java"], &[], 1);
        for index in 0..4 {
            fs::write(
                root.join("File.java"),
                format!("class File {{ int value() {{ return {index}; }} }}"),
            )
            .unwrap();
            commit_paths_at(
                &repo,
                &format!("change {index}"),
                &["File.java"],
                &[],
                index + 2,
            );
        }

        let context = git_context(root);
        let cache = RepoCommitChangeCache::new(2);
        context
            .recent_commit_changes_with_cache(10, &cache, &CancellationToken::default())
            .unwrap();
        cache.commits.run_pending_tasks();

        assert!(
            cache.commits.entry_count() <= 2,
            "entry count should stay within the configured cap"
        );
    }

    #[test]
    fn repo_commit_change_caches_are_isolated_per_repo_root() {
        let left = TempDir::new().unwrap();
        write_file(left.path(), "Left.java", "class Left {}");
        let _left_repo = Repository::init(left.path()).unwrap();

        let right = TempDir::new().unwrap();
        write_file(right.path(), "Right.java", "class Right {}");
        let _right_repo = Repository::init(right.path()).unwrap();

        let left_cache = repo_commit_change_cache(left.path());
        let left_cache_again = repo_commit_change_cache(left.path());
        let right_cache = repo_commit_change_cache(right.path());

        assert!(Arc::ptr_eq(&left_cache, &left_cache_again));
        assert!(!Arc::ptr_eq(&left_cache, &right_cache));
    }

    /// M5 ranking-identity regression: repeating the same call against an unchanged HEAD must
    /// reuse the HEAD-keyed commit-OID cache and repo-root cache added in M5, and produce the
    /// exact same ranking. A regression here would mean the cache is returning a different (or
    /// stale/truncated) commit window than a fresh, uncached run would.
    #[test]
    fn ranking_output_identical_across_repeated_calls_with_warm_git_caches() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        write_file(root, "Seed.java", "public class Seed { }");
        write_file(root, "Target.java", "public class Target { }");
        write_file(root, "Helper.java", "public class Helper { }");

        let repo = Repository::init(root).unwrap();
        commit_paths_at(
            &repo,
            "initial",
            &["Seed.java", "Target.java", "Helper.java"],
            &[],
            1,
        );
        // Every commit after the first has to change file contents, not only
        // re-add the same blobs. A commit whose tree equals its parent's has an
        // empty diff, so this history would collapse to one contributing commit
        // and the co-change guard would suppress the ranking this test compares.
        write_file(root, "Seed.java", "public class Seed { int step = 2; }");
        write_file(root, "Target.java", "public class Target { int step = 2; }");
        commit_paths_at(&repo, "seed+target", &["Seed.java", "Target.java"], &[], 2);
        write_file(root, "Seed.java", "public class Seed { int step = 3; }");
        write_file(root, "Helper.java", "public class Helper { int step = 3; }");
        commit_paths_at(&repo, "seed+helper", &["Seed.java", "Helper.java"], &[], 3);

        let analyzer = java_analyzer(root);
        let seeds = [(ProjectFile::new(root.to_path_buf(), "Seed.java"), 1.0)];

        clear_repo_commit_change_cache_for_root(root);
        clear_repo_root_cache_for_project(root);

        // First call: cold. Populates both the repo-root cache and the HEAD-keyed commit-OID
        // cache (plus the pre-existing per-commit change cache).
        let (first, _) = most_relevant_project_files_with_half_life(
            &analyzer,
            &seeds,
            5,
            Some(DEFAULT_RECENCY_HALF_LIFE),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        );
        // Second call: warm. HEAD has not moved, so this must hit every M5 cache.
        let (second, _) = most_relevant_project_files_with_half_life(
            &analyzer,
            &seeds,
            5,
            Some(DEFAULT_RECENCY_HALF_LIFE),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        );

        assert!(
            !first.is_empty(),
            "fixture should produce a non-empty ranking"
        );
        assert_eq!(
            first, second,
            "cached and re-cached rankings must be identical"
        );
    }

    /// M5 invalidation proof: a new commit moves HEAD to a new OID, which must miss the cached
    /// key and force a refill, so the next call reflects the new commit rather than serving a
    /// stale cached commit-OID list.
    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    fn most_important_files_reflect_commit_added_after_first_call() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        let seed = write_file(root, "Seed.java", "class Seed {}");
        let target = write_file(root, "Target.java", "class Target {}");
        let other = write_file(root, "Other.java", "class Other {}");

        let repo = Repository::init(root).unwrap();
        commit_paths_at(&repo, "seed+target", &["Seed.java", "Target.java"], &[], 1);

        let analyzer = java_analyzer(root);
        let candidates = vec![seed.clone(), target.clone(), other.clone()];

        clear_repo_commit_change_cache_for_root(root);
        clear_repo_root_cache_for_project(root);

        let before = most_important_project_files(&analyzer, &candidates, 3);
        assert!(
            before.contains(&seed) && before.contains(&target),
            "files touched by the only commit so far should rank"
        );
        assert!(
            !before.contains(&other),
            "Other.java has not been committed yet and must not appear"
        );

        // HEAD moves: a brand new commit touches the previously-untouched file. If the OID
        // cache were stale, this call would still see only the first commit.
        fs::write(
            root.join("Other.java"),
            "class Other { int value() { return 1; } }",
        )
        .unwrap();
        commit_paths_at(&repo, "other only", &["Other.java"], &[], 2);

        let after = most_important_project_files(&analyzer, &candidates, 3);
        assert!(
            after.contains(&other),
            "the new commit must be visible on the very next call: {after:?}"
        );
        assert_ne!(before, after);
    }

    #[test]
    fn cached_commit_window_reuses_prefix_and_extends_for_larger_limit() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        write_file(root, "File.java", "class File {}");
        let repo = Repository::init(root).unwrap();
        commit_paths_at(&repo, "initial", &["File.java"], &[], 1);
        for index in 0..4 {
            fs::write(
                root.join("File.java"),
                format!("class File {{ int v{index}() {{ return {index}; }} }}"),
            )
            .unwrap();
            commit_paths_at(
                &repo,
                &format!("change {index}"),
                &["File.java"],
                &[],
                index + 2,
            );
        }
        let context = git_context(root);
        let cache = RepoCommitChangeCache::new(64);
        let walk = |limit| {
            context
                .recent_commit_changes_with_cache(limit, &cache, &CancellationToken::default())
                .unwrap()
                .unwrap()
        };
        let first = walk(3);
        assert_eq!(cache.recent_oid_fills.load(Ordering::Relaxed), 1);
        assert_eq!(walk(3), first);
        assert_eq!(walk(2), first[..2]);
        assert_eq!(cache.recent_oid_fills.load(Ordering::Relaxed), 1);
        let larger = walk(5);
        assert_eq!(cache.recent_oid_fills.load(Ordering::Relaxed), 2);
        assert_eq!(&larger[..3], first.as_slice());
        assert_eq!(larger, context.recent_commit_changes_uncached(5).unwrap());
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#1228: Checks a cold warm-only cache lookup does not start the Git history subprocess for a cancellable request"
    )]
    #[test]
    fn issue_1228_cancellable_git_ranking_never_spawns_on_a_cold_cache() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        write_file(root, "File.java", "class File {}");
        let repo = Repository::init(root).unwrap();
        commit_paths_at(&repo, "initial", &["File.java"], &[], 1);
        clear_repo_commit_change_cache_for_root(root);
        clear_repo_root_cache_for_project(root);
        let context = git_context(root);

        let cached = context.cached_recent_commit_changes(1).unwrap();

        assert!(cached.is_none());
        // Scoped to this repository's own fill counter rather than the process-wide
        // `GIT_REV_LIST_SPAWNS`: that static is shared with every other test running
        // in parallel, so reading it here measured other tests' subprocesses.
        assert_eq!(
            0,
            repo_commit_change_cache(root)
                .recent_oid_fills
                .load(Ordering::Relaxed)
        );
    }

    /// M5 unit test for the discover repo-root cache's fallback path: a poisoned/stale cache
    /// entry must not be trusted blind. `discover` must detect the failed `Repository::open`,
    /// fall back to a fresh `Repository::discover`.
    #[test]
    fn discover_recovers_when_cached_repo_root_is_invalid() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        write_file(root, "File.java", "class File {}");
        let repo = Repository::init(root).unwrap();
        commit_paths_at(&repo, "initial", &["File.java"], &[], 1);

        clear_repo_root_cache_for_project(root);
        repo_root_cache().insert(
            root.to_path_buf(),
            Path::new("/nonexistent/bifrost-relevance-test-path").to_path_buf(),
        );

        let context = GitProjectContext::discover(root)
            .expect("fallback discover should still find the real repo");
        assert_eq!(context.repo_root, root.canonicalize().unwrap());

        let subsequent = GitProjectContext::discover(root)
            .expect("subsequent discovery should still find the real repo");
        assert_eq!(subsequent.repo_root, root.canonicalize().unwrap());
    }

    /// A workspace with no `.git` anywhere in its ancestry keeps returning `None`, whether or not
    /// a stale path cache entry is present; the fallback discover must not fabricate a repo.
    #[test]
    fn discover_returns_none_when_no_repo_exists_even_with_stale_cache_entry() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        write_file(root, "File.java", "class File {}");
        let repo = Repository::init(root).unwrap();
        commit_paths_at(&repo, "initial", &["File.java"], &[], 1);
        clear_repo_root_cache_for_project(root);
        assert!(GitProjectContext::discover(root).is_some());

        fs::remove_dir_all(root.join(".git")).unwrap();
        assert!(
            GitProjectContext::discover(root).is_none(),
            "cached-path open failure must fall back to a fresh discover, not a stale success"
        );
    }
}
