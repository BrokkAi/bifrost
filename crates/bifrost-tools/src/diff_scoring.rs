//! `score_diff`: a deterministic maintainability feature vector for a revision
//! range.
//!
//! [`diff_analysis`](crate::diff_analysis) answers *what changed*. This module
//! answers *how hard the change is to live with*, from four groups of raw,
//! unweighted features derived from that same change model:
//!
//! - **geometry** -- how many symbols moved and how far apart the edits sit,
//! - **coordination** -- how much untouched code has to agree with the change,
//! - **verification** -- which changed production symbols no test references,
//! - **baseline** -- cognitive complexity before and after, for comparison.
//!
//! There is deliberately no weighting and no scalar score. No validated
//! weighting exists yet, and shipping an invented one would repeat the mistake
//! the cognitive-complexity metric made. A consumer weights these itself.
//!
//! Every degradation is counted rather than dropped: binary and unparseable
//! files land in [`ExcludedFiles`], and a symbol whose references could not be
//! resolved lands in [`VerificationFeatures::unresolved_symbols`].

use brokk_bifrost_core::analyzer::model::DispatchExtensibility;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::pool_memo::PoolSafeMemo;

use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

use brokk_bifrost_analysis::analyzer::primary_range;

use brokk_bifrost_core::cancellation::CancellationToken;

use crate::diff_analysis::AnalyzedDiff;

use crate::diff_analysis::CommitSymbol;

use crate::diff_analysis::DiffAnalysisOptions;

use crate::diff_analysis::DiffEndpointParams;

use crate::diff_analysis::DiffEndpoints;

use crate::diff_analysis::EndpointAnalysis;

use crate::diff_analysis::FileChange;

use crate::diff_analysis::ImportExpansionTarget;

use crate::diff_analysis::PatchSymbols;

use crate::diff_analysis::PreparedDiff;

use crate::diff_analysis::Snapshot;

use crate::diff_analysis::analyze_prepared_diff_with_endpoints;

use crate::diff_analysis::analyze_prepared_diff_with_target_image;

use crate::diff_analysis::path_language;

use crate::diff_analysis::path_string;

use crate::diff_analysis::resolved_imports_of;

use crate::searchtools::scan_usages::ScanUsagesByLocationParams;

use crate::searchtools::scan_usages::ScanUsagesTarget;

use crate::searchtools::scan_usages::is_test_like_file;

use crate::searchtools::scan_usages::scan_usage_reference_sites_by_location;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Parameters for `score_diff`.
///
/// The endpoint resolution table is [`AnalyzeDiffParams`]', which this delegates
/// to unchanged: `{}` is HEAD against the working tree, `{target: X}` is a
/// commit against its first parent, and both spelled out is the plain range.
///
/// There is no `include_tests` knob. Verification asks whether a test
/// references a changed symbol, which is only answerable when test files are in
/// scope, so excluding them would silently turn every symbol untested.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ScoreDiffParams {
    #[serde(default)]
    pub base: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct DiffScoreResult {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<crate::result_incomplete::ToolResultIncomplete>,

    pub endpoints: DiffEndpoints,
    pub geometry: GeometryFeatures,
    pub coordination: CoordinationFeatures,
    pub verification: VerificationFeatures,
    pub baseline: BaselineFeatures,
    pub excluded: ExcludedFiles,
}

/// How much of the codebase the patch touches, and how spread out those touches
/// are.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct GeometryFeatures {
    pub edited_symbols: usize,
    pub introduced_symbols: usize,
    pub deleted_symbols: usize,
    pub moved_symbols: usize,
    pub signature_changes: usize,
    pub production_files_changed: usize,
    pub test_files_changed: usize,
    pub directories_changed: usize,
    /// Connected components over the changed production files, where two files
    /// are connected when they share a directory or one imports the other in
    /// the target revision. One cluster means the patch is locally contained;
    /// several mean it is several separate edits that must land together.
    pub edit_clusters: usize,
    /// Mean pairwise directory distance between changed production files:
    /// components up plus components down between their two directories. Zero
    /// when fewer than two production files changed.
    pub mean_directory_distance: f64,
    pub max_directory_distance: usize,
    pub insertions: usize,
    pub deletions: usize,
}

/// What untouched code has to agree with for the patch to be correct.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct CoordinationFeatures {
    /// Reference sites, across the whole target revision, for symbols whose
    /// signature changed, counting only sites in files the diff did not touch.
    pub signature_change_external_caller_sites: usize,
    pub max_external_callers_per_signature_change: usize,
    /// Per signature change, complete rather than summarized: a consumer
    /// deciding whether a change is safe needs to see which callers, not only
    /// how many.
    pub external_callers_by_signature_change: Vec<SignatureChangeCallers>,
    /// Total weight of call edges patch symbols gained, over the edited, moved
    /// and introduced records.
    pub added_call_weight: usize,
    /// Total weight of call edges patch symbols lost, over the edited, moved
    /// and deleted records.
    pub removed_call_weight: usize,
    /// Call-edge changes `analyze_diff` could not attribute to any patch
    /// symbol. High values mean the patch moved resolution under untouched
    /// code, which is an opacity signal, not a size signal.
    pub unattributed_call_edge_changes: usize,
    /// Edited symbols whose signature metadata publishes `dispatch_extensibility:
    /// open`, so an unseen override may exist. A language that publishes
    /// nothing is not counted, because absence is not evidence of closedness.
    pub dispatch_extensible_edited_symbols: usize,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct SignatureChangeCallers {
    pub fqn: String,
    pub path: String,
    pub start_line: usize,
    pub external_caller_sites: usize,
    /// Every unchanged file holding at least one reference, in path order.
    pub external_caller_files: Vec<String>,
    /// Set when the underlying scan did not resolve or did not complete for
    /// this symbol, so the counts above are a floor rather than a total.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incomplete_reason: Option<String>,
}

/// Which changed production symbols no test distinguishes.
///
/// This is symbol-level and direct: a symbol counts as referenced by a test
/// only when a reference site for that exact symbol lies in a test file or a
/// test region of the target revision. It is NOT transitive -- a symbol reached
/// only through an intermediate that a test does call is reported here as
/// having no direct test reference.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct VerificationFeatures {
    pub changed_production_symbols: usize,
    pub without_direct_test_reference: Vec<UntestedSymbol>,
    /// `without_direct_test_reference.len() / changed_production_symbols`, or
    /// 0.0 when the patch changed no production symbol.
    pub untested_fraction: f64,
    /// Symbols the question could not be answered for: the reference scan did
    /// not resolve them, did not complete, or answered with sites that cannot
    /// be placed on either side of the test boundary. They are excluded from
    /// both counts above rather than assumed untested.
    pub unresolved_symbols: Vec<UnresolvedSymbol>,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct UntestedSymbol {
    pub fqn: String,
    pub kind: String,
    pub path: String,
    pub start_line: usize,
    pub language: String,
    /// How the patch changed it: `edited`, `introduced`, or `moved`. A symbol
    /// that both moved and was edited reports `edited`, which never suggests
    /// its body is unchanged; `geometry.moved_symbols` still counts the
    /// relocation.
    pub change: String,
    /// Reference sites the symbol does have, all of them outside tests.
    pub non_test_reference_sites: usize,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct UnresolvedSymbol {
    pub fqn: String,
    pub path: String,
    pub start_line: usize,
    /// The scan status, incompleteness, or unclassifiable reference file that
    /// kept this symbol out of the verification counts.
    pub reason: String,
}

/// SonarSource cognitive complexity over the edited symbol pairs, as the
/// established metric to compare the features above against.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct BaselineFeatures {
    pub cognitive_before: u64,
    pub cognitive_after: u64,
    pub cognitive_delta: i64,
    pub max_cognitive_after: u32,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ExcludedFiles {
    pub binary_files: usize,
    pub unparseable_files: usize,
    /// Complete lists, not samples: a consumer reading a low symbol count needs
    /// to see exactly which files never reached the analyzer.
    pub binary_paths: Vec<String>,
    pub unparseable_paths: Vec<String>,
}

/// The whole tool: `base..target` in, feature vector out.
///
/// `cancellation` is the caller's token, not a fresh one. The reference scan
/// this runs over the whole target revision is the expensive step, and a client
/// that gave up on the tool call must be able to stop it.
pub fn score_diff_at_root(
    root: &Path,
    params: ScoreDiffParams,
    options: &DiffAnalysisOptions,
    cancellation: &CancellationToken,
    retention_budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<DiffScoreResult, String> {
    DiffScoringSession::default().score_at_root(
        root,
        params,
        options,
        cancellation,
        retention_budget,
    )
}

/// Retains one immutable target's analysis across `score_diff` requests.
///
/// The retained value is an analyzer, not a score: a different base still
/// computes its own changed symbols, edges, and feature vector. Replacing the
/// target releases its private export after outstanding readers finish.
#[derive(Default)]
pub struct DiffScoringSession {
    target: Mutex<Option<CachedTargetSlot>>,
    #[cfg(any(test, feature = "test-support"))]
    target_builds: std::sync::atomic::AtomicUsize,
    #[cfg(any(test, feature = "test-support"))]
    reference_scans: Arc<std::sync::atomic::AtomicUsize>,
}

struct CachedTargetSlot {
    root: PathBuf,
    snapshot: Snapshot,
    object_dir: Option<PathBuf>,
    analysis: Arc<PoolSafeMemo<CachedTarget>>,
}

pub(crate) struct CachedTarget {
    // Distinguishes this request's acquisition from a retained endpoint,
    // including one obtained by waiting on another request's in-flight build.
    acquisition_request: Arc<()>,
    pub(crate) endpoint: EndpointAnalysis,
    epochs: HashMap<String, i64>,
    references: ReferenceCache,
}

/// Identity check shared by retained revision consumers. The caller must first
/// match the requested root, revision and object directory. Store generations
/// alone do not track edits to ambient inputs consumed by the private export.
/// On false, retire the endpoint and every reference-query cache tied to it.
pub(crate) fn retained_endpoint_identity_is_current(
    endpoint: &EndpointAnalysis,
    epochs: &HashMap<String, i64>,
) -> Result<bool, String> {
    let current = target_epochs(endpoint)?;
    Ok(epochs
        .iter()
        .all(|(language, generation)| current.get(language) == Some(generation))
        && endpoint
            .analyzer()
            .configuration_external_inputs_unchanged())
}

fn target_epochs(endpoint: &EndpointAnalysis) -> Result<HashMap<String, i64>, String> {
    let store = endpoint
        .workspace()
        .store()
        .expect("immutable target has a persisted store");
    store
        .analysis_epochs()
        .map_err(|error| format!("Failed to validate cached target generations: {error}"))
}

impl DiffScoringSession {
    /// Score an immutable range without requiring a live service workspace.
    /// Library callers may also score the worktree; service hosts should use
    /// `score_worktree` to supply their already-current workspace snapshot.
    pub fn score_at_root(
        &self,
        root: &Path,
        params: ScoreDiffParams,
        options: &DiffAnalysisOptions,
        cancellation: &CancellationToken,
        retention_budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<DiffScoreResult, String> {
        self.score_at_root_typed(root, params, options, cancellation, retention_budget)
            .map_err(Into::into)
    }

    fn score_at_root_typed(
        &self,
        root: &Path,
        params: ScoreDiffParams,
        options: &DiffAnalysisOptions,
        cancellation: &CancellationToken,
        retention_budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<DiffScoreResult, crate::diff_analysis::WorktreeDiffError> {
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
        if !prepared.target.is_immutable() {
            let analyzed = analyze_prepared_diff_with_endpoints(&prepared, true)?;
            #[cfg(any(test, feature = "test-support"))]
            self.target_builds
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let whole_target = prepared.whole_target_analysis()?;
            return Ok(score_analyzed_diff(
                &analyzed,
                whole_target.analyzer(),
                &ReferenceCache::default(),
                cancellation,
            ));
        }
        let whole_target = self.retained_target(root, &prepared, options)?;
        let analyzed =
            analyze_prepared_diff_with_target_image(&prepared, true, &whole_target.endpoint)?;
        Ok(score_analyzed_diff(
            &analyzed,
            whole_target.endpoint.analyzer(),
            &whole_target.references,
            cancellation,
        ))
    }

    /// The one acquisition path for a retained immutable target: the slot is
    /// keyed by root, snapshot and object directory, built once through the
    /// memo, and validated on every reuse. `score_diff` calls it to reuse a
    /// target across requests.
    pub(crate) fn retained_target(
        &self,
        root: &Path,
        prepared: &PreparedDiff,
        options: &DiffAnalysisOptions,
    ) -> Result<Arc<CachedTarget>, String> {
        assert!(prepared.target.is_immutable());
        loop {
            let memo = {
                let mut slot = self.target.lock().expect("diff scoring cache poisoned");
                let reusable = slot.as_ref().is_some_and(|cached| {
                    cached.root == root
                        && cached.snapshot == prepared.target
                        && cached.object_dir == options.snapshot_object_dir
                });
                if !reusable {
                    *slot = Some(CachedTargetSlot {
                        root: root.to_path_buf(),
                        snapshot: prepared.target,
                        object_dir: options.snapshot_object_dir.clone(),
                        analysis: Arc::new(PoolSafeMemo::new()),
                    });
                }
                Arc::clone(&slot.as_ref().expect("target slot installed").analysis)
            };
            let acquisition_request = Arc::new(());
            let build = || {
                #[cfg(any(test, feature = "test-support"))]
                self.target_builds
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let endpoint = prepared.whole_target_analysis()?;
                let epochs = target_epochs(&endpoint)?;
                Ok::<_, String>(CachedTarget {
                    acquisition_request: Arc::clone(&acquisition_request),
                    endpoint,
                    epochs,
                    references: ReferenceCache {
                        #[cfg(any(test, feature = "test-support"))]
                        scans: Arc::clone(&self.reference_scans),
                        complete: Mutex::default(),
                    },
                })
            };
            let target = memo.get_or_try_build(build, build)?;
            // A request may use its own fresh acquisition even when incomplete,
            // but must validate every reused acquisition. This includes waiting
            // on another request's build, or losing a parallel memo publication.
            // Incomplete receipts therefore cannot cause an endless rebuild.
            if Arc::ptr_eq(&target.acquisition_request, &acquisition_request)
                || retained_endpoint_identity_is_current(&target.endpoint, &target.epochs)?
            {
                return Ok(target);
            }
            let mut slot = self.target.lock().expect("diff scoring cache poisoned");
            if slot
                .as_ref()
                .is_some_and(|cached| Arc::ptr_eq(&cached.analysis, &memo))
            {
                *slot = None;
            }
        }
    }

    /// Score a worktree target using the host's complete source generation.
    /// A scoped service cannot supply the whole-target reference universe.
    pub fn score_worktree(
        &self,
        workspace: &WorkspaceAnalyzer,
        params: ScoreDiffParams,
        options: &DiffAnalysisOptions,
        cancellation: &CancellationToken,
        retention_budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<DiffScoreResult, crate::diff_analysis::WorktreeDiffError> {
        assert!(
            params.targets_worktree(),
            "workspace reuse requires a worktree target"
        );
        let analyzer = workspace.analyzer();
        let project = analyzer.project();
        if !workspace_serves_disk_worktree(workspace) {
            // Worktree endpoints select disk bytes over the complete project.
            // Partial analyzers and unsaved editor buffers cannot answer that
            // question, but the ordinary full disk analysis can.
            return self.score_at_root_typed(
                project.root(),
                params,
                options,
                cancellation,
                retention_budget,
            );
        }
        let fence = crate::diff_analysis::WorktreeSourceFence::capture(
            project.root(),
            &DiffEndpointParams {
                base: params.base.clone(),
                target: params.target.clone(),
            },
            options,
            analyzer,
            cancellation,
        );
        let fence = match fence {
            Ok(fence) => Some(fence),
            Err(crate::diff_analysis::WorktreeDiffError::Cancelled) => None,
            Err(error) => return Err(error),
        };
        let prepared = PreparedDiff::at_root(
            workspace.analyzer().project().root(),
            DiffEndpointParams {
                base: params.base,
                target: params.target,
            },
            options,
            cancellation,
            retention_budget,
        )?;
        assert!(!prepared.target.is_immutable());
        let analyzed = analyze_prepared_diff_with_endpoints(&prepared, true)?;
        let verified = match fence {
            Some(fence) => fence.finish(
                &prepared.file_changes,
                &prepared.worktree_directory_paths,
                analyzer,
                cancellation,
            ),
            None => Err(crate::diff_analysis::WorktreeDiffError::Cancelled),
        };
        if matches!(
            verified,
            Err(crate::diff_analysis::WorktreeDiffError::Cancelled)
        ) {
            return Ok(score_analyzed_diff(
                &analyzed,
                analyzed.target.analyzer(),
                &ReferenceCache::default(),
                cancellation,
            ));
        }
        verified?;
        crate::result_incomplete::ensure_resolution_allowing_cancellation(analyzer, cancellation)?;
        Ok(score_analyzed_diff(
            &analyzed,
            workspace.analyzer(),
            &ReferenceCache::default(),
            cancellation,
        ))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn reference_scan_count_for_test(&self) -> usize {
        self.reference_scans
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn target_build_count_for_test(&self) -> usize {
        self.target_builds
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Whether the host's live workspace can answer a question about the disk
/// worktree. Worktree endpoints select disk bytes over the complete project;
/// partial analyzers cannot answer that.
pub(crate) fn workspace_serves_disk_worktree(workspace: &WorkspaceAnalyzer) -> bool {
    let analyzer = workspace.analyzer();
    let project = analyzer.project();
    project.coverage().subset().is_none() && analyzer.languages() == project.analyzer_languages()
}

impl ScoreDiffParams {
    /// Whether endpoint resolution will select the live worktree as the target.
    pub fn targets_worktree(&self) -> bool {
        self.target
            .as_deref()
            .is_none_or(|target| target.trim().is_empty())
    }
}

fn score_analyzed_diff(
    analyzed: &AnalyzedDiff,
    whole_target: &dyn IAnalyzer,
    cache: &ReferenceCache,
    cancellation: &CancellationToken,
) -> DiffScoreResult {
    let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(whole_target);
    let changed_paths: BTreeSet<String> = analyzed
        .result
        .file_changes
        .iter()
        .flat_map(|change| [change.path.clone(), change.old_path.clone()])
        .flatten()
        .collect();

    let geometry = geometry_features(
        &analyzed.result.file_changes,
        &analyzed.result.patch_symbols,
        whole_target,
        cancellation,
    );
    let references = resolve_reference_sites(
        &analyzed.result.patch_symbols,
        whole_target,
        cache,
        cancellation,
    );
    let coordination = coordination_features(analyzed, &references, &changed_paths);
    let verification =
        verification_features(&analyzed.result.patch_symbols, &references, whole_target);
    let baseline = baseline_features(analyzed);
    let excluded = excluded_files(&analyzed.result.file_changes);

    let mut incomplete = analyzed.result.incomplete.clone();
    incomplete.extend(call_analysis_incomplete(&analyzed.result.call_analysis));
    incomplete.extend(crate::result_incomplete::query_read_incomplete(&scope));
    if cancellation.is_cancelled()
        && !incomplete.iter().any(|entry| {
            entry.reason == crate::result_incomplete::ToolResultIncompleteReason::Cancelled
        })
    {
        incomplete.push(brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled.into());
    }
    DiffScoreResult {
        incomplete,
        endpoints: analyzed.result.endpoints.clone(),
        geometry,
        coordination,
        verification,
        baseline,
        excluded,
    }
}

/// Changed-file call deltas stay best-effort against an incomplete call graph:
/// an edge absent from that side may be missing rather than gone. The call
/// weights and unattributed edges summed from them therefore carry the
/// graph's incompleteness, as `analyze_diff` reports it in `call_analysis`.
pub(crate) fn call_analysis_incomplete(
    analysis: &crate::diff_analysis::DiffCallAnalysis,
) -> Option<crate::result_incomplete::ToolResultIncomplete> {
    use crate::diff_analysis::{DiffCallEndpoint, DiffCallStatus};
    use crate::result_incomplete::{ToolResultIncomplete, ToolResultIncompleteReason};
    fn codes(endpoint: &Option<DiffCallEndpoint>) -> Vec<&str> {
        endpoint
            .iter()
            .flat_map(|endpoint| endpoint.incomplete_reasons.iter())
            .map(|reason| reason.code.as_str())
            .collect()
    }
    match analysis.status {
        DiffCallStatus::Complete => None,
        DiffCallStatus::Omitted => {
            unreachable!("score_diff always requests changed-file call facts")
        }
        DiffCallStatus::Incomplete => Some(ToolResultIncomplete {
            reason: ToolResultIncompleteReason::SemanticEvidenceIncomplete,
            detail: Some(format!(
                "call graph incomplete, so call-edge deltas are best-effort (base reasons: {:?}; target reasons: {:?})",
                codes(&analysis.base),
                codes(&analysis.target),
            )),
        }),
    }
}

// ---------------------------------------------------------------- geometry

fn geometry_features(
    file_changes: &[FileChange],
    patch_symbols: &PatchSymbols,
    target: &dyn IAnalyzer,
    cancellation: &CancellationToken,
) -> GeometryFeatures {
    let measured = MeasuredFiles::of(file_changes);
    let (mean_directory_distance, max_directory_distance) = measured.dispersion();

    GeometryFeatures {
        edited_symbols: patch_symbols.edited.len(),
        introduced_symbols: patch_symbols.introduced.len(),
        deleted_symbols: patch_symbols.deleted.len(),
        moved_symbols: patch_symbols.moved.len(),
        signature_changes: patch_symbols.signature_changes.len(),
        production_files_changed: measured.paths.len(),
        test_files_changed: file_changes.iter().filter(|change| change.is_test).count(),
        directories_changed: measured.directories.iter().collect::<BTreeSet<_>>().len(),
        edit_clusters: if cancellation.is_cancelled() {
            measured.paths.len()
        } else {
            measured.edit_clusters(target)
        },
        mean_directory_distance,
        max_directory_distance,
        insertions: file_changes.iter().map(|change| change.insertions).sum(),
        deletions: file_changes.iter().map(|change| change.deletions).sum(),
    }
}

/// The changed files every shape feature is computed over: production, and
/// something the analyzer can actually read.
///
/// A binary or unparseable file has no symbols, no imports, and no measurable
/// relationship to any other file, so counting it as a changed production file
/// would inflate the cluster and dispersion features with edits whose structure
/// was never examined -- a vendored image next to a source file would read as a
/// second, unrelated cluster. Those files are reported in [`ExcludedFiles`]
/// instead, and the raw `insertions`/`deletions` line counts still cover every
/// changed file, because those are Git's numbers and need no analyzer.
struct MeasuredFiles {
    paths: Vec<String>,
    directories: Vec<PathBuf>,
    /// Each directory's components, hoisted out of the pairwise distance loop
    /// so an O(n^2) comparison does not re-split every path O(n) times.
    /// `OsString` rather than `String`: a path component that is not UTF-8 must
    /// still compare exactly rather than be dropped or replaced.
    components: Vec<Vec<OsString>>,
}

impl MeasuredFiles {
    fn of(file_changes: &[FileChange]) -> Self {
        let paths: Vec<String> = file_changes
            .iter()
            .filter(|change| !change.is_test && change.is_parseable && !change.is_binary)
            .filter_map(|change| change.path.clone().or_else(|| change.old_path.clone()))
            .collect();
        let directories: Vec<PathBuf> = paths
            .iter()
            .map(|path| {
                Path::new(path)
                    .parent()
                    .unwrap_or_else(|| Path::new(""))
                    .to_path_buf()
            })
            .collect();
        let components = directories
            .iter()
            .map(|dir| {
                dir.components()
                    .map(|component| component.as_os_str().to_os_string())
                    .collect()
            })
            .collect();
        Self {
            paths,
            directories,
            components,
        }
    }

    /// Mean and maximum pairwise directory distance: components up plus
    /// components down between two directories, the length of the shortest path
    /// through the directory tree that joins them.
    fn dispersion(&self) -> (f64, usize) {
        let mut total = 0usize;
        let mut pairs = 0usize;
        let mut max = 0usize;
        for (index, left) in self.components.iter().enumerate() {
            for right in &self.components[index + 1..] {
                let shared = left
                    .iter()
                    .zip(right.iter())
                    .take_while(|(a, b)| a == b)
                    .count();
                let distance = (left.len() - shared) + (right.len() - shared);
                total += distance;
                pairs += 1;
                max = max.max(distance);
            }
        }
        if pairs == 0 {
            return (0.0, 0);
        }
        let mean = total as f64 / pairs as f64;
        ((mean * 100.0).round() / 100.0, max)
    }

    /// Connected components over the measured files under
    /// same-directory-or-import adjacency in the target revision.
    ///
    /// Union-find rather than a graph walk: the relation is symmetric and the
    /// only question asked of it is component count, so there is nothing to
    /// traverse.
    fn edit_clusters(&self, target: &dyn IAnalyzer) -> usize {
        if self.paths.len() < 2 {
            return self.paths.len();
        }
        let mut parent: Vec<usize> = (0..self.paths.len()).collect();

        fn find(parent: &mut [usize], mut node: usize) -> usize {
            while parent[node] != node {
                parent[node] = parent[parent[node]];
                node = parent[node];
            }
            node
        }
        fn union(parent: &mut [usize], left: usize, right: usize) {
            let left = find(parent, left);
            let right = find(parent, right);
            if left != right {
                parent[left] = right;
            }
        }

        // Same-directory adjacency by grouping, not by comparing every pair:
        // union each file with the first file seen in its directory, which is
        // the same partition in one pass instead of n^2 comparisons.
        let mut first_in_directory: HashMap<&Path, usize> = HashMap::new();
        for (index, directory) in self.directories.iter().enumerate() {
            match first_in_directory.get(directory.as_path()) {
                Some(first) => union(&mut parent, index, *first),
                None => {
                    first_in_directory.insert(directory.as_path(), index);
                }
            }
        }

        for (left, right) in self.import_adjacency(target) {
            union(&mut parent, left, right);
        }

        (0..self.paths.len())
            .map(|index| find(&mut parent, index))
            .collect::<HashSet<_>>()
            .len()
    }

    /// Index pairs `(a, b)` where `a` imports `b` in the target revision.
    fn import_adjacency(&self, target: &dyn IAnalyzer) -> Vec<(usize, usize)> {
        let index_by_path: HashMap<&str, usize> = self
            .paths
            .iter()
            .enumerate()
            .map(|(index, path)| (path.as_str(), index))
            .collect();
        let mut edges = Vec::new();
        for (index, path) in self.paths.iter().enumerate() {
            for import in resolved_imports_of(target, Path::new(path)) {
                match import {
                    ImportExpansionTarget::File(file) => {
                        if let Some(other) = index_by_path.get(path_string(&file).as_str())
                            && *other != index
                        {
                            edges.push((index, *other));
                        }
                    }
                    ImportExpansionTarget::Directory(package) => {
                        // A directory import names a package, and a package's
                        // members are the files directly inside it. Treating
                        // the whole subtree as imported would connect a file to
                        // every changed file under a distant ancestor -- a
                        // `crates/` import would swallow the repository.
                        for (other, directory) in self.directories.iter().enumerate() {
                            if other != index && directory == &package {
                                edges.push((index, other));
                            }
                        }
                    }
                }
            }
        }
        edges
    }
}

// ------------------------------------------------------------ coordination

/// Why a symbol's counts are a floor rather than a total when the scan returned
/// no entry for it at all.
///
/// Shared by both consumers of the scan, because the two must not disagree
/// about what an absent entry means: coordination reports it as an
/// incompleteness on the signature change, verification refuses to call the
/// symbol untested on the strength of it.
const MISSING_SCAN_RESULT: &str = "no reference scan result for this declaration";

fn coordination_features(
    analyzed: &AnalyzedDiff,
    references: &ReferenceSites,
    changed_paths: &BTreeSet<String>,
) -> CoordinationFeatures {
    let patch_symbols = &analyzed.result.patch_symbols;
    let mut external_callers_by_signature_change = Vec::new();
    for change in &patch_symbols.signature_changes {
        let sites = references.get(&symbol_key(&change.after));
        let mut external_caller_files = Vec::new();
        let mut external_caller_sites = 0usize;
        for site in sites
            .map(|sites| sites.files.as_slice())
            .unwrap_or_default()
        {
            if changed_paths.contains(&site.path) {
                continue;
            }
            external_caller_sites += site.hits;
            external_caller_files.push(site.path.clone());
        }
        external_callers_by_signature_change.push(SignatureChangeCallers {
            fqn: change.after.fqn.clone(),
            path: change.after.path.clone(),
            start_line: change.after.start_line,
            external_caller_sites,
            external_caller_files,
            // A missing scan result is itself an incompleteness. Without this
            // the entry would report a confident zero external callers for a
            // symbol nothing ever scanned, which reads exactly like a verified
            // "safe to change".
            incomplete_reason: match sites {
                Some(sites) => sites.incomplete_reason.clone(),
                None => Some(MISSING_SCAN_RESULT.to_string()),
            },
        });
    }
    external_callers_by_signature_change.sort_by(|a, b| {
        b.external_caller_sites
            .cmp(&a.external_caller_sites)
            .then_with(|| a.fqn.cmp(&b.fqn))
    });

    let added_call_weight = patch_symbols
        .edited
        .iter()
        .flat_map(|pair| pair.added_calls.iter())
        .chain(
            patch_symbols
                .moved
                .iter()
                .flat_map(|record| record.added_calls.iter()),
        )
        .chain(
            patch_symbols
                .introduced
                .iter()
                .flat_map(|record| record.calls.iter()),
        )
        .map(|call| call.weight)
        .sum();
    let removed_call_weight = patch_symbols
        .edited
        .iter()
        .flat_map(|pair| pair.removed_calls.iter())
        .chain(
            patch_symbols
                .moved
                .iter()
                .flat_map(|record| record.removed_calls.iter()),
        )
        .chain(
            patch_symbols
                .deleted
                .iter()
                .flat_map(|record| record.called.iter()),
        )
        .map(|call| call.weight)
        .sum();

    CoordinationFeatures {
        signature_change_external_caller_sites: external_callers_by_signature_change
            .iter()
            .map(|entry| entry.external_caller_sites)
            .sum(),
        max_external_callers_per_signature_change: external_callers_by_signature_change
            .iter()
            .map(|entry| entry.external_caller_sites)
            .max()
            .unwrap_or(0),
        external_callers_by_signature_change,
        added_call_weight,
        removed_call_weight,
        unattributed_call_edge_changes: analyzed.result.unattributed_call_edge_changes.len(),
        dispatch_extensible_edited_symbols: dispatch_extensible_edited_symbols(analyzed),
    }
}

/// Edited symbols an unseen override may exist for.
///
/// A patch symbol is a serialized description, not a handle, so the declaration
/// has to be recovered before the analyzer can be asked anything about it. The
/// serialized symbol provides an FQN and line span, which select a unique
/// matching declaration when possible.
fn dispatch_extensible_edited_symbols(analyzed: &AnalyzedDiff) -> usize {
    let analyzer = analyzed.target.analyzer();
    analyzed
        .result
        .patch_symbols
        .edited
        .iter()
        .filter(|pair| {
            let Some(file) = analyzer
                .project()
                .file_by_rel_path(Path::new(&pair.after.path))
            else {
                return false;
            };
            crate::diff_analysis::declaration_by_fqn_and_lines(
                analyzer,
                &file,
                &pair.after.fqn,
                &pair.after.signature,
                pair.after.start_line,
                pair.after.end_line,
            )
            .is_some_and(|unit| {
                analyzer.signature_metadata(&unit).iter().any(|metadata| {
                    metadata.dispatch_extensibility() == Some(DispatchExtensibility::Open)
                })
            })
        })
        .count()
}

// -------------------------------------------------------------- references

/// One file's reference sites for one symbol.
#[derive(Debug, Clone)]
struct ReferenceFile {
    path: String,
    hits: usize,
    /// Every admitted reference site retains its line before interactive rendering.
    lines: Vec<usize>,
}

#[derive(Debug, Clone, Default)]
struct SymbolReferences {
    files: Vec<ReferenceFile>,
    /// Set when the scan could not answer completely for this symbol; the
    /// verification pass refuses to call such a symbol untested.
    incomplete_reason: Option<String>,
}

/// Every scanned symbol's reference sites, keyed by where the symbol sits at
/// the target endpoint -- the same key [`symbol_key`] derives from a patch
/// symbol and the by-location scan echoes back in its input.
type ReferenceSites = HashMap<SymbolKey, SymbolReferences>;

/// The last complete reference query for one immutable analyzer generation.
/// Retain one complete target set to bound session retention. Incomplete or
/// cancelled scans must be retried; interactive rendering limits do not apply.
#[derive(Default)]
struct ReferenceCache {
    complete: Mutex<Option<(BTreeMap<SymbolKey, String>, ReferenceSites)>>,
    #[cfg(any(test, feature = "test-support"))]
    scans: Arc<std::sync::atomic::AtomicUsize>,
}

/// A declaration's target-endpoint `(path, start_line)`.
type SymbolKey = (String, usize);

fn symbol_key(symbol: &CommitSymbol) -> SymbolKey {
    (symbol.path.clone(), symbol.start_line)
}

/// Every symbol the patch leaves behind at the target endpoint, each labelled
/// with how it got there.
///
/// One definition serves both consumers on purpose. The scan resolves exactly
/// these symbols and verification judges exactly these symbols, so a symbol
/// class present in one list and missing from the other would report itself as
/// unresolved forever. `moved` is the case that makes the point: a renamed or
/// relocated function is still a changed production symbol a test should
/// reference, and its `after` identity is the only one the target revision
/// knows it by.
///
/// The three lists are not disjoint -- a symbol whose file was renamed *and*
/// whose body was edited is both `moved` and `edited` -- so each target
/// position is yielded once, under the first label that claims it. Without
/// that, such a symbol would be counted twice and reported twice.
pub(crate) fn changed_target_symbols(
    patch_symbols: &PatchSymbols,
) -> impl Iterator<Item = (&CommitSymbol, &'static str)> {
    let mut seen: HashSet<SymbolKey> = HashSet::new();
    patch_symbols
        .edited
        .iter()
        .map(|pair| (&pair.after, "edited"))
        .chain(
            patch_symbols
                .introduced
                .iter()
                .map(|record| (&record.after, "introduced")),
        )
        .chain(
            patch_symbols
                .moved
                .iter()
                .map(|record| (&record.after, "moved")),
        )
        .filter(move |(symbol, _)| seen.insert(symbol_key(symbol)))
}

/// Resolve, in one scan over the whole target revision, every reference site of
/// every symbol the patch edited, introduced, moved, or resignatured.
///
/// Targeting by location rather than by name is what makes this exact: a
/// patch symbol already knows where it is at the target endpoint, so the scan
/// never has to guess between overloads or same-named declarations.
fn resolve_reference_sites(
    patch_symbols: &PatchSymbols,
    whole_target: &dyn IAnalyzer,
    cache: &ReferenceCache,
    cancellation: &CancellationToken,
) -> ReferenceSites {
    let mut wanted: BTreeMap<SymbolKey, String> = BTreeMap::new();
    for symbol in changed_target_symbols(patch_symbols)
        .map(|(symbol, _)| symbol)
        .chain(patch_symbols.signature_changes.iter().map(|c| &c.after))
    {
        wanted.insert(symbol_key(symbol), symbol.fqn.clone());
    }
    if wanted.is_empty() {
        return ReferenceSites::default();
    }
    if !cancellation.is_cancelled() {
        let complete = cache.complete.lock().expect("reference cache poisoned");
        if let Some((targets, references)) = complete.as_ref()
            && targets == &wanted
        {
            return references.clone();
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    cache
        .scans
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    let targets: Vec<ScanUsagesTarget> = wanted
        .iter()
        .map(|((path, line), fqn)| ScanUsagesTarget {
            path: path.clone(),
            line: *line,
            column: None,
            symbol: Some(fqn.clone()),
        })
        .collect();
    let scanned = scan_usage_reference_sites_by_location(
        whole_target,
        ScanUsagesByLocationParams {
            targets,
            include_tests: true,
            paths: None,
            include_same_owner: false,
        },
        // A scan carries no wall-clock budget of its own; the caller's token is
        // the only thing that can stop it. That suits this scan, which runs
        // once per revision range over a whole revision rather than serving
        // keystrokes: a fixed interactive budget would fail every symbol in a
        // real repository and leave the verification group reporting nothing.
        // A symbol whose scan the caller cancels lands in
        // `verification.unresolved_symbols` instead of being read as a
        // confident negative.
        cancellation.clone(),
    );

    let references: ReferenceSites = scanned
        .into_iter()
        .map(|entry| {
            let key = (entry.input.path, entry.input.line);
            let files = entry
                .files
                .into_iter()
                .map(|file| ReferenceFile {
                    path: file.path,
                    hits: file.hits,
                    lines: file.lines,
                })
                .collect();
            (
                key,
                SymbolReferences {
                    files,
                    incomplete_reason: entry.incomplete_reason,
                },
            )
        })
        .collect();
    if !cancellation.is_cancelled()
        && references.len() == wanted.len()
        && references.keys().all(|key| wanted.contains_key(key))
        && references
            .values()
            .all(|sites| sites.incomplete_reason.is_none())
    {
        *cache.complete.lock().expect("reference cache poisoned") =
            Some((wanted, references.clone()));
    }
    references
}

// ------------------------------------------------------------ verification

fn verification_features(
    patch_symbols: &PatchSymbols,
    references: &ReferenceSites,
    analyzer: &dyn IAnalyzer,
) -> VerificationFeatures {
    let mut classifier = TestFileClassifier::default();
    let mut without_direct_test_reference = Vec::new();
    let mut unresolved_symbols = Vec::new();
    let mut changed_production_symbols = 0usize;

    for (symbol, change) in changed_target_symbols(patch_symbols) {
        let unresolved = |reason: String| UnresolvedSymbol {
            fqn: symbol.fqn.clone(),
            path: symbol.path.clone(),
            start_line: symbol.start_line,
            reason,
        };
        match symbol.is_test {
            Some(true) => continue,
            Some(false) => {}
            None => {
                unresolved_symbols.push(unresolved(
                    "test status unknown: the files that decide it are outside the scoped diff image"
                        .to_string(),
                ));
                continue;
            }
        }
        let Some(sites) = references.get(&symbol_key(symbol)) else {
            unresolved_symbols.push(unresolved(MISSING_SCAN_RESULT.to_string()));
            continue;
        };
        if let Some(reason) = &sites.incomplete_reason {
            unresolved_symbols.push(unresolved(reason.clone()));
            continue;
        }

        let mut non_test_reference_sites = 0usize;
        let mut has_test_reference = false;
        let mut undecidable: Option<String> = None;
        for site in &sites.files {
            match classifier.classify(analyzer, site) {
                TestReference::Test => has_test_reference = true,
                TestReference::NonTest => non_test_reference_sites += site.hits,
                // Not counted on either side: a site that cannot be placed is
                // not evidence of a test reference, and calling it a
                // non-test reference would be the same guess in the other
                // direction.
                TestReference::Undecidable(why) => {
                    undecidable.get_or_insert_with(|| format!("{why}: {}", site.path));
                }
            }
        }
        // An undecidable file only matters when nothing else settled the
        // question. With a test reference already found the symbol is tested
        // whatever that file holds.
        if !has_test_reference && let Some(why) = undecidable {
            unresolved_symbols.push(unresolved(why));
            continue;
        }

        changed_production_symbols += 1;
        if !has_test_reference {
            without_direct_test_reference.push(UntestedSymbol {
                fqn: symbol.fqn.clone(),
                kind: symbol.kind.clone(),
                path: symbol.path.clone(),
                start_line: symbol.start_line,
                language: symbol.language.clone(),
                change: change.to_string(),
                non_test_reference_sites,
            });
        }
    }

    without_direct_test_reference.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.start_line.cmp(&b.start_line))
    });
    unresolved_symbols.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.start_line.cmp(&b.start_line))
    });
    let untested_fraction = if changed_production_symbols == 0 {
        0.0
    } else {
        let raw = without_direct_test_reference.len() as f64 / changed_production_symbols as f64;
        (raw * 100.0).round() / 100.0
    };
    VerificationFeatures {
        changed_production_symbols,
        without_direct_test_reference,
        untested_fraction,
        unresolved_symbols,
    }
}

/// Which side of the test boundary one file's reference sites fall on.
#[derive(Debug, Clone, Copy)]
enum TestReference {
    Test,
    NonTest,
    /// Neither answer is available. The reason is a phrase the call site
    /// completes with the file it is about.
    Undecidable(&'static str),
}

/// Which side of the test boundary a file's reference sites fall on, memoized
/// per file because one file holds sites for many of the patch's symbols.
///
/// A test-like file settles it outright, by exactly the predicate a usage scan
/// uses ([`is_test_like_file`]) rather than a private path rule: a Rust sibling
/// `#[cfg(test)] mod tests` file matches no path convention at all, and only
/// that predicate's `file_is_test_only` disjunct sees it. Otherwise the file may
/// still hold an inline test region, and only the sites inside it count, so
/// each site's enclosing declaration decides.
#[derive(Default)]
struct TestFileClassifier {
    files: HashMap<String, FileTestKind>,
}

enum FileTestKind {
    /// The whole file is test code or test support: every site in it is a test
    /// reference.
    TestLike,
    /// Production by path and module structure, but holding test regions, so
    /// the site's own position decides. Retain test declaration ranges once
    /// per file, rather than hydrating declarations for every reference line.
    InlineTests(Vec<(usize, usize)>),
    /// Production, with no test region for a site to be inside.
    Production,
    /// Not a file of the target revision's project, so nothing can be asked
    /// about it.
    Unknown,
}

impl TestFileClassifier {
    fn classify(&mut self, analyzer: &dyn IAnalyzer, site: &ReferenceFile) -> TestReference {
        let path = Path::new(site.path.as_str());
        if !self.files.contains_key(&site.path) {
            let classify = || -> Result<FileTestKind, brokk_bifrost_analysis::analyzer::QueryReadIncomplete> {
                let Some(file) = analyzer.project().file_by_rel_path(path) else {
                    return Ok(FileTestKind::Unknown);
                };
                if is_test_like_file(analyzer, &file, &site.path, path_language(path))? {
                    return Ok(FileTestKind::TestLike);
                }
                if !analyzer.contains_tests(&file) {
                    return Ok(FileTestKind::Production);
                }
                let mut ranges = Vec::new();
                for unit in analyzer.get_declarations(&file) {
                    if analyzer.in_test_region(&unit)?
                        && let Some(range) = primary_range(&analyzer.ranges(&unit))
                    {
                        ranges.push((range.start_line, range.end_line));
                    }
                }
                Ok(FileTestKind::InlineTests(ranges))
            };
            match classify() {
                Ok(kind) => {
                    self.files.insert(site.path.clone(), kind);
                }
                Err(reason) => {
                    analyzer.record_query_incomplete(reason);
                    return TestReference::Undecidable("test classification unavailable");
                }
            }
        }
        let kind = &self.files[&site.path];
        match kind {
            FileTestKind::TestLike => TestReference::Test,
            FileTestKind::Production => TestReference::NonTest,
            FileTestKind::Unknown => TestReference::Undecidable(
                "the target revision's project has no such file, so its references cannot be \
                 classified",
            ),
            FileTestKind::InlineTests(ranges) => {
                assert!(
                    !site.lines.is_empty(),
                    "reference files retain source lines"
                );
                if site.lines.iter().any(|line| {
                    ranges
                        .iter()
                        .any(|(start, end)| start <= line && line <= end)
                }) {
                    TestReference::Test
                } else {
                    TestReference::NonTest
                }
            }
        }
    }
}

// ---------------------------------------------------------------- baseline

fn baseline_features(analyzed: &AnalyzedDiff) -> BaselineFeatures {
    let before = cognitive_totals(
        &analyzed.base,
        analyzed
            .result
            .patch_symbols
            .edited
            .iter()
            .map(|pair| &pair.before),
    );
    let after = cognitive_totals(
        &analyzed.target,
        analyzed
            .result
            .patch_symbols
            .edited
            .iter()
            .map(|pair| &pair.after),
    );
    BaselineFeatures {
        cognitive_before: before.total,
        cognitive_after: after.total,
        cognitive_delta: after.total as i64 - before.total as i64,
        max_cognitive_after: after.max,
    }
}

struct CognitiveTotals {
    total: u64,
    max: u32,
}

/// Cognitive complexity of one endpoint's side of the edited pairs.
///
/// The walker reports per function, while an edited symbol may be a class or a
/// module, so each measured function is attributed to the innermost edited
/// symbol whose range contains it. Innermost, not every container, is what
/// keeps a method's score from being counted again for its class.
fn cognitive_totals<'a>(
    endpoint: &EndpointAnalysis,
    symbols: impl Iterator<Item = &'a CommitSymbol>,
) -> CognitiveTotals {
    let analyzer = endpoint.analyzer();
    let mut by_path: BTreeMap<&str, Vec<&CommitSymbol>> = BTreeMap::new();
    for symbol in symbols {
        by_path
            .entry(symbol.path.as_str())
            .or_default()
            .push(symbol);
    }

    let mut per_symbol: HashMap<(&str, usize), u32> = HashMap::new();
    for (path, symbols) in &by_path {
        let Some(file) = analyzer.project().file_by_rel_path(Path::new(path)) else {
            continue;
        };
        for (unit, complexity) in analyzer.compute_cognitive_complexities(&file) {
            if unit.is_synthetic() {
                continue;
            }
            let Some(range) = primary_range(&analyzer.ranges(&unit)) else {
                continue;
            };
            let innermost = symbols
                .iter()
                .filter(|symbol| {
                    symbol.start_line <= range.start_line && range.end_line <= symbol.end_line
                })
                .min_by_key(|symbol| symbol.end_line - symbol.start_line);
            if let Some(symbol) = innermost {
                *per_symbol.entry((path, symbol.start_line)).or_default() += complexity;
            }
        }
    }
    CognitiveTotals {
        total: per_symbol.values().map(|value| u64::from(*value)).sum(),
        max: per_symbol.values().copied().max().unwrap_or(0),
    }
}

// ---------------------------------------------------------------- excluded

fn excluded_files(file_changes: &[FileChange]) -> ExcludedFiles {
    let mut binary_paths = Vec::new();
    let mut unparseable_paths = Vec::new();
    for change in file_changes {
        let Some(path) = change.path.clone().or_else(|| change.old_path.clone()) else {
            continue;
        };
        if change.is_binary {
            binary_paths.push(path);
        } else if !change.is_parseable {
            unparseable_paths.push(path);
        }
    }
    ExcludedFiles {
        binary_files: binary_paths.len(),
        unparseable_files: unparseable_paths.len(),
        binary_paths,
        unparseable_paths,
    }
}

#[cfg(test)]
mod tests {

    use crate::diff_scoring::DiffScoreResult;

    use crate::diff_scoring::ScoreDiffParams;

    use crate::diff_scoring::score_diff_at_root;

    use brokk_bifrost_core::cancellation::CancellationToken;

    use crate::diff_analysis::DiffAnalysisOptions;

    use brokk_bifrost_core::gitblob::test_repo;
    use brokk_bifrost_core::test_support::write_file as write;
    use std::fs;
    use std::path::Path;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13340: a retained diff-scoring endpoint served an obsolete score after an external Cargo config edit"
    )]
    fn retained_endpoint_revalidates_external_cargo_configuration() {
        // Both live fixtures and private revision exports must inherit this
        // config. Isolate the process temp root so parallel tests cannot read it.
        const CHILD: &str = "BIFROST_DIFF_SCORING_CONFIG_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let temp = tempfile::tempdir().unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "diff_scoring::tests::retained_endpoint_revalidates_external_cargo_configuration",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env("TMPDIR", temp.path())
                .env("TMP", temp.path())
                .env("TEMP", temp.path())
                .env("BIFROST_CACHE_ROOT", temp.path().join("cache"))
                .output()
                .unwrap();
            assert!(output.status.success(), "child failed: {output:?}");
            return;
        }
        let config = std::env::temp_dir().join(".cargo/config.toml");
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        fs::write(&config, "[build]\ntarget='x86_64-pc-windows-msvc'\n").unwrap();
        let fixture = crate::inline_project::InlineTestProject::with_language(
            brokk_bifrost_analysis::Language::Rust,
        )
        .file("Cargo.toml", MANIFEST)
        .file("src/lib.rs", "pub fn example() -> i32 { 1 }\n")
        .file(
            "tests/check.rs",
            "#[cfg(windows)]\n#[test]\nfn checks() { let _ = repro::example(); }\n",
        )
        .with_git()
        .build();
        write(
            fixture.root(),
            "src/lib.rs",
            "pub fn example() -> i64 { 2 }\n",
        );
        fixture.commit("after");
        let params = || ScoreDiffParams {
            base: Some("HEAD~1".into()),
            target: Some("HEAD".into()),
        };
        let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
        let cancellation = CancellationToken::default();
        let options = DiffAnalysisOptions::default();
        let session = super::DiffScoringSession::default();
        let score = |session: &super::DiffScoringSession| {
            session
                .score_at_root(fixture.root(), params(), &options, &cancellation, &budget)
                .unwrap()
        };
        let initial = score(&session);
        assert_eq!(
            initial.coordination.signature_change_external_caller_sites,
            1
        );
        assert_eq!(initial.verification.untested_fraction, 0.0);
        assert_eq!(session.target_build_count_for_test(), 1);
        let unchanged = score(&session);
        assert_eq!(session.target_build_count_for_test(), 1);
        assert_eq!(
            serde_json::to_value(&initial).unwrap(),
            serde_json::to_value(&unchanged).unwrap()
        );

        fs::write(&config, "[build]\ntarget='x86_64-unknown-linux-gnu'\n").unwrap();
        let retained = score(&session);
        assert_eq!(session.target_build_count_for_test(), 2);
        let fresh = score(&super::DiffScoringSession::default());
        assert_eq!(
            retained.coordination.signature_change_external_caller_sites,
            0
        );
        assert_eq!(retained.verification.untested_fraction, 1.0);
        assert_eq!(
            serde_json::to_value(&retained).unwrap(),
            serde_json::to_value(&fresh).unwrap()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "07c84cffeaef: worktree score must prepare deferred resolution"
    )]
    fn score_worktree_prepares_cold_java_resolution() {
        use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
        use brokk_bifrost_core::analyzer::project::FilesystemProject;
        use std::sync::Arc;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::write(
            root.join("Value.java"),
            "class Value { int value() { return 1; } }\n",
        )
        .unwrap();
        let repo = test_repo::init_repo(root);
        brokk_bifrost_analysis::test_support::commit_all(&repo, "base");
        fs::write(
            root.join("Value.java"),
            "class Value { int value() { return 2; } }\n",
        )
        .unwrap();
        let project = Arc::new(FilesystemProject::new(root).unwrap());
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default()).unwrap();
        let store = workspace.store().unwrap();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let count = || {
            concrete.conn.execute(|conn| {
                conn.query_row(
                    "SELECT count(*) FROM resolution_fragment_interiors",
                    [],
                    |row| row.get::<_, usize>(0),
                )
                .unwrap()
            })
        };
        assert_eq!(count(), 0);
        super::DiffScoringSession::default()
            .score_worktree(
                &workspace,
                ScoreDiffParams {
                    base: None,
                    target: None,
                },
                &DiffAnalysisOptions::default(),
                &CancellationToken::default(),
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
        assert!(count() > 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "9b551eaf8d09: cancelled worktree score must retain its incomplete result"
    )]
    fn score_worktree_cancelled_cold_java_stays_source_only() {
        use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
        use brokk_bifrost_core::analyzer::project::FilesystemProject;
        use std::sync::Arc;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::write(
            root.join("Value.java"),
            "class Value { int value() { return 1; } }\n",
        )
        .unwrap();
        let repo = test_repo::init_repo(root);
        brokk_bifrost_analysis::test_support::commit_all(&repo, "base");
        fs::write(
            root.join("Value.java"),
            "class Value { int value() { return 2; } }\n",
        )
        .unwrap();
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(FilesystemProject::new(root).unwrap()),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let concrete = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let count = || {
            concrete.conn.execute(|conn| {
                conn.query_row(
                    "SELECT count(*) FROM resolution_fragment_interiors",
                    [],
                    |row| row.get::<_, usize>(0),
                )
                .unwrap()
            })
        };
        assert_eq!(count(), 0);
        let token = CancellationToken::new();
        token.cancel();
        let score = super::DiffScoringSession::default()
            .score_worktree(
                &workspace,
                ScoreDiffParams {
                    base: None,
                    target: None,
                },
                &DiffAnalysisOptions::default(),
                &token,
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
        assert!(
            score.incomplete.iter().any(|item| item.reason
                == crate::result_incomplete::ToolResultIncompleteReason::Cancelled),
            "{score:?}"
        );
        assert_eq!(count(), 0);
    }

    const MANIFEST: &str = "[package]\nname = \"repro\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";

    /// Score the range `HEAD~1..HEAD` of a repository built by `build`, which
    /// receives the root and commits twice through `test_repo`.
    fn score_two_commits(build: impl FnOnce(&Path, &git2::Repository)) -> DiffScoreResult {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        build(dir.path(), &repo);
        drop(repo);
        score_diff_at_root(
            dir.path(),
            ScoreDiffParams {
                base: Some("HEAD~1".to_string()),
                target: Some("HEAD".to_string()),
            },
            &DiffAnalysisOptions::default(),
            &CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .expect("score_diff failed")
    }

    /// A committed TypeScript base is a path-restricted image whose source
    /// inventory is incomplete, so the full-file graph cannot prove that
    /// `makeThing` was not already called. The added call stays a best-effort
    /// feature, and the score must say that it rests on an incomplete graph.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17723: score_diff summed call-edge deltas from an incomplete call graph without reporting incompleteness"
    )]
    fn call_weights_from_an_incomplete_call_graph_are_reported_incomplete() {
        let score = score_two_commits(|root, repo| {
            write(root, "package.json", "{\"name\": \"repro\"}\n");
            write(
                root,
                "pkgb/other.ts",
                "export function makeThing(x: number): number { return x; }\n",
            );
            write(
                root,
                "a.ts",
                "function helper(): number { return 1; }\n\
                 export function caller(): number { return helper(); }\n",
            );
            test_repo::commit_all(repo, "base");
            write(
                root,
                "a.ts",
                "import { makeThing } from './pkgb/other';\n\n\
                 function helper(): number { return 1; }\n\
                 export function caller(): number { return helper() + makeThing(2); }\n",
            );
            test_repo::commit_all(repo, "target");
        });
        assert_eq!(
            score.coordination.added_call_weight, 1,
            "the best-effort added call is kept: {:?}",
            score.coordination
        );
        let gaps: Vec<_> = score
            .incomplete
            .iter()
            .filter(|entry| {
                entry.detail.as_deref().is_some_and(|detail| {
                    detail.starts_with("call graph incomplete")
                        && detail.contains("source_inventory_incomplete")
                })
            })
            .collect();
        assert_eq!(gaps.len(), 1, "{:?}", score.incomplete);
        assert_eq!(
            gaps[0].reason,
            crate::result_incomplete::ToolResultIncompleteReason::SemanticEvidenceIncomplete
        );
    }

    /// Two edited production functions in the same crate, one of which a test
    /// calls. Only the other may be reported as lacking a direct test
    /// reference; reporting both would make the feature a restatement of "this
    /// symbol was edited".
    #[test]
    #[ignore = "finds real bug: the native Rust usage scan reports UnverifiedAbsent for both symbols, so semantic enumeration never completes and no coverage verdict is reachable, owned by R6.2 native scan completeness"]
    fn only_the_symbol_without_a_test_reference_is_reported_untested() {
        // The two names must not share a substring: an earlier revision of
        // this test called them `tested_fn` and `untested_fn` and passed its
        // "must not be reported" assertion for the wrong reason, because
        // `"untested_fn".contains("tested_fn")`.
        let covered = "pub fn covered() -> i32 {\n    VALUE\n}\n\n\
                       #[cfg(test)]\nmod tests {\n    use super::covered;\n\n    \
                       #[test]\n    fn exercises_it() {\n        \
                       assert_eq!(covered(), VALUE);\n    }\n}\n";
        let score = score_two_commits(|root, repo| {
            write(root, "Cargo.toml", MANIFEST);
            write(root, "src/lib.rs", "pub mod covered;\npub mod bare;\n");
            write(root, "src/covered.rs", &covered.replace("VALUE", "1"));
            write(root, "src/bare.rs", "pub fn bare() -> i32 {\n    1\n}\n");
            test_repo::commit_all(repo, "commit 1");

            write(root, "src/covered.rs", &covered.replace("VALUE", "2"));
            write(root, "src/bare.rs", "pub fn bare() -> i32 {\n    2\n}\n");
            test_repo::commit_all(repo, "commit 2");
        });

        let untested: Vec<&str> = score
            .verification
            .without_direct_test_reference
            .iter()
            .map(|symbol| symbol.fqn.as_str())
            .collect();
        assert!(
            score.verification.unresolved_symbols.is_empty(),
            "both symbols must resolve, got {:?}",
            score.verification.unresolved_symbols
        );
        assert_eq!(
            score.verification.changed_production_symbols, 2,
            "control: both edited functions are production symbols, got {:?}",
            score.verification
        );
        assert!(
            untested.iter().any(|fqn| fqn.ends_with("bare")),
            "the function no test calls must be reported, got {untested:?} from {:?}",
            score.verification
        );
        assert!(
            !untested.iter().any(|fqn| fqn.ends_with("covered")),
            "the function a test calls must NOT be reported, got {untested:?} from {:?}",
            score.verification
        );
        assert!(
            score.verification.untested_fraction > 0.0
                && score.verification.untested_fraction < 1.0,
            "one of two changed production symbols is untested, got {:?}",
            score.verification
        );
    }

    #[test]
    fn signature_change_reports_a_caller_in_an_unchanged_file() {
        let score = score_two_commits(|root, repo| {
            write(root, "Cargo.toml", MANIFEST);
            write(root, "src/lib.rs", "pub mod core_ops;\npub mod client;\n");
            write(
                root,
                "src/core_ops.rs",
                "pub fn compute(x: i32) -> i32 {\n    x + 1\n}\n",
            );
            write(
                root,
                "src/client.rs",
                "use crate::core_ops::compute;\n\npub fn run() -> i32 {\n    compute(1)\n}\n",
            );
            test_repo::commit_all(repo, "commit 1");

            write(
                root,
                "src/core_ops.rs",
                "pub fn compute(x: i32, y: i32) -> i32 {\n    x + y\n}\n",
            );
            test_repo::commit_all(repo, "commit 2");
        });

        // The scoped endpoint image contains only the changed non-root file,
        // so no target root reaches it and test status is unavailable (#11385).
        assert!(score.verification.unresolved_symbols.iter().any(|symbol| {
            symbol.fqn.ends_with("compute")
                && symbol.reason.contains("test status unknown")
                && symbol
                    .reason
                    .contains("the files that decide it are outside the scoped diff image")
        }));
        assert_eq!(
            score.geometry.signature_changes, 1,
            "control: adding a parameter is one signature change, got {:?}",
            score.geometry
        );
        let entry = score
            .coordination
            .external_callers_by_signature_change
            .iter()
            .find(|entry| entry.fqn.contains("compute"))
            .unwrap_or_else(|| {
                panic!(
                    "no signature-change entry for compute in {:?}",
                    score.coordination.external_callers_by_signature_change
                )
            });
        assert!(
            entry
                .external_caller_files
                .contains(&"src/client.rs".to_string()),
            "the unchanged caller file must be reported, got {entry:?}"
        );
        assert!(
            entry.external_caller_sites >= 1,
            "the unchanged caller's call site must be counted, got {entry:?}"
        );
        assert!(
            score.coordination.signature_change_external_caller_sites >= 1
                && score.coordination.max_external_callers_per_signature_change >= 1,
            "the totals must reflect the per-change entry, got {:?}",
            score.coordination
        );
    }

    #[test]
    fn changed_symbols_with_shared_end_line_keep_distinct_references() {
        let score = score_two_commits(|root, repo| {
            write(root, "Cargo.toml", MANIFEST);
            write(root, "src/lib.rs", "pub mod core;\npub mod client;\n");
            write(
                root,
                "src/core.rs",
                "pub fn outer(x: i32) -> i32 {\n    x\n} pub fn sibling() -> i32 { 1 }\n",
            );
            write(
                root,
                "src/client.rs",
                "use crate::core::outer;\npub fn run() -> i32 { outer(1) }\n",
            );
            test_repo::commit_all(repo, "base");
            write(
                root,
                "src/core.rs",
                "pub fn outer(x: i32, y: i32) -> i32 {\n    x + y\n} pub fn sibling() -> i32 { 2 }\n",
            );
            // Scoped endpoint images hold only changed files; without a target root,
            // module ancestry is unavailable (#11385). Touch the parent to retain
            // production evidence and exercise the original reference behavior.
            write(
                root,
                "src/lib.rs",
                "pub mod core;\npub mod client;\n// endpoint context\n",
            );
            test_repo::commit_all(repo, "target");
        });
        let entry = score
            .coordination
            .external_callers_by_signature_change
            .iter()
            .find(|entry| entry.fqn.ends_with("outer"))
            .expect("outer signature change");
        assert_eq!(entry.external_caller_files, ["src/client.rs"]);
        assert_eq!(entry.external_caller_sites, 1);
        assert!(entry.incomplete_reason.is_none(), "{entry:?}");
        assert_eq!(score.verification.changed_production_symbols, 2);
        assert_eq!(score.verification.without_direct_test_reference.len(), 2);
        assert!(
            score
                .verification
                .without_direct_test_reference
                .iter()
                .any(|symbol| symbol.fqn.ends_with("sibling")),
            "{:?}",
            score.verification
        );
    }

    #[test]
    fn final_java_method_is_not_dispatch_extensible() {
        let score = score_two_commits(|root, repo| {
            write(
                root,
                "Example.java",
                "class Example {\n  int open() { return 1; }\n  final int closed() { return 1; }\n}\n",
            );
            test_repo::commit_all(repo, "base");
            write(
                root,
                "Example.java",
                "class Example {\n  int open() { return 2; }\n  final int closed() { return 2; }\n}\n",
            );
            test_repo::commit_all(repo, "target");
        });
        assert_eq!(
            score.coordination.dispatch_extensible_edited_symbols, 1,
            "{:?}",
            score.coordination
        );
    }

    #[test]
    fn production_caller_does_not_count_as_direct_test_reference() {
        let score = score_two_commits(|root, repo| {
            write(
                root,
                "app.py",
                "# Example module.\n\ndef target(value):\n    return value\n",
            );
            write(
                root,
                "caller.py",
                "from app import target\n\ndef caller():\n    return target(1)\n",
            );
            test_repo::commit_all(repo, "base");
            write(
                root,
                "app.py",
                "# Example module.\n\ndef target(value):\n    return value + 1\n",
            );
            test_repo::commit_all(repo, "target");
        });
        let entry = score
            .verification
            .without_direct_test_reference
            .iter()
            .find(|entry| entry.fqn.ends_with("target"))
            .unwrap_or_else(|| {
                panic!(
                    "production-only target is untested: {:?}",
                    score.verification
                )
            });
        assert_eq!(entry.non_test_reference_sites, 1);
        assert!(
            score
                .verification
                .unresolved_symbols
                .iter()
                .all(|entry| !entry.fqn.ends_with("target")),
            "{:?}",
            score.verification
        );
    }

    #[test]
    fn cognitive_max_belongs_to_one_edited_method() {
        let score = score_two_commits(|root, repo| {
            write(
                root,
                "example.py",
                "class Example:\n    def first(self, x):\n        return x\n\n    def second(self, x, y):\n        return x + y\n",
            );
            test_repo::commit_all(repo, "base");
            write(
                root,
                "example.py",
                "class Example:\n    def first(self, x):\n        if x:\n            return x\n        return 0\n\n    def second(self, x, y):\n        if x:\n            if y:\n                return x + y\n        return 0\n",
            );
            test_repo::commit_all(repo, "target");
        });
        assert!(score.geometry.edited_symbols >= 3, "{:?}", score.geometry);
        assert!(
            score.baseline.max_cognitive_after > 0,
            "{:?}",
            score.baseline
        );
        assert!(
            u64::from(score.baseline.max_cognitive_after) < score.baseline.cognitive_after,
            "{:?}",
            score.baseline
        );
    }

    #[test]
    fn a_relocated_symbol_is_judged_by_verification_exactly_once() {
        fn seed(root: &Path, repo: &git2::Repository) {
            write(root, "Cargo.toml", MANIFEST);
            write(root, "src/lib.rs", "pub mod shipping;\n");
            write(
                root,
                "src/shipping.rs",
                "pub fn compute_rate(units: i32) -> i32 {\n    units * 2\n}\n",
            );
            test_repo::commit_all(repo, "commit 1");
        }
        fn rename_to_billing(root: &Path, repo: &git2::Repository, body: &str) {
            fs::remove_file(root.join("src/shipping.rs")).unwrap();
            write(root, "src/lib.rs", "pub mod billing;\n");
            write(root, "src/billing.rs", body);
            test_repo::commit_all(repo, "commit 2");
        }
        let untested_rates = |score: &DiffScoreResult| -> Vec<(String, String)> {
            score
                .verification
                .without_direct_test_reference
                .iter()
                .filter(|symbol| symbol.fqn.ends_with("compute_rate"))
                .map(|symbol| (symbol.fqn.clone(), symbol.change.clone()))
                .collect()
        };

        let renamed = score_two_commits(|root, repo| {
            seed(root, repo);
            rename_to_billing(
                root,
                repo,
                "pub fn compute_rate(units: i32) -> i32 {\n    units * 2\n}\n",
            );
        });
        assert!(
            renamed.geometry.moved_symbols >= 1,
            "control: renaming the module relocates compute_rate, got {:?}",
            renamed.geometry
        );
        assert!(
            renamed.verification.unresolved_symbols.is_empty(),
            "the relocated symbol resolves at its new location, got {:?}",
            renamed.verification
        );
        assert_eq!(
            untested_rates(&renamed),
            vec![(
                "repro.billing.compute_rate".to_string(),
                "moved".to_string()
            )],
            "the relocated symbol must be judged, under the label that explains \
             why it is here: only the moved list holds it, because no hunk \
             touched its body. Got {:?}",
            renamed.verification
        );

        let renamed_and_edited = score_two_commits(|root, repo| {
            seed(root, repo);
            rename_to_billing(
                root,
                repo,
                "pub fn compute_rate(units: i32) -> i32 {\n    units * 3\n}\n",
            );
        });
        assert_eq!(
            untested_rates(&renamed_and_edited),
            vec![(
                "repro.billing.compute_rate".to_string(),
                "edited".to_string()
            )],
            "a symbol that both moved and was edited is in two patch-symbol \
             lists and must be reported once, under the first label that claims \
             it. Got {:?}",
            renamed_and_edited.verification
        );
        assert_eq!(
            renamed_and_edited.verification.changed_production_symbols,
            renamed.verification.changed_production_symbols,
            "and must be counted once: editing the relocated body cannot add a \
             production symbol. Got {:?} vs {:?}",
            renamed_and_edited.verification,
            renamed.verification
        );
    }

    #[test]
    fn binary_and_unparseable_changes_are_excluded_from_the_shape_features() {
        let score = score_two_commits(|root, repo| {
            write(root, "Cargo.toml", MANIFEST);
            write(root, "src/lib.rs", "pub fn only() -> i32 {\n    1\n}\n");
            test_repo::commit_all(repo, "commit 1");

            write(root, "src/lib.rs", "pub fn only() -> i32 {\n    2\n}\n");
            write(root, "docs/notes.md", "# notes\n");
            write(root, "assets/logo.bin", "\u{0}\u{1}\u{0}\u{2}binary\u{0}");
            test_repo::commit_all(repo, "commit 2");
        });

        assert_eq!(
            score.excluded.binary_paths,
            vec!["assets/logo.bin".to_string()],
            "control: git must see the NUL bytes as binary content, got {:?}",
            score.excluded
        );
        assert_eq!(
            score.excluded.unparseable_paths,
            vec!["docs/notes.md".to_string()],
            "control: no analyzer claims .md, got {:?}",
            score.excluded
        );
        assert_eq!(
            score.geometry.production_files_changed, 1,
            "only the source file can be measured, got {:?}",
            score.geometry
        );
        assert_eq!(
            score.geometry.directories_changed, 1,
            "the excluded files' directories are not changed production \
             directories, got {:?}",
            score.geometry
        );
        assert_eq!(
            score.geometry.edit_clusters, 1,
            "one measurable file is one cluster, got {:?}",
            score.geometry
        );
        assert_eq!(
            (
                score.geometry.mean_directory_distance,
                score.geometry.max_directory_distance
            ),
            (0.0, 0),
            "an unmeasurable file is not a place the edit is dispersed to, got {:?}",
            score.geometry
        );
        assert!(
            score.geometry.insertions > 0,
            "line counts are Git's and still cover every changed file, got {:?}",
            score.geometry
        );
    }

    #[test]
    fn changed_sibling_files_have_one_cluster_and_two_directory_steps() {
        let score = score_two_commits(|root, repo| {
            write(root, "Cargo.toml", MANIFEST);
            write(root, "src/a/left.rs", "pub fn left() -> i32 { 1 }\n");
            write(root, "src/b/right.rs", "pub fn right() -> i32 { 1 }\n");
            test_repo::commit_all(repo, "base");
            write(root, "src/a/left.rs", "pub fn left() -> i32 { 2 }\n");
            write(root, "src/b/right.rs", "pub fn right() -> i32 { 2 }\n");
            test_repo::commit_all(repo, "target");
        });
        assert_eq!(score.geometry.production_files_changed, 2);
        assert_eq!(score.geometry.max_directory_distance, 2);
        assert_eq!(score.geometry.mean_directory_distance, 2.0);
        assert_eq!(score.geometry.edit_clusters, 2);
    }

    #[test]
    fn changed_files_in_one_directory_form_one_cluster() {
        let score = score_two_commits(|root, repo| {
            write(root, "Cargo.toml", MANIFEST);
            write(root, "src/left.rs", "pub fn left() -> i32 { 1 }\n");
            write(root, "src/right.rs", "pub fn right() -> i32 { 1 }\n");
            test_repo::commit_all(repo, "base");
            write(root, "src/left.rs", "pub fn left() -> i32 { 2 }\n");
            write(root, "src/right.rs", "pub fn right() -> i32 { 2 }\n");
            test_repo::commit_all(repo, "target");
        });
        assert_eq!(score.geometry.production_files_changed, 2);
        assert_eq!(score.geometry.edit_clusters, 1);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18752: b87f3cc025c speculative same-stem sibling created a false main.ts -> lib/worker.js scoring edge (#18697 review r4)"
    )]
    fn typescript_import_does_not_connect_runtime_sibling() {
        let score = score_two_commits(|root, repo| {
            write(
                root,
                "client/main.ts",
                "import { run } from '../lib/worker.ts';\nexport const x = run();\n",
            );
            write(
                root,
                "lib/worker.ts",
                "export function run() { return 1; }\n",
            );
            write(
                root,
                "lib/worker.js",
                "export function other() { return 1; }\n",
            );
            test_repo::commit_all(repo, "base");
            write(
                root,
                "client/main.ts",
                "import { run } from '../lib/worker.ts';\nexport const x = run() + 1;\n",
            );
            write(
                root,
                "lib/worker.js",
                "export function other() { return 2; }\n",
            );
            test_repo::commit_all(repo, "target");
        });
        assert_eq!(score.geometry.production_files_changed, 2);
        assert_eq!(score.geometry.edit_clusters, 2, "{:?}", score.geometry);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18752: c3a16e9f68e missed a scoring edge from JavaScript to TypeScript"
    )]
    fn javascript_import_connects_typescript_target() {
        let score = score_two_commits(|root, repo| {
            write(
                root,
                "client/main.js",
                "import { run } from '../lib/worker.ts';\nexport const x = run();\n",
            );
            write(
                root,
                "lib/worker.ts",
                "export function run() { return 1; }\n",
            );
            test_repo::commit_all(repo, "base");
            write(
                root,
                "client/main.js",
                "import { run } from '../lib/worker.ts';\nexport const x = run() + 1;\n",
            );
            write(
                root,
                "lib/worker.ts",
                "export function run() { return 2; }\n",
            );
            test_repo::commit_all(repo, "target");
        });
        assert_eq!(score.geometry.production_files_changed, 2);
        assert_eq!(score.geometry.edit_clusters, 1, "{:?}", score.geometry);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18752: 60eb8120787 lost the scoring edge for a CommonJS package"
    )]
    fn unresolved_commonjs_package_connects_changed_member() {
        let score = score_two_commits(|root, repo| {
            write(
                root,
                "client/main.js",
                "const value = require('../pkg');\nexport const x = value;\n",
            );
            write(root, "pkg/package.json", "{\"main\":\"entry.cjs\"}\n");
            write(root, "pkg/entry.cjs", "module.exports = 1;\n");
            write(root, "pkg/index.js", "module.exports = 'fallback';\n");
            test_repo::commit_all(repo, "base");
            write(
                root,
                "client/main.js",
                "const value = require('../pkg');\nexport const x = value + 1;\n",
            );
            write(root, "pkg/entry.cjs", "module.exports = 2;\n");
            test_repo::commit_all(repo, "target");
        });
        assert_eq!(score.geometry.production_files_changed, 2);
        assert_eq!(score.geometry.edit_clusters, 1, "{:?}", score.geometry);
    }

    #[test]
    fn python_file_import_connects_changed_files_in_different_directories() {
        let score = score_two_commits(|root, repo| {
            write(
                root,
                "client/consumer.py",
                "from provider.value import value\n\ndef run():\n    return value()\n",
            );
            write(root, "provider/value.py", "def value():\n    return 1\n");
            test_repo::commit_all(repo, "base");
            write(
                root,
                "client/consumer.py",
                "from provider.value import value\n\ndef run():\n    return value() + 1\n",
            );
            write(root, "provider/value.py", "def value():\n    return 2\n");
            test_repo::commit_all(repo, "target");
        });
        assert_eq!(score.geometry.production_files_changed, 2);
        assert_eq!(score.geometry.edit_clusters, 1, "{:?}", score.geometry);
    }

    #[test]
    fn python_package_import_connects_changed_package_member() {
        let score = score_two_commits(|root, repo| {
            write(
                root,
                "client.py",
                "import package\n\ndef run():\n    return package.member.value()\n",
            );
            write(root, "package/__init__.py", "from . import member\n");
            write(root, "package/member.py", "def value():\n    return 1\n");
            test_repo::commit_all(repo, "base");
            write(
                root,
                "client.py",
                "import package\n\ndef run():\n    return package.member.value() + 1\n",
            );
            write(root, "package/member.py", "def value():\n    return 2\n");
            test_repo::commit_all(repo, "target");
        });
        assert_eq!(score.geometry.production_files_changed, 2);
        assert_eq!(score.geometry.edit_clusters, 1, "{:?}", score.geometry);
    }

    #[test]
    fn twice_mounted_rust_function_counts_once_in_cognitive_totals() {
        const LIB: &str = "#[path = \"shared.rs\"]\nmod api;\n#[path = \"shared.rs\"]\nmod alt;\n";
        const SHARED: &str =
            "pub fn gate(a: bool, b: bool) -> u32 {\n    if a && b { 1 } else { 0 }\n}\n";

        // The analyzer reports one physical entry for the one declaration.
        let fixture = brokk_bifrost_analysis::test_support::AnalyzerFixture::new(&[
            ("Cargo.toml", MANIFEST),
            ("src/lib.rs", LIB),
            ("src/shared.rs", SHARED),
        ]);
        let analyzer = fixture.analyzer.analyzer();
        let file = analyzer
            .project()
            .file_by_rel_path(Path::new("src/shared.rs"))
            .expect("shared.rs");
        let scores = analyzer.compute_cognitive_complexities(&file);
        assert_eq!(scores.len(), 1, "{scores:?}");

        // `if` plus the `&&` sequence is 2, once -- not 4.
        let score = score_two_commits(|root, repo| {
            write(root, "Cargo.toml", MANIFEST);
            write(root, "src/lib.rs", LIB);
            write(
                root,
                "src/shared.rs",
                "pub fn gate(a: bool, b: bool) -> u32 { 0 }\n",
            );
            test_repo::commit_all(repo, "base");
            write(root, "src/shared.rs", SHARED);
            test_repo::commit_all(repo, "target");
        });
        assert_eq!(score.baseline.cognitive_before, 0, "{:?}", score.baseline);
        assert_eq!(score.baseline.cognitive_after, 2, "{:?}", score.baseline);
    }

    #[test]
    fn cognitive_baseline_uses_preimage_of_changed_function() {
        let score = score_two_commits(|root, repo| {
            write(root, "Cargo.toml", MANIFEST);
            write(root, "src/lib.rs", "pub fn choose(x: i32) -> i32 { x }\n");
            test_repo::commit_all(repo, "base");
            write(
                root,
                "src/lib.rs",
                "pub fn choose(x: i32) -> i32 { if x > 0 { x } else { 0 } }\n",
            );
            test_repo::commit_all(repo, "target");
        });
        assert!(
            score.baseline.cognitive_after > score.baseline.cognitive_before,
            "{:?}",
            score.baseline
        );
        assert_eq!(
            score.baseline.cognitive_delta,
            score.baseline.cognitive_after as i64 - score.baseline.cognitive_before as i64
        );
    }

    #[test]
    fn score_diff_observes_caller_cancellation() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        write(dir.path(), "answer.py", "def answer():\n    return 1\n");
        test_repo::commit_all(&repo, "base");
        write(dir.path(), "answer.py", "def answer():\n    return 2\n");
        test_repo::commit_all(&repo, "target");
        let cancellation = CancellationToken::default();
        cancellation.cancel();
        let result = score_diff_at_root(
            dir.path(),
            ScoreDiffParams {
                base: Some("HEAD~1".into()),
                target: Some("HEAD".into()),
            },
            &DiffAnalysisOptions::default(),
            &cancellation,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        );
        let score = result.expect("score diff reports incomplete symbols");
        assert!(
            score
                .verification
                .unresolved_symbols
                .iter()
                .any(|symbol| symbol.reason.contains("cancelled")),
            "cancelled scan must be marked unresolved: {:?}",
            score.verification
        );
    }

    #[test]
    fn score_diff_cancelled_cold_rust_reports_incomplete_without_backfill() {
        use brokk_bifrost_analysis::analyzer::{Language, WorkspaceAnalyzer};
        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
        use brokk_bifrost_core::analyzer::project::FilesystemProject;
        use std::sync::Arc;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let repo = test_repo::init_repo(&root);
        write(&root, "Cargo.toml", MANIFEST);
        write(&root, "src/lib.rs", "pub fn answer() -> i32 { 1 }\n");
        test_repo::commit_all(&repo, "base");
        write(&root, "src/lib.rs", "pub fn answer() -> i32 { 2 }\n");
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(FilesystemProject::new(&root).unwrap()),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let snapshot = workspace
            .analyzer()
            .selected_workspace_snapshots_for_reads()
            .unwrap()["rust"]
            .clone();
        let rust_fragments = || {
            store.conn.execute(|conn| {
                conn.query_row(
                    "SELECT count(*) FROM resolution_fragment_interiors WHERE lang='rust'",
                    [],
                    |row| row.get::<_, usize>(0),
                )
                .unwrap()
            })
        };
        assert!(!store.rust_resolution_context_ready(&snapshot).unwrap());
        assert_eq!(rust_fragments(), 0);
        let live = CancellationToken::new();
        let pinned = workspace.pin_current_view(&live).unwrap();
        let token = CancellationToken::new();
        token.cancel();
        let score = super::DiffScoringSession::default()
            .score_worktree(
                &workspace,
                ScoreDiffParams {
                    base: None,
                    target: None,
                },
                &DiffAnalysisOptions::default(),
                &token,
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
        assert!(
            score.incomplete.iter().any(|item| item.reason
                == crate::result_incomplete::ToolResultIncompleteReason::Cancelled),
            "{score:?}"
        );
        assert!(!store.rust_resolution_context_ready(&snapshot).unwrap());
        assert_eq!(rust_fragments(), 0);
        assert!(matches!(
            pinned
                .analyzer()
                .ensure_resolution_for_languages(&[Language::Rust], &live, &live)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::NotPrepared { .. }
        ));
    }
}
