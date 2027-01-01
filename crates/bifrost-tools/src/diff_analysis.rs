use brokk_bifrost_analysis::analyzer::correspondence::declarations::DeclarationCorrespondence;
use brokk_bifrost_core::analyzer::project::{
    BoundedTreeOmission, WorkspaceFileOmission, WorkspaceFileOmissionReason,
};

use brokk_bifrost_analysis::analyzer::correspondence::declarations::DeclarationCorrespondenceBuilder;

use brokk_bifrost_analysis::analyzer::correspondence::declarations::selected_indexed_source;

use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
use brokk_bifrost_analysis::analyzer::multi_analyzer::{MultiAnalyzer, resolve_analyzer};

use brokk_bifrost_analysis::analyzer::correspondence::CorrespondenceLimits;

use brokk_bifrost_analysis::analyzer::correspondence::ObjectName;

use brokk_bifrost_analysis::analyzer::correspondence::RevisionEndpoint;

use brokk_bifrost_analysis::analyzer::correspondence::WorkspaceScope;

use brokk_bifrost_core::analyzer::test_paths;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::UsageEcosystem;

use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

use brokk_bifrost_core::analyzer::model::CodeUnit;
use brokk_bifrost_core::analyzer::model::CodeUnitType;

use brokk_bifrost_core::analyzer::model::DeclarationId;

use brokk_bifrost_analysis::analyzer::workspace::DependencyPackEcosystem;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::query_token::QueryToken;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::RevisionBlobIdentities;

use brokk_bifrost_analysis::analyzer::packs_document::{
    WorkspaceActivationSources, activate_workspace_semantic_sources,
    load_workspace_packs_config_for_project, shipped_semantic_packs_pending,
};

use brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext;

use brokk_bifrost_analysis::analyzer::workspace::PinnedTreeView;

use brokk_bifrost_analysis::analyzer::workspace::SharedAnalyzerCache;

use brokk_bifrost_analysis::analyzer::workspace::WorkspaceProjectionLease;

use brokk_bifrost_core::gitblob::resolve_default_branch_ref;

use brokk_bifrost_core::profiling;

use crate::searchtools::scan_usages::UsageGraphCallSite;

use crate::searchtools::scan_usages::UsageGraphEdge;

use crate::searchtools::scan_usages::UsageGraphIncompleteReason;

use crate::searchtools::scan_usages::UsageGraphNode;

use crate::searchtools::scan_usages::UsageGraphParams;

use crate::searchtools::scan_usages::UsageGraphResult;

use crate::searchtools::scan_usages::UsageGraphTruncatedSymbol;

use crate::searchtools::scan_usages::declaration_test_status;

use crate::searchtools::scan_usages::is_test_like_file;

use crate::searchtools::scan_usages::unavailable_graph;

use crate::searchtools::scan_usages::{ensure_resolution_of_languages, usage_graph_at_lines};

use crate::searchtools::scan_usages::usage_graph_with_cancellation;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::analyzer::project::FileSetProject;

use brokk_bifrost_core::analyzer::project::FilesystemProject;

use brokk_bifrost_core::analyzer::model::ImportInfo;

use brokk_bifrost_core::analyzer::project::Project;

use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
use brokk_bifrost_core::analyzer::tree_identity::{
    HostExternalContext, LogicalRepoId, TreeLogicalRoot,
};
use brokk_bifrost_core::contained_read::ContainedRoot;
use brokk_bifrost_core::text_utils::{compute_line_starts, find_line_index_for_offset};

use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
use brokk_bifrost_analysis::revision_input::image::EphemeralOdbDir;
use brokk_bifrost_analysis::revision_input::image::bounded_listing;
use brokk_bifrost_analysis::revision_input::image::build_with_revision_projection;
pub(crate) use brokk_bifrost_analysis::revision_input::image::is_regular_file_mode;
use brokk_bifrost_analysis::revision_input::image::{
    RevisionImageProject, RevisionObjectDatabase, safe_tree_entry_path,
};
use brokk_bifrost_analysis::revision_input::{GitRevision, resolve_commit, resolve_git_revision};
pub use brokk_bifrost_analysis::revision_input::{
    RevisionExport, RevisionSubtree, RevisionWorkspace, changed_buffer_ranges, export_revision,
    resolve_revision_subtree, worktree_paths_match_head, worktree_tracked_content_is_tree,
};
use brokk_bifrost_core::analyzer::store_error::StoreError;
use git2::{
    Delta, DiffFormat, DiffOptions, ObjectType, Oid, Repository, TreeWalkMode, TreeWalkResult,
};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

/// Endpoint label reported for the uncommitted working tree.
pub const WORKTREE_ENDPOINT: &str = "worktree";

/// Parameters for `analyze_diff`.
///
/// Both endpoints are optional; see [`resolve_endpoints`] for the resolution
/// table. `{}` means "merge base of HEAD and the default branch vs the working
/// tree".
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AnalyzeDiffParams {
    /// Revspec of the "before" endpoint. Defaults to the first parent of
    /// `target` when `target` is a commit. For the implicit working-tree target,
    /// it defaults to the merge base of `HEAD` and the default branch advertised
    /// by `refs/remotes/origin/HEAD`, falling back to `HEAD` when unavailable.
    #[serde(default)]
    pub base: Option<String>,
    /// Revspec of the "after" endpoint. Omitted means the working tree.
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default = "default_include_tests")]
    pub include_tests: bool,
    /// Reference-site scope. Selected lines do not prove whole-caller deltas.
    #[serde(default)]
    pub call_edges: DiffCallEdges,
}

#[derive(
    Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DiffCallEdges {
    #[default]
    ChangedLines,
    ChangedFiles,
    Omit,
}

#[derive(Debug, Clone, Copy, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DiffCallStatus {
    Complete,
    Incomplete,
    Omitted,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct DiffCallEndpoint {
    pub complete: bool,
    pub incomplete_reasons: Vec<UsageGraphIncompleteReason>,
}

/// Completion refers only to the named site scope; omitted facts are not empty
/// complete call relations. `score_diff` always requests changed-file facts.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct DiffCallAnalysis {
    pub scope: DiffCallEdges,
    pub status: DiffCallStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base: Option<DiffCallEndpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<DiffCallEndpoint>,
}

impl DiffCallAnalysis {
    fn omitted() -> Self {
        Self {
            scope: DiffCallEdges::Omit,
            status: DiffCallStatus::Omitted,
            base: None,
            target: None,
        }
    }

    fn from_graphs(
        scope: DiffCallEdges,
        before: &UsageGraphResult,
        after: &UsageGraphResult,
    ) -> Self {
        let endpoint = |graph: &UsageGraphResult| DiffCallEndpoint {
            complete: graph.complete,
            incomplete_reasons: graph.incomplete_reasons.clone(),
        };
        Self {
            scope,
            status: if before.complete && after.complete {
                DiffCallStatus::Complete
            } else {
                DiffCallStatus::Incomplete
            },
            base: Some(endpoint(before)),
            target: Some(endpoint(after)),
        }
    }
}

/// Endpoint selectors shared by diff-derived tools.
#[derive(Debug, Clone, Default)]
pub struct DiffEndpointParams {
    pub base: Option<String>,
    pub target: Option<String>,
}

impl From<&AnalyzeDiffParams> for DiffEndpointParams {
    fn from(params: &AnalyzeDiffParams) -> Self {
        Self {
            base: params.base.clone(),
            target: params.target.clone(),
        }
    }
}

/// Trusted host configuration for immutable `analyze_diff` endpoints.
///
/// This deliberately is not deserializable from tool arguments: the directory
/// is a Git object database selected by the process host, not by an MCP caller.
/// The same holds for the approval authority and the semantic model setting.
#[derive(Debug, Clone, Default)]
pub struct DiffAnalysisOptions {
    pub snapshot_object_dir: Option<PathBuf>,
    /// The host's pack approval authority. `None` approves no first-party pack.
    pub host_activation: Option<Arc<HostActivationContext>>,
    /// Why no endpoint may activate semantic models, when the host's settings
    /// select a source that a diff does not read.
    pub semantic_models_refused: Option<String>,
    /// Whether an endpoint activates its committed `.bifrost/semantic-models`.
    pub workspace_semantic_models: bool,
}

fn default_include_tests() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct DiffAnalysisResult {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<crate::result_incomplete::ToolResultIncomplete>,

    pub call_analysis: DiffCallAnalysis,
    pub endpoints: DiffEndpoints,
    pub file_changes: Vec<FileChange>,
    pub patch_symbols: PatchSymbols,
    pub dependency_symbols: Vec<CommitSymbol>,
    pub import_changes: Vec<ImportChange>,
    /// The call-edge changes left over after every patch symbol took the edges
    /// it calls, such as an untouched function in a changed file whose callee
    /// resolution moved under it. A caller that appears anywhere in
    /// `patch_symbols` reports its callee deltas there instead.
    pub unattributed_call_edge_changes: Vec<CallEdgeChange>,
    pub large_callsite_symbols: Vec<LargeCallsiteSymbol>,
}

/// Resolved diff endpoints. Fields are a full commit hash, `tree:<full hash>`,
/// or the literal [`WORKTREE_ENDPOINT`].
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct DiffEndpoints {
    pub base: String,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct FileChange {
    /// Preimage path, present only when it differs from `path` (a rename or a
    /// copy). Absent for a deletion, whose only path is `path`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Closed set, produced by [`delta_status`]: `added`, `deleted`,
    /// `modified`, `renamed`, `copied`, `typechange`, `conflicted`, `unknown`.
    /// A never-committed file in a working-tree diff reports `added`.
    pub status: String,
    /// Added lines, with `git diff --numstat` semantics: the count of `+` lines
    /// in the patch, so a pure rename reports 0 and `is_binary` reports 0.
    pub insertions: usize,
    /// Removed lines, with `git diff --numstat` semantics; see `insertions`.
    pub deletions: usize,
    /// Git treated the content as binary, so it emitted no line-level hunks.
    /// `insertions` and `deletions` are then both 0 -- the same information
    /// `git diff --numstat` spells as `-  -`.
    pub is_binary: bool,
    pub is_test: bool,
    pub is_parseable: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord, schemars::JsonSchema)]
pub struct CommitSymbol {
    pub fqn: String,
    pub name: String,
    pub kind: String,
    pub signature: String,
    pub path: String,
    pub start_line: usize,
    pub end_line: usize,
    pub language: String,
    /// null when test classification was unavailable; see call_analysis/incompleteness.
    pub is_test: Option<bool>,
}

/// Symbol-level effects of the patch, partitioned by which endpoints hold the
/// symbol: `edited` for the two-endpoint case, `introduced` and `deleted` for
/// the one-endpoint cases. A symbol appears in at most one of the three.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct PatchSymbols {
    pub edited: Vec<EditedSymbolPair>,
    pub introduced: Vec<IntroducedSymbol>,
    pub deleted: Vec<DeletedSymbol>,
    pub moved: Vec<MovedSymbol>,
    pub signature_changes: Vec<SignatureChange>,
}

/// Symbol endpoint pairing and patch tags before exact call-edge analysis.
///
/// This crate-private shape deliberately has no call collections. It is the
/// shared boundary consumed directly by `blast_radius`; only `analyze_diff`
/// converts it into [`PatchSymbols`] and enriches the records with exact call
/// deltas.
pub(crate) struct PairedSymbolChanges {
    pub(crate) edited: Vec<PairedEditedSymbol>,
    pub(crate) introduced: Vec<PairedIntroducedSymbol>,
    pub(crate) deleted: Vec<PairedDeletedSymbol>,
    pub(crate) moved: Vec<PairedMovedSymbol>,
    pub(crate) signature_changes: Vec<SignatureChange>,
}

pub(crate) struct PairedEditedSymbol {
    pub(crate) before: CommitSymbol,
    pub(crate) after: CommitSymbol,
    touched_old_lines: Vec<usize>,
    touched_new_lines: Vec<usize>,
}

pub(crate) struct PairedIntroducedSymbol {
    pub(crate) after: CommitSymbol,
    touched_new_lines: Vec<usize>,
}

pub(crate) struct PairedDeletedSymbol {
    pub(crate) before: CommitSymbol,
    touched_old_lines: Vec<usize>,
}

pub(crate) struct PairedMovedSymbol {
    pub(crate) before: CommitSymbol,
    pub(crate) after: CommitSymbol,
    similarity: Option<f64>,
}

impl PairedSymbolChanges {
    fn into_patch_symbols(self) -> PatchSymbols {
        PatchSymbols {
            edited: self
                .edited
                .into_iter()
                .map(|pair| EditedSymbolPair {
                    before: pair.before,
                    after: pair.after,
                    touched_old_lines: pair.touched_old_lines,
                    touched_new_lines: pair.touched_new_lines,
                    added_calls: Vec::new(),
                    removed_calls: Vec::new(),
                })
                .collect(),
            introduced: self
                .introduced
                .into_iter()
                .map(|record| IntroducedSymbol {
                    after: record.after,
                    touched_new_lines: record.touched_new_lines,
                    calls: Vec::new(),
                })
                .collect(),
            deleted: self
                .deleted
                .into_iter()
                .map(|record| DeletedSymbol {
                    before: record.before,
                    touched_old_lines: record.touched_old_lines,
                    called: Vec::new(),
                })
                .collect(),
            moved: self
                .moved
                .into_iter()
                .map(|record| MovedSymbol {
                    before: record.before,
                    after: record.after,
                    added_calls: Vec::new(),
                    removed_calls: Vec::new(),
                    similarity: record.similarity,
                })
                .collect(),
            signature_changes: self.signature_changes,
        }
    }
}

/// One outgoing call edge a patch symbol gained or lost.
///
/// This is [`CallEdgeChange`] without `from` and `change`, because both are
/// implied by position: the caller is the record holding the list, and the
/// direction is which of the record's two lists it lands in.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct CalleeChange {
    pub to: String,
    pub language: String,
    pub weight: usize,
    pub sites: Vec<UsageGraphCallSite>,
}

/// A symbol present at both endpoints that some hunk touched.
///
/// The two line lists are the whole story about *how* it was touched, which is
/// why no separate reason field exists: an empty `touched_old_lines` means the
/// hunk only inserted, an empty `touched_new_lines` means it only deleted, and
/// both non-empty means it replaced. At least one is always non-empty -- an
/// untouched matched symbol is not reported here at all.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct EditedSymbolPair {
    pub before: CommitSymbol,
    pub after: CommitSymbol,
    pub touched_old_lines: Vec<usize>,
    pub touched_new_lines: Vec<usize>,
    /// Callees this symbol reaches in the postimage and did not reach in the
    /// preimage.
    pub added_calls: Vec<CalleeChange>,
    /// Callees this symbol reached in the preimage and no longer reaches.
    pub removed_calls: Vec<CalleeChange>,
}

/// A symbol the postimage has and the preimage does not.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct IntroducedSymbol {
    pub after: CommitSymbol,
    pub touched_new_lines: Vec<usize>,
    /// Everything the new symbol calls. One list rather than a pair, because a
    /// symbol the preimage does not have can only add edges.
    pub calls: Vec<CalleeChange>,
}

/// A symbol the preimage has and the postimage does not.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct DeletedSymbol {
    pub before: CommitSymbol,
    pub touched_old_lines: Vec<usize>,
    /// Everything the symbol used to call. One list rather than a pair, for the
    /// mirror of [`IntroducedSymbol::calls`]'s reason.
    pub called: Vec<CalleeChange>,
}

/// A symbol both endpoints hold at different locations, or under different
/// fully-qualified names because its file moved.
///
/// A pure move reports both call lists empty: the preimage graph is rewritten
/// through these very pairs before the two graphs are compared, so relocating a
/// symbol is not by itself a call-edge change. See [`fqn_renames`].
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct MovedSymbol {
    pub before: CommitSymbol,
    pub after: CommitSymbol,
    /// See [`EditedSymbolPair::added_calls`].
    pub added_calls: Vec<CalleeChange>,
    /// See [`EditedSymbolPair::removed_calls`].
    pub removed_calls: Vec<CalleeChange>,
    /// Present only when the pairing was *inferred* by body similarity (the
    /// fuzzy third rule of [`pair_endpoints`]) rather than established by an
    /// identity key or a Git-reported rename: the diff-local-IDF-weighted
    /// token-similarity score in `[threshold, 1.0]` (see [`body_similarity`]),
    /// rounded to two decimals. A consumer can use it to weigh these
    /// lower-confidence relocations accordingly. Identity and rename-bucket
    /// moves omit the field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub similarity: Option<f64>,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct SignatureChange {
    pub before: CommitSymbol,
    pub after: CommitSymbol,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ImportChange {
    pub path: String,
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

/// A call edge the patch added or removed whose caller no patch symbol claims.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct CallEdgeChange {
    /// Closed set, produced by [`diff_call_edges`]: `added` for an edge only the
    /// postimage graph has, `removed` for one only the preimage graph has. An
    /// edge present in both is not reported.
    pub change: String,
    pub from: String,
    pub to: String,
    pub language: String,
    pub weight: usize,
    pub sites: Vec<UsageGraphCallSite>,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct LargeCallsiteSymbol {
    pub fqn: String,
    pub language: String,
    pub total_callsites: usize,
    pub limit: usize,
}

#[derive(Debug, Clone, Default)]
struct ChangedLines {
    old: BTreeSet<usize>,
    new: BTreeSet<usize>,
}

/// Per-file `git diff --numstat` counters accumulated during the patch walk.
#[derive(Debug, Clone, Default)]
struct FileLineCounts {
    insertions: usize,
    deletions: usize,
    is_binary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SymbolSnapshot {
    symbol: CommitSymbol,
    key: SymbolKey,
    /// Normalized token sequence of the symbol's body, or `None` when the body
    /// is too trivial to identify a move by content alone. Used only to pair
    /// leftovers that shared no identity key, by token similarity -- see
    /// [`pair_endpoints`] and [`body_similarity`].
    token_sig: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct SymbolKey {
    fqn: String,
    kind: String,
    language: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct EdgeKey {
    from: String,
    to: String,
    language: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum DiffEdgeKey {
    Declaration(DeclarationId, DeclarationId),
    LegacyName(EdgeKey),
}

/// One end of a diff: a commit, a bare tree, or the live working tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Snapshot {
    Commit(Oid),
    Tree(Oid),
    Worktree,
}

impl Snapshot {
    pub(crate) fn label(&self) -> String {
        match self {
            Self::Commit(oid) => oid.to_string(),
            Self::Tree(oid) => format!("tree:{oid}"),
            Self::Worktree => WORKTREE_ENDPOINT.to_string(),
        }
    }

    pub(crate) fn is_immutable(self) -> bool {
        !matches!(self, Self::Worktree)
    }
}

/// Resolve `params` into `(base, target)` snapshots.
///
/// | params                     | base                | target      |
/// |----------------------------|---------------------|-------------|
/// | `{}`                       | merge base of `HEAD` and default branch | working tree|
/// | `{target: X}`              | first parent of `X` | `X`         |
/// | `{base: A, target: B}`     | `A`                 | `B`         |
/// | `{base: A}`                | `A`                 | working tree|
///
fn resolve_endpoints(
    repo: &Repository,
    params: &DiffEndpointParams,
) -> Result<(Snapshot, Snapshot), String> {
    let target = match params.target.as_deref().map(str::trim) {
        Some(revision) if !revision.is_empty() => resolve_snapshot(repo, revision)?,
        _ => Snapshot::Worktree,
    };

    let base = match params.base.as_deref().map(str::trim) {
        Some(revision) if !revision.is_empty() => resolve_snapshot(repo, revision)?,
        _ => default_base(repo, target, params.target.as_deref())?,
    };

    Ok((base, target))
}

fn resolve_snapshot(repo: &Repository, revision: &str) -> Result<Snapshot, String> {
    resolve_git_revision(repo, revision).map(|revision| match revision {
        GitRevision::Commit(oid) => Snapshot::Commit(oid),
        GitRevision::Tree(oid) => Snapshot::Tree(oid),
    })
}

/// Pick the implicit base when the caller omitted `base`.
fn default_base(
    repo: &Repository,
    target: Snapshot,
    target_revision: Option<&str>,
) -> Result<Snapshot, String> {
    match target {
        Snapshot::Worktree => default_worktree_base(repo).map(Snapshot::Commit),
        Snapshot::Commit(oid) => {
            let commit = repo
                .find_commit(oid)
                .map_err(|err| format!("unable to read commit {oid}: {err}"))?;
            // `resolve_endpoints` only produces a commit target from a revision
            // the caller spelled out, so the spelling echoed back in these
            // messages is always available.
            let spelling = target_revision.map(str::trim).unwrap_or_default();
            assert!(
                !spelling.is_empty(),
                "commit target {oid} resolved from an empty revision spelling"
            );
            match commit.parent_count() {
                0 => Err(format!(
                    "analyze_diff cannot default `base` for root commit `{spelling}`; \
                     root commits have no parent, so pass an explicit `base`"
                )),
                1 => commit
                    .parent_id(0)
                    .map(Snapshot::Commit)
                    .map_err(|err| format!("unable to read parent commit: {err}")),
                n => Err(format!(
                    "analyze_diff cannot default `base` for merge commit `{spelling}` \
                     ({n} parents); pass an explicit base such as `base: \"{spelling}^1\"`"
                )),
            }
        }
        Snapshot::Tree(_) => Err(format!(
            "analyze_diff cannot default `base` for tree endpoint `{}`; trees have no parent, so pass an explicit `base`",
            target_revision.map(str::trim).unwrap_or_default()
        )),
    }
}

fn default_worktree_base(repo: &Repository) -> Result<Oid, String> {
    let head = resolve_commit(repo, "HEAD").map_err(|err| {
        format!("unable to resolve HEAD while defaulting `base` for a working-tree diff: {err}")
    })?;
    let default_branch = resolve_default_branch_ref(repo);
    let default_head = resolve_commit(repo, &default_branch.ref_name).map_err(|err| {
        format!(
            "unable to resolve default branch `{}` while defaulting `base` for a working-tree diff: {err}",
            default_branch.display_name
        )
    })?;
    repo.merge_base(head, default_head).map_err(|err| {
        format!(
            "unable to find a merge base between HEAD and default branch `{}`: {err}",
            default_branch.display_name
        )
    })
}

pub fn analyze_diff(
    analyzer: &dyn IAnalyzer,
    params: AnalyzeDiffParams,
    options: &DiffAnalysisOptions,
    cancellation: &CancellationToken,
    retention_budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<DiffAnalysisResult, String> {
    analyze_diff_at_root(
        analyzer.project().root(),
        params,
        options,
        cancellation,
        retention_budget,
    )
}

pub fn analyze_diff_at_root(
    root: &Path,
    params: AnalyzeDiffParams,
    options: &DiffAnalysisOptions,
    cancellation: &CancellationToken,
    retention_budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<DiffAnalysisResult, String> {
    let endpoint_params = DiffEndpointParams::from(&params);
    let prepared = if params.call_edges == DiffCallEdges::Omit {
        PreparedDiff::at_root_without_cache(
            root,
            endpoint_params,
            options,
            cancellation,
            retention_budget,
        )?
    } else {
        PreparedDiff::at_root(
            root,
            endpoint_params,
            options,
            cancellation,
            retention_budget,
        )?
    };
    if params.call_edges == DiffCallEdges::Omit {
        let (symbols, imports, incomplete) =
            analyze_prepared_omit(&prepared, params.include_tests)?;
        return Ok(DiffAnalysisResult {
            incomplete,
            call_analysis: DiffCallAnalysis::omitted(),
            endpoints: DiffEndpoints {
                base: prepared.base.label(),
                target: prepared.target.label(),
            },
            file_changes: prepared.file_changes.clone(),
            patch_symbols: symbols.into_patch_symbols(),
            dependency_symbols: Vec::new(),
            import_changes: imports,
            unattributed_call_edge_changes: Vec::new(),
            large_callsite_symbols: Vec::new(),
        });
    }
    if params.call_edges == DiffCallEdges::ChangedFiles {
        return analyze_prepared_diff(&prepared, params.include_tests);
    }
    let scope = CallScope::ChangedLines { root, options };
    analyze_prepared_diff_scoped(&prepared, params.include_tests, &scope)
        .map(|analyzed| analyzed.result)
}

/// A resolved diff and its Git metadata, shared by tools derived from a diff.
///
/// The repository owner remains attached because immutable comparisons may use
/// a private bare repository whose lifetime must cover the images built from
/// it.
pub(crate) struct PreparedDiff {
    retention_budget: brokk_bifrost_core::retention_budget::RetentionBudget,
    pub(crate) cancellation: CancellationToken,
    repository: DiffRepository,
    /// Mixed immutable/worktree comparisons need the live repository for
    /// worktree metadata, but immutable endpoint materialization must use the
    /// same isolated object database as an immutable/immutable comparison.
    /// Keeping both handles avoids making libgit2's live-checkout ODB identity
    /// part of revision-image analysis on Windows.
    immutable_repository: Option<DiffRepository>,
    /// The repository's persisted analyzer cache, opened once for requests
    /// that need an immutable endpoint's full analyzer. Declaration-only
    /// `analyze_diff` opens it only when a fallback language is present.
    shared_cache: Option<SharedAnalyzerCache>,
    pub(crate) base: Snapshot,
    pub(crate) target: Snapshot,
    pub(crate) file_changes: Vec<FileChange>,
    changed_lines: BTreeMap<String, ChangedLines>,
    /// For a working-tree target: its changes against the base tree, when they
    /// describe its listing exactly. `None` keeps the root Unknown omission.
    worktree_overlay: Option<WorktreeOverlay>,
    pub(crate) worktree_directory_paths: Vec<String>,
}

/// Build the same bounded immutable target used by diff analysis, for integration tests.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn bounded_target_project_for_test(
    root: &Path,
    base: &str,
    target: &str,
) -> Result<Arc<RevisionImageProject>, String> {
    let budget = brokk_bifrost_core::retention_budget::RetentionBudget::new(1024 * 1024 * 1024);
    let prepared = PreparedDiff::at_root(
        root,
        DiffEndpointParams {
            base: Some(base.into()),
            target: Some(target.into()),
        },
        &DiffAnalysisOptions::default(),
        &CancellationToken::default(),
        &budget,
    )?;
    let (_, _, paths) = symbol_change_paths(&prepared);
    match prepared.materialize_target(&paths)? {
        RevisionImage::Snapshot { project, .. } => Ok(project),
        _ => Err("expected immutable bounded target".into()),
    }
}

/// A worktree request cannot join the patch to stale analyzer sources.
#[derive(Debug)]
pub enum WorktreeDiffError {
    SourceMismatch(Vec<String>),
    UnrepresentablePath(Vec<String>),
    Cancelled,
    Other(String),
}
impl From<String> for WorktreeDiffError {
    fn from(value: String) -> Self {
        Self::Other(value)
    }
}
impl std::fmt::Display for WorktreeDiffError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SourceMismatch(paths) => write!(
                f,
                "source differs from workspace: {paths:?}; update_paths and retry"
            ),
            Self::UnrepresentablePath(paths) => write!(
                f,
                "unrepresentable worktree paths: {}; rename the files and retry",
                paths.join(", ")
            ),
            Self::Cancelled => f.write_str("worktree source verification was cancelled"),
            Self::Other(message) => f.write_str(message),
        }
    }
}

impl From<WorktreeDiffError> for String {
    fn from(error: WorktreeDiffError) -> Self {
        error.to_string()
    }
}

fn representable_worktree_path(raw: &[u8]) -> Option<&str> {
    let path = std::str::from_utf8(raw).ok()?;
    // Git tree and index names never end with '/', so this can only be libgit2's directory marker.
    let path = path.strip_suffix('/').unwrap_or(path);
    safe_tree_entry_path(path).ok()?;
    Some(path)
}

fn escaped_git_path(raw: &[u8]) -> String {
    let escaped: String = raw
        .iter()
        .flat_map(|byte| std::ascii::escape_default(*byte))
        .map(char::from)
        .collect();
    format!("b\"{escaped}\"")
}

/// Compares patch paths with the installed source selection around the diff.
/// A change and restoration between observations is not detected. Configuration
/// inputs and files outside the patch are not proven (#22537).
pub(crate) struct WorktreeSourceFence<'a> {
    root: brokk_bifrost_core::contained_read::ContainedRoot,
    root_path: PathBuf,
    before: BTreeMap<ProjectFile, SourceObservation>,
    demand: brokk_bifrost_analysis::analyzer::read_verification::InstalledClaimDemand<'a>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SourceObservation {
    Excluded,
    Absent,
    Matches,
    Mismatch,
}

// Directory listings are request-local: a later phase must re-read them.
#[derive(Default)]
struct ExactWorktreeEntries {
    parents: HashMap<PathBuf, Option<HashSet<std::ffi::OsString>>>,
}

impl ExactWorktreeEntries {
    fn contains(&mut self, root: &ContainedRoot, path: &Path) -> Option<bool> {
        let mut parent = PathBuf::new();
        for component in path.components() {
            let Component::Normal(name) = component else {
                return None;
            };
            let entries = self.parents.entry(parent.clone()).or_insert_with(|| {
                root.open_sub_dir(&parent)
                    .and_then(|dir| {
                        dir.read_dir_held()?
                            .map(|entry| entry.map(|entry| entry.file_name()))
                            .collect()
                    })
                    .ok()
            });
            if !entries.as_ref()?.contains(name) {
                return Some(false);
            }
            parent.push(name);
        }
        Some(true)
    }
}

impl<'a> WorktreeSourceFence<'a> {
    pub(crate) fn capture(
        root: &Path,
        params: &DiffEndpointParams,
        options: &DiffAnalysisOptions,
        analyzer: &'a dyn IAnalyzer,
        cancellation: &CancellationToken,
    ) -> Result<Self, WorktreeDiffError> {
        let repository = open_repository(root, options, false)?;
        let (base, target) = resolve_endpoints(&repository.repo, params)?;
        assert_eq!(target, Snapshot::Worktree);
        let base_tree = snapshot_tree(&repository.repo, base)?;
        let head = match repository.repo.head() {
            Ok(head) => Some(head.peel_to_tree().map_err(|error| error.to_string())?),
            Err(error)
                if matches!(
                    error.code(),
                    git2::ErrorCode::UnbornBranch | git2::ErrorCode::NotFound
                ) =>
            {
                None
            }
            Err(error) => return Err(format!("unable to resolve HEAD tree: {error}").into()),
        };
        let diff = repository
            .repo
            .diff_tree_to_tree(Some(&base_tree), head.as_ref(), None)
            .map_err(|error| format!("unable to enumerate committed changes: {error}"))?;
        // An unrepresentable name seen only here (changed since base, then
        // restored in the worktree) is absent from the final deltas, so the
        // boundary check in `diff_metadata` would never see it.
        let mut paths = BTreeSet::new();
        let mut invalid = BTreeSet::new();
        let mut admit = |raw: &[u8]| match representable_worktree_path(raw) {
            Some(path) => {
                paths.insert(PathBuf::from(path));
            }
            None => {
                invalid.insert(escaped_git_path(raw));
            }
        };
        for delta in diff.deltas() {
            for raw in [delta.old_file().path_bytes(), delta.new_file().path_bytes()]
                .into_iter()
                .flatten()
            {
                admit(raw);
            }
        }
        let mut opts = git2::StatusOptions::new();
        opts.include_untracked(true)
            .recurse_untracked_dirs(true)
            .no_refresh(true);
        let statuses =
            brokk_bifrost_core::gitblob::worktree_statuses(&repository.repo, Some(&mut opts))?;
        for entry in statuses.iter() {
            admit(entry.path_bytes());
        }
        if !invalid.is_empty() {
            return Err(WorktreeDiffError::UnrepresentablePath(
                invalid.into_iter().collect(),
            ));
        }
        let held = brokk_bifrost_core::contained_read::ContainedRoot::open(root)
            .map_err(|error| error.to_string())?;
        let membership = brokk_bifrost_core::gitblob::WorkingTreeMembership::new(&repository.repo)?;
        let demand = brokk_bifrost_analysis::analyzer::read_verification::InstalledClaimDemand::new(
            analyzer,
        );
        let mut entries = ExactWorktreeEntries::default();
        let mut fence = Self {
            root: held,
            root_path: root.to_path_buf(),
            before: BTreeMap::new(),
            demand,
        };
        for path in paths {
            if cancellation.is_cancelled() {
                return Err(WorktreeDiffError::Cancelled);
            }
            let file = ProjectFile::new(root, &path);
            let observation =
                fence.observe(&membership, analyzer, &file, cancellation, &mut entries)?;
            fence.before.insert(file, observation);
        }
        Ok(fence)
    }

    fn observe(
        &self,
        membership: &brokk_bifrost_core::gitblob::WorkingTreeMembership,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        cancellation: &CancellationToken,
        entries: &mut ExactWorktreeEntries,
    ) -> Result<SourceObservation, WorktreeDiffError> {
        use SourceObservation::*;
        let selected = analyzer.indexed_blob_oid(file);
        let language = brokk_bifrost_core::analyzer::common::workspace_language_for_file(file);
        let ordinary = language != Language::None
            && file.language() != Language::None
            && !analyzer
                .requested_languages()
                .is_some_and(|allowed| !allowed.is_empty() && !allowed.contains(&language));
        let relative =
            brokk_bifrost_core::path_utils::workspace_relative_slash_path(file.rel_path());
        let claim = if selected.is_none() && !ordinary && file.has_unclaimed_extension() {
            self.demand.candidate_matches(&relative, false)
        } else {
            Some(None)
        };
        if selected.is_none() && !ordinary && claim == Some(None) {
            return Ok(Excluded);
        }
        // The observation when no listed regular file exists at this path.
        let missing = || {
            if selected.is_some() {
                Mismatch
            } else if ordinary {
                Absent
            } else {
                match claim {
                    Some(Some(true)) => Matches,
                    Some(None) => Excluded,
                    _ => Mismatch,
                }
            }
        };
        if selected.is_none()
            && analyzer.project().coverage().subset().is_some()
            && analyzer
                .project()
                .probe_fixed_metadata_nonmember(file.rel_path())
                == brokk_bifrost_core::analyzer::project::SelectedPathAbsence::Absent
        {
            return Ok(Excluded);
        }
        // A dangling or escaping symlink is not proof of absence.
        match self.root.symlink_metadata(file.rel_path()) {
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(missing());
            }
            Err(_) => return Ok(Mismatch),
        }
        let metadata = match self.root.metadata(file.rel_path()) {
            Ok(metadata) => metadata,
            Err(_) => return Ok(Mismatch),
        };
        if !metadata.is_file() {
            return Ok(missing());
        }
        match analyzer
            .project()
            .analyzer_owned_paths()
            .live_path_class_in_root(&self.root, file.rel_path())
        {
            Ok(Some(_)) if selected.is_none() => return Ok(Excluded),
            Ok(_) => {}
            Err(_) => return Ok(Mismatch),
        }
        let listed = match membership.contains(file.rel_path()) {
            Ok(value) => value,
            Err(_) => return Ok(Mismatch),
        };
        if !listed {
            return Ok(missing());
        }
        if selected.is_none() {
            match entries.contains(&self.root, file.rel_path()) {
                Some(true) => {}
                Some(false) => return Ok(missing()),
                None => return Ok(Mismatch),
            }
        }
        if selected.is_none() && ordinary {
            match analyzer.project().is_bifrostignored(file.rel_path()) {
                Ok(true) => return Ok(Excluded),
                Ok(false) => {}
                Err(_) => return Ok(Mismatch),
            }
        }
        // Even an unindexed candidate must pass the store guard before its
        // presence is used. Its contents need not be read.
        let scan = brokk_bifrost_core::gitblob::scan_working_file(
            &self.root,
            file.rel_path(),
            |handle, len| {
                if selected.is_some() {
                    brokk_bifrost_core::gitblob::hash_blob_reader(handle, len, Some(cancellation))
                        .map(Some)
                } else {
                    Ok(None)
                }
            },
        );
        let oid = match scan {
            Ok(Some((oid, _))) => oid,
            Ok(None) => return Err(WorktreeDiffError::SourceMismatch(vec![relative])),
            Err(_) if cancellation.is_cancelled() => return Err(WorktreeDiffError::Cancelled),
            Err(_) => return Ok(Mismatch),
        };
        if let Some(expected) = selected {
            return Ok(if oid == Some(expected) {
                Matches
            } else {
                Mismatch
            });
        }
        if ordinary {
            return Ok(Mismatch);
        }
        Ok(match self.demand.candidate_matches(&relative, true) {
            Some(Some(true)) => Matches,
            Some(None) => Excluded,
            _ => Mismatch,
        })
    }

    pub(crate) fn finish(
        &self,
        changes: &[FileChange],
        directory_paths: &[String],
        analyzer: &dyn IAnalyzer,
        cancellation: &CancellationToken,
    ) -> Result<(), WorktreeDiffError> {
        let paths = changes
            .iter()
            .flat_map(|change| change.path.iter().chain(change.old_path.iter()))
            .chain(directory_paths)
            .collect::<BTreeSet<_>>();
        let repository = Repository::open(&self.root_path).map_err(|error| error.to_string())?;
        let membership = brokk_bifrost_core::gitblob::WorkingTreeMembership::new(&repository)?;
        let mut mismatches = Vec::new();
        let mut entries = ExactWorktreeEntries::default();
        for path in paths {
            if cancellation.is_cancelled() {
                return Err(WorktreeDiffError::Cancelled);
            }
            let file = ProjectFile::new(&self.root_path, path);
            let after = self.observe(&membership, analyzer, &file, cancellation, &mut entries)?;
            let before = self.before.get(&file);
            if after == SourceObservation::Excluded
                && before.is_none_or(|x| *x == SourceObservation::Excluded)
            {
                continue;
            }
            if before.is_none_or(|x| *x == SourceObservation::Mismatch)
                || after == SourceObservation::Mismatch
                || before != Some(&after)
            {
                mismatches.push(path.clone());
            }
        }
        // Git prepared the patch through the root's path, while every
        // observation reads through the held root. A directory replaced at
        // that path in between would join one directory's patch to the other
        // directory's sources.
        let current = brokk_bifrost_core::contained_read::ContainedRoot::open(&self.root_path)
            .map_err(|error| error.to_string())?;
        if current.directory_identity() != self.root.directory_identity() {
            return Err(WorktreeDiffError::Other(format!(
                "worktree root {} was replaced during the request; retry",
                self.root_path.display()
            )));
        }
        if mismatches.is_empty() {
            Ok(())
        } else {
            Err(WorktreeDiffError::SourceMismatch(mismatches))
        }
    }
}

impl PreparedDiff {
    pub(crate) fn at_root(
        root: &Path,
        params: DiffEndpointParams,
        options: &DiffAnalysisOptions,
        cancellation: &CancellationToken,
        retention_budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<Self, WorktreeDiffError> {
        let mut prepared =
            Self::at_root_without_cache(root, params, options, cancellation, retention_budget)?;
        prepared.open_shared_cache(root, cancellation)?;
        Ok(prepared)
    }

    fn open_shared_cache(
        &mut self,
        root: &Path,
        cancellation: &CancellationToken,
    ) -> Result<(), String> {
        if self.base.is_immutable() || self.target.is_immutable() {
            // Resolve the cache from the caller's root, never from an export
            // directory: `cache_dir_path` walks up to the primary repository.
            let _phase = cancellation.enter_phase(format!(
                "opening analyzer cache for diff between {} and {}",
                self.base.label(),
                self.target.label()
            ));
            self.shared_cache = Some(
                SharedAnalyzerCache::open_shared(root, &self.retention_budget)
                    .map_err(|error| error.to_string())?,
            );
        }
        Ok(())
    }

    fn at_root_without_cache(
        root: &Path,
        params: DiffEndpointParams,
        options: &DiffAnalysisOptions,
        cancellation: &CancellationToken,
        retention_budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<Self, WorktreeDiffError> {
        // Opening the repository and resolving the endpoints both read the
        // repository from disk, and a request whose budget expired here used to
        // report only the tool it was running: on a loaded Windows runner a
        // request spent its whole 20s budget before it reached the phase below
        // (issue #3170). Each phase ends with the statement it describes.
        let resolution_repo = {
            let _phase =
                cancellation.enter_phase(format!("opening the repository at {}", root.display()));
            open_repository(root, options, false)?
        };
        let (base, target) = {
            let _phase = cancellation.enter_phase("resolving the diff endpoints");
            resolve_endpoints(&resolution_repo.repo, &params)?
        };
        // The isolated object database and the Git diff run before any
        // analyzer exists, so a
        // budget that expires here would otherwise only be able to name the
        // tool (issue #3170). The endpoints are resolved, so the phase can say
        // which diff is being prepared.
        let _phase = cancellation.enter_phase(format!(
            "preparing the diff between {} and {}",
            base.label(),
            target.label()
        ));
        let repository = if base.is_immutable() && target.is_immutable() {
            open_repository(root, options, true)?
        } else {
            resolution_repo
        };
        let DiffMetadata {
            file_changes,
            changed_lines,
            worktree_overlay,
            worktree_directory_paths,
        } = diff_metadata(&repository.repo, base, target)?;
        let immutable_repository = if base.is_immutable() != target.is_immutable() {
            Some(open_repository(root, options, true)?)
        } else {
            None
        };
        Ok(Self {
            retention_budget: retention_budget.clone(),
            cancellation: cancellation.clone(),
            repository,
            immutable_repository,
            shared_cache: None,
            base,
            target,
            file_changes,
            changed_lines,
            worktree_overlay,
            worktree_directory_paths,
        })
    }

    /// The persisted cache immutable images of this diff publish into.
    pub(crate) fn shared_cache(&self) -> Option<&SharedAnalyzerCache> {
        self.shared_cache.as_ref()
    }

    pub(crate) fn retention_budget(
        &self,
    ) -> &brokk_bifrost_core::retention_budget::RetentionBudget {
        &self.retention_budget
    }

    /// The bounded image of the target endpoint holding `paths` and what
    /// their languages need. A working-tree image records its listing as the
    /// base tree plus the base-to-worktree changes the diff already computed.
    fn materialize_target(&self, paths: &[String]) -> Result<RevisionImage, String> {
        let repository = self.repository_for(self.target);
        let image = RevisionImage::materialize(
            &repository.repo,
            self.target,
            Some(paths),
            &repository.alternate_object_dirs,
            self.shared_cache(),
            Some(&self.retention_budget),
            &self.cancellation,
        )?;
        let (
            RevisionImage::Worktree {
                root,
                files,
                live_delegate,
                live_inventory,
                ..
            },
            Some(overlay),
        ) = (&image, &self.worktree_overlay)
        else {
            return Ok(image);
        };
        // The overlay is relative to the base tree, which an immutable base
        // reads through the isolated object database.
        let base_repository = self.repository_for(self.base);
        let base_tree = snapshot_tree(&base_repository.repo, self.base)?.id();
        let objects = Arc::new(RevisionObjectDatabase::new(
            &base_repository.repo,
            &base_repository.alternate_object_dirs,
        ));
        let built = bounded_tree_omissions(base_tree, files, overlay, &objects);
        Ok(RevisionImage::Worktree {
            root: root.clone(),
            files: files.clone(),
            omissions: Arc::new(built),
            live_delegate: Arc::clone(live_delegate),
            live_inventory: Arc::clone(live_inventory),
        })
    }

    fn repository_for(&self, snapshot: Snapshot) -> &DiffRepository {
        if snapshot.is_immutable() {
            self.immutable_repository
                .as_ref()
                .unwrap_or(&self.repository)
        } else {
            &self.repository
        }
    }

    /// Build an analyzer over the *whole* target revision.
    ///
    /// An analyzed diff's own target endpoint carries only the diff's files
    /// plus what name resolution needs, which is everything the patch-symbol
    /// model reads. A question about the rest of the revision -- who calls a
    /// changed symbol, whether any test references it -- has no answer in that
    /// image, because the files that would hold the answer were never
    /// selected. This pays the whole-revision parse to get one. An immutable
    /// target reads the request's shared content-addressed cache, so it parses
    /// only the blobs no earlier request already published.
    pub(crate) fn whole_target_analysis(&self) -> Result<EndpointAnalysis, String> {
        let repository = self.repository_for(self.target);
        let image = RevisionImage::materialize(
            &repository.repo,
            self.target,
            None,
            &repository.alternate_object_dirs,
            self.shared_cache(),
            Some(&self.retention_budget),
            &self.cancellation,
        )?;
        let _phase = self
            .cancellation
            .enter_phase("building the target revision analyzer");
        let analyzer = build_revision_analyzer_with_budget(
            &image,
            self.shared_cache(),
            &self.retention_budget,
            &self.cancellation,
        )?;
        crate::result_incomplete::ensure_resolution_allowing_cancellation(
            analyzer.analyzer(),
            &self.cancellation,
        )?;
        Ok(EndpointAnalysis {
            analyzer,
            image,
            _owner: repository._temp.as_ref().map(Arc::clone),
        })
    }

    /// Materialize the source and dependency-input files that can contribute
    /// to a file-dependency graph in `languages`.
    ///
    /// This is deliberately a separate seam from [`Self::materialize`]. The
    /// latter's `None` form means a complete immutable revision and is used by
    /// callers whose answer depends on every file. Blast-radius only needs the
    /// selected usage ecosystems, so selecting their source files avoids
    /// parsing unrelated language trees while retaining the manifests and
    /// build inputs that give those sources their identity.
    pub(crate) fn materialize_file_dependencies(
        &self,
        snapshot: Snapshot,
        languages: &BTreeSet<Language>,
    ) -> Result<RevisionImage, String> {
        let repository = self.repository_for(snapshot);
        RevisionImage::materialize_file_dependencies(
            &repository.repo,
            snapshot,
            languages,
            &repository.alternate_object_dirs,
        )
    }
}

pub(crate) struct PreparedSymbolChanges {
    symbol_changes: PairedSymbolChanges,
    context: SymbolChangesContext,
}

impl PreparedSymbolChanges {
    pub(crate) fn incomplete(&self) -> &[crate::result_incomplete::ToolResultIncomplete] {
        &self.context.incomplete
    }

    pub(crate) fn symbol_changes(&self) -> &PairedSymbolChanges {
        &self.symbol_changes
    }

    pub(crate) fn endpoint_analyzers(&self) -> (&dyn IAnalyzer, &dyn IAnalyzer) {
        (
            self.context.base_analyzer.analyzer(),
            self.context.target_analyzer.analyzer(),
        )
    }

    /// Consume the lightweight result without retaining endpoint analyzers that
    /// exist only so full diff analysis can continue into exact call edges.
    pub(crate) fn into_symbol_changes(self) -> PairedSymbolChanges {
        self.symbol_changes
    }
}

struct SymbolChangesContext {
    incomplete: Vec<crate::result_incomplete::ToolResultIncomplete>,
    base_analyzer: RevisionAnalyzer,
    target_analyzer: RevisionAnalyzer,
    // Declared after the analyzers so the images outlive every query that
    // reads their files.
    _base_image: RevisionImage,
    _target_image: RevisionImage,
    after: BTreeMap<SymbolKey, SymbolSnapshot>,
    base_tests: HashSet<CallerKey>,
    target_tests: HashSet<CallerKey>,
    changed_paths: Vec<String>,
}

pub(crate) fn analyze_prepared_symbol_changes(
    prepared: &PreparedDiff,
    include_tests: bool,
) -> Result<PreparedSymbolChanges, String> {
    let (base_image, target_image, changed_paths) = materialize_symbol_images(prepared)?;
    analyze_prepared_symbol_changes_from_images(
        prepared,
        include_tests,
        base_image,
        target_image,
        changed_paths,
    )
}

/// Worktree graph tools still need the patch inventory after cancellation.
/// If the shared build stopped, pair the same bounded images privately under
/// the original token. Never retry a whole revision or wait for the lock again.
pub(crate) fn analyze_graph_symbol_changes(
    prepared: &PreparedDiff,
    include_tests: bool,
) -> Result<PreparedSymbolChanges, String> {
    if prepared.target != Snapshot::Worktree {
        return analyze_prepared_symbol_changes(prepared, include_tests);
    }
    let (base_image, target_image, changed_paths) = materialize_symbol_images(prepared)?;
    let base_analyzer = build_symbol_base(prepared, &base_image, prepared.shared_cache())
        .or_else(|error| {
            if error.is_cancelled()
                && prepared.cancellation.is_cancelled()
                && prepared.shared_cache().is_some()
            {
                build_symbol_base(prepared, &base_image, None)
            } else {
                Err(error)
            }
        })
        .map_err(|error| error.to_string())?;
    pair_with_symbol_base(
        prepared,
        include_tests,
        base_image,
        target_image,
        changed_paths,
        base_analyzer,
    )
}

fn materialize_symbol_images(
    prepared: &PreparedDiff,
) -> Result<(RevisionImage, RevisionImage, Vec<String>), String> {
    let (changed_paths, base_paths, target_paths) = symbol_change_paths(prepared);
    let base_repository = prepared.repository_for(prepared.base);
    let target_repository = prepared.repository_for(prepared.target);
    let base_image = {
        let _scope = profiling::scope("diff_symbols.materialize_base");
        RevisionImage::materialize_symbols(
            &base_repository.repo,
            prepared.base,
            &base_paths,
            &base_repository.alternate_object_dirs,
        )?
    };
    let target_image = {
        let _scope = profiling::scope("diff_symbols.materialize_target");
        RevisionImage::materialize_symbols(
            &target_repository.repo,
            prepared.target,
            &target_paths,
            &target_repository.alternate_object_dirs,
        )?
    };
    Ok((base_image, target_image, changed_paths))
}

/// What the persisted Rust listing certificate and the resolver say about the
/// bounded commit images of `base` and `target`, rendered as text. Test support
/// for goldens: it builds the images and their analyzers the way `analyze_diff`
/// does, reads the certificates back from the analyzers' stores, calls
/// `between_build_and_probe`, then asks each image's resolver (found through
/// the registry a store-side reader uses) about each probe path, one at a time
/// and as one batch. The callback lets a test damage the object database after
/// the images exist, as a pruned object would.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn describe_bounded_listing(
    root: &Path,
    base: &str,
    target: Option<&str>,
    file_probes: &[&str],
    dir_probes: &[&str],
    between_build_and_probe: impl FnOnce(),
) -> Result<String, String> {
    describe_listing(
        root,
        base,
        target,
        file_probes,
        dir_probes,
        |_, _, _| Ok(String::new()),
        between_build_and_probe,
    )
}

/// [`describe_bounded_listing`] with each endpoint also describing what a
/// whole-image export of its commit omits.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn describe_bounded_listing_with_whole_image(
    root: &Path,
    base: &str,
    target: Option<&str>,
    file_probes: &[&str],
    dir_probes: &[&str],
    between_build_and_probe: impl FnOnce(),
) -> Result<String, String> {
    describe_listing(
        root,
        base,
        target,
        file_probes,
        dir_probes,
        describe_whole_image_omissions,
        between_build_and_probe,
    )
}

/// The shared body; `per_endpoint` adds text to each endpoint's block, after
/// its bounded certificate and before its resolver answers.
#[cfg(any(test, feature = "test-support"))]
fn describe_listing(
    root: &Path,
    base: &str,
    target: Option<&str>,
    file_probes: &[&str],
    dir_probes: &[&str],
    per_endpoint: impl Fn(&PreparedDiff, Snapshot, [u8; 32]) -> Result<String, String>,
    between_build_and_probe: impl FnOnce(),
) -> Result<String, String> {
    use brokk_bifrost_core::analyzer::project::ListingUnknown;
    use brokk_bifrost_store::analyzer::store::{
        bounded_listing_resolver, rust_source_listing_derivation_identity,
    };
    use std::fmt::Write;
    let budget = brokk_bifrost_core::retention_budget::RetentionBudget::new(1024 * 1024 * 1024);
    let prepared = PreparedDiff::at_root(
        root,
        DiffEndpointParams {
            base: Some(base.to_string()),
            target: target.map(str::to_string),
        },
        &DiffAnalysisOptions::default(),
        &brokk_bifrost_core::cancellation::CancellationToken::default(),
        &budget,
    )?;
    let (_, base_paths, target_paths) = symbol_change_paths(&prepared);
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .take(6)
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let answers = |result: Result<Vec<String>, ListingUnknown>| match result {
        Ok(paths) => format!("{paths:?}"),
        Err(_) => "Err(ListingUnknown)".to_string(),
    };
    let identity = rust_source_listing_derivation_identity();
    // Each endpoint's analyzer and image stay alive until the end, so its
    // registration does too.
    let mut endpoints = Vec::new();
    for (label, snapshot, paths) in [
        ("base", prepared.base, &base_paths),
        ("target", prepared.target, &target_paths),
    ] {
        let image = if snapshot == prepared.target {
            prepared.materialize_target(paths)?
        } else {
            let repository = prepared.repository_for(snapshot);
            RevisionImage::materialize(
                &repository.repo,
                snapshot,
                Some(paths),
                &repository.alternate_object_dirs,
                prepared.shared_cache(),
                Some(&prepared.retention_budget),
                &prepared.cancellation,
            )?
        };
        let analyzer = build_revision_analyzer_with_budget(
            &image,
            prepared.shared_cache(),
            &prepared.retention_budget,
            &prepared.cancellation,
        )?;
        let mut text = format!("{label} endpoint:\n");
        let rust = analyzer
            .analyzer()
            .selected_workspace_snapshots_for_reads()
            .and_then(|snapshots| snapshots.get("rust").cloned());
        if let Some(rust) = &rust {
            let store = analyzer
                .workspace()
                .store()
                .ok_or("the endpoint analyzer has no store")?;
            let store =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
            let complete = store
                .rust_source_listing_complete(rust, identity)
                .map_err(|error| error.to_string())?;
            let mut failures = store
                .rust_source_listing_failures(rust, identity)
                .map_err(|error| error.to_string())?
                .ok_or("no Rust listing certificate at the endpoint snapshot")?;
            failures.sort();
            let record = store
                .rust_source_listing_bounded_record(rust, identity)
                .map_err(|error| error.to_string())?;
            writeln!(text, "  certificate complete: {complete}").unwrap();
            writeln!(text, "  failure rows:").unwrap();
            for (path, reason) in &failures {
                writeln!(text, "    {path:?}: {reason:?}").unwrap();
            }
            match &record {
                Some(record) => {
                    writeln!(text, "  bounded tree: {}", hex(&record.tree)).unwrap();
                    writeln!(text, "  materialized digest: {}", hex(&record.digest)).unwrap();
                    for (heading, paths) in [
                        ("materialized paths:", &record.materialized),
                        ("overlay_present:", &record.overlay_present),
                        ("overlay_absent:", &record.overlay_absent),
                    ] {
                        if heading != "materialized paths:" && paths.is_empty() {
                            continue;
                        }
                        writeln!(text, "  {heading}").unwrap();
                        for path in paths {
                            writeln!(text, "    {path}").unwrap();
                        }
                    }
                }
                None => writeln!(text, "  bounded record: none").unwrap(),
            }
        } else {
            writeln!(text, "  no Rust workspace snapshot").unwrap();
        }
        text.push_str(&per_endpoint(&prepared, snapshot, identity)?);
        endpoints.push((text, rust, analyzer, image));
    }
    between_build_and_probe();
    let mut out = String::new();
    let mut resolvers = Vec::new();
    for (mut text, rust, _analyzer, _image) in endpoints {
        let resolver = rust.as_ref().and_then(bounded_listing_resolver);
        match &resolver {
            None => writeln!(text, "  resolver: none registered (root Unknown)").unwrap(),
            Some(resolver) => {
                writeln!(text, "  resolver: registered").unwrap();
                writeln!(text, "  omitted_files, one probe at a time:").unwrap();
                for probe in file_probes {
                    writeln!(
                        text,
                        "    {probe}: {}",
                        answers(resolver.omitted_files(&[probe]))
                    )
                    .unwrap();
                }
                writeln!(
                    text,
                    "  omitted_files, one batch: {}",
                    answers(resolver.omitted_files(file_probes))
                )
                .unwrap();
                writeln!(text, "  dirs_with_omissions, one probe at a time:").unwrap();
                for probe in dir_probes {
                    writeln!(
                        text,
                        "    {probe}: {}",
                        answers(resolver.dirs_with_omissions(&[probe]))
                    )
                    .unwrap();
                }
                writeln!(
                    text,
                    "  dirs_with_omissions, one batch: {}",
                    answers(resolver.dirs_with_omissions(dir_probes))
                )
                .unwrap();
            }
        }
        out.push_str(&text);
        resolvers.push(resolver);
    }
    if let [Some(base), Some(target)] = resolvers.as_slice() {
        writeln!(
            out,
            "changed_paths base to target: {}",
            answers(base.changed_paths(target.as_ref()))
        )
        .unwrap();
        writeln!(
            out,
            "changed_paths base to itself: {}",
            answers(base.changed_paths(base.as_ref()))
        )
        .unwrap();
    }
    Ok(out)
}

/// What a whole-image export of `snapshot` omits and what its Rust listing
/// certificate says, rendered for the golden. A worktree snapshot has no
/// commit image to export, so it renders nothing. Kept out of
/// [`describe_bounded_listing`]: the export cannot hold two paths that differ
/// only by case on a case-insensitive volume, so only cases that need it ask.
#[cfg(any(test, feature = "test-support"))]
fn describe_whole_image_omissions(
    prepared: &PreparedDiff,
    snapshot: Snapshot,
    identity: [u8; 32],
) -> Result<String, String> {
    use std::fmt::Write;
    let mut text = String::new();
    if snapshot == Snapshot::Worktree {
        return Ok(text);
    }
    let repository = prepared.repository_for(snapshot);
    let whole = RevisionImage::materialize(
        &repository.repo,
        snapshot,
        None,
        &repository.alternate_object_dirs,
        prepared.shared_cache(),
        Some(&prepared.retention_budget),
        &prepared.cancellation,
    )?;
    let (project, _) = whole.project();
    let (_, omissions, _) = project
        .all_files_with_omissions()
        .map_err(|error| error.to_string())?
        .into_parts();
    writeln!(text, "  whole-image omissions:").unwrap();
    let mut reasons = omissions
        .iter()
        .map(|omission| (omission.path.clone(), omission.reason))
        .collect::<Vec<_>>();
    reasons.sort_by(|left, right| left.0.cmp(&right.0));
    for (path, reason) in reasons {
        writeln!(
            text,
            "    {:?}: {reason:?}",
            path.to_string_lossy().replace('\\', "/")
        )
        .unwrap();
    }
    let whole_analyzer = build_revision_analyzer_with_budget(
        &whole,
        prepared.shared_cache(),
        &prepared.retention_budget,
        &prepared.cancellation,
    )?;
    let whole_rust = whole_analyzer
        .analyzer()
        .selected_workspace_snapshots_for_reads()
        .and_then(|snapshots| snapshots.get("rust").cloned());
    if let Some(rust) = whole_rust {
        let store = whole_analyzer
            .workspace()
            .store()
            .ok_or("the whole-image analyzer has no store")?;
        let store =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let complete = store
            .rust_source_listing_complete(&rust, identity)
            .map_err(|error| error.to_string())?;
        let mut failures = store
            .rust_source_listing_failures(&rust, identity)
            .map_err(|error| error.to_string())?
            .ok_or("no whole-image Rust listing certificate")?;
        failures.sort();
        writeln!(text, "  whole-image certificate complete: {complete}").unwrap();
        writeln!(text, "  whole-image failure rows: {failures:?}").unwrap();
    } else {
        writeln!(text, "  whole-image: no Rust workspace snapshot").unwrap();
    }
    Ok(text)
}

fn symbol_change_paths(prepared: &PreparedDiff) -> (Vec<String>, Vec<String>, Vec<String>) {
    let file_changes = &prepared.file_changes;
    let changed_paths: Vec<String> = file_changes
        .iter()
        .flat_map(|change| [change.old_path.clone(), change.path.clone()])
        .flatten()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let base_paths: Vec<String> = file_changes
        .iter()
        .filter_map(|change| change.old_path.as_ref().or(change.path.as_ref()))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let target_paths: Vec<String> = file_changes
        .iter()
        .filter_map(|change| change.path.as_ref())
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    (changed_paths, base_paths, target_paths)
}

/// The changed paths each endpoint holds, which root its full-file call graph.
/// An added file, and the new path of a rename or copy, are absent from the
/// base; a deleted file, and the old path of a rename, are absent from the
/// target. Rooting a graph at a path its endpoint lacks contributes no edge but
/// marks the graph incomplete with an unmatched selector, so every diff that
/// added or deleted a file reported uncertain call deltas (#17723).
fn endpoint_graph_paths(file_changes: &[FileChange]) -> (Vec<String>, Vec<String>) {
    let mut base = BTreeSet::new();
    let mut target = BTreeSet::new();
    for change in file_changes {
        let status = change.status.as_str();
        if let Some(old_path) = &change.old_path {
            base.insert(old_path.clone());
            if status != "renamed" {
                target.insert(old_path.clone());
            }
        }
        if let Some(path) = &change.path {
            if !matches!(status, "added" | "renamed" | "copied") {
                base.insert(path.clone());
            }
            if status != "deleted" {
                target.insert(path.clone());
            }
        }
    }
    (base.into_iter().collect(), target.into_iter().collect())
}

/// Whether the endpoint file at `path` is proven to hold test code only. Its
/// status is often unknown in a diff image, which omits the module file that
/// declares it (#13186).
fn is_proven_test_file(analyzer: &dyn IAnalyzer, path: &str) -> bool {
    let path_ref = Path::new(path);
    analyzer
        .project()
        .file_by_rel_path(path_ref)
        .is_some_and(|file| {
            matches!(
                is_test_like_file(analyzer, &file, path, path_language(path_ref)),
                Ok(true)
            )
        })
}

fn analyze_prepared_symbol_changes_from_images(
    prepared: &PreparedDiff,
    include_tests: bool,
    base_image: RevisionImage,
    target_image: RevisionImage,
    changed_paths: Vec<String>,
) -> Result<PreparedSymbolChanges, String> {
    let base_analyzer = build_symbol_base(prepared, &base_image, prepared.shared_cache())
        .map_err(|error| error.to_string())?;
    pair_with_symbol_base(
        prepared,
        include_tests,
        base_image,
        target_image,
        changed_paths,
        base_analyzer,
    )
}

fn build_symbol_base(
    prepared: &PreparedDiff,
    image: &RevisionImage,
    cache: Option<&SharedAnalyzerCache>,
) -> Result<RevisionAnalyzer, StoreError> {
    // Name the endpoint above the lock wait for budget diagnostics (#3170).
    let _scope = profiling::scope("diff_symbols.build_base_analyzer");
    let _phase = prepared
        .cancellation
        .enter_phase("building the base revision analyzer");
    build_symbol_revision_analyzer_with_budget(
        image,
        cache,
        &prepared.retention_budget,
        &prepared.cancellation,
    )
}

fn pair_with_symbol_base(
    prepared: &PreparedDiff,
    include_tests: bool,
    base_image: RevisionImage,
    target_image: RevisionImage,
    changed_paths: Vec<String>,
    base_analyzer: RevisionAnalyzer,
) -> Result<PreparedSymbolChanges, String> {
    let target_analyzer = {
        let _scope = profiling::scope("diff_symbols.build_target_analyzer");
        let _phase = prepared
            .cancellation
            .enter_phase("building the target revision analyzer");
        build_symbol_revision_analyzer_with_budget(
            &target_image,
            prepared.shared_cache(),
            &prepared.retention_budget,
            &prepared.cancellation,
        )
        .map_err(|error| error.to_string())?
    };

    // Keep each endpoint's request frame independent of the other's failures.
    let ((before, base_tests), mut incomplete) = {
        let _scope = profiling::scope("diff_symbols.snapshot_base");
        let query = AnalyzerQueryScope::new(base_analyzer.analyzer());
        let symbols = symbol_snapshot_map_with_cancellation(
            base_analyzer.analyzer(),
            include_tests,
            Some(&prepared.cancellation),
        );
        (
            symbols,
            crate::result_incomplete::query_read_incomplete(&query),
        )
    };
    let ((after, target_tests), after_incomplete) = {
        let _scope = profiling::scope("diff_symbols.snapshot_target");
        let query = AnalyzerQueryScope::new(target_analyzer.analyzer());
        let symbols = symbol_snapshot_map_with_cancellation(
            target_analyzer.analyzer(),
            include_tests,
            Some(&prepared.cancellation),
        );
        (
            symbols,
            crate::result_incomplete::query_read_incomplete(&query),
        )
    };
    incomplete.extend(after_incomplete);
    let symbol_changes = pair_symbol_snapshots(prepared, &before, &after);
    Ok(PreparedSymbolChanges {
        symbol_changes,
        context: SymbolChangesContext {
            incomplete,
            base_analyzer,
            target_analyzer,
            _base_image: base_image,
            _target_image: target_image,
            after,
            base_tests,
            target_tests,
            changed_paths,
        },
    })
}

fn pair_symbol_snapshots(
    prepared: &PreparedDiff,
    before: &BTreeMap<SymbolKey, SymbolSnapshot>,
    after: &BTreeMap<SymbolKey, SymbolSnapshot>,
) -> PairedSymbolChanges {
    let file_changes = &prepared.file_changes;
    let changed_lines = &prepared.changed_lines;
    let mut introduced = Vec::new();
    let mut edited = Vec::new();
    let mut deleted = Vec::new();
    let mut moved = Vec::new();
    let mut signature_changes = Vec::new();

    // A pair yields at most one `edited` record, which carries both endpoint
    // descriptors and both line lists. A hunk touching either side edits the
    // symbol, so the record exists whenever either overlap is non-empty; a
    // lopsided hunk simply leaves the untouched side's list empty. `introduced`
    // and `deleted` stay one-sided because only one endpoint has the symbol.
    //
    // Boundary, deliberately left as is: a paired symbol whose own lines see no
    // hunk is not reported edited even when the patch changed its meaning from
    // above (an enclosing scope or an import shifting parse context), and an
    // unpaired symbol with no overlap is likewise dropped rather than reported.
    let endpoint_pairing = {
        let _scope = profiling::scope("diff_symbols.pair_endpoints");
        pair_endpoints(before, after, file_changes)
    };
    for (pre, post) in &endpoint_pairing.pairs {
        // A paired symbol is *moved* only when it changed file. Within one file
        // the only pairing rule is identity, so the symbol keeps its fqn and
        // name, and a start line that moved is a shift caused by edits elsewhere
        // in the file: it is reported as an edit below when its own lines were
        // touched, and not at all otherwise. Reporting a shift as a move floods
        // the result with one entry per symbol below any early edit (#1897, and
        // #4423 for generated files). Body-similarity pairs are cross-file only
        // (see `pair_endpoints`).
        debug_assert!(
            pre.symbol.path != post.symbol.path || pre.symbol.fqn == post.symbol.fqn,
            "a same-file pair must share its fqn: {} -> {}",
            pre.symbol.fqn,
            post.symbol.fqn
        );
        let relocated = pre.symbol.path != post.symbol.path;
        let fallback_score = endpoint_pairing.fallback_paired.get(&pre.key).copied();
        if relocated {
            moved.push(PairedMovedSymbol {
                before: pre.symbol.clone(),
                after: post.symbol.clone(),
                similarity: fallback_score.map(|score| (score * 100.0).round() / 100.0),
            });
        }
        // A pair matched by the body-similarity rule (rather than by identity or
        // a Git rename) relocated -- and may have been renamed or lightly
        // edited -- but its touched lines are dominated by the relocation, not a
        // real edit. The `moved` entry above already carries the full before and
        // after symbols, so also reporting it as an edit -- with every cut line
        // "deleted" and every pasted line "inserted" -- or as a signature change
        // would be double-counting noise. Suppress both for those pairs.
        let relocated_by_body = fallback_score.is_some();
        if !relocated_by_body && pre.symbol.signature != post.symbol.signature {
            signature_changes.push(SignatureChange {
                before: pre.symbol.clone(),
                after: post.symbol.clone(),
            });
        }
        let touched_old_lines = old_overlap(&pre.symbol, changed_lines);
        let touched_new_lines = new_overlap(&post.symbol, changed_lines);
        if relocated_by_body || (touched_old_lines.is_empty() && touched_new_lines.is_empty()) {
            continue;
        }
        edited.push(PairedEditedSymbol {
            before: pre.symbol.clone(),
            after: post.symbol.clone(),
            touched_old_lines,
            touched_new_lines,
        });
    }
    for post in &endpoint_pairing.postimage_only {
        let touched_new_lines = new_overlap(&post.symbol, changed_lines);
        if !touched_new_lines.is_empty() {
            introduced.push(PairedIntroducedSymbol {
                after: post.symbol.clone(),
                touched_new_lines,
            });
        }
    }
    for pre in &endpoint_pairing.preimage_only {
        let touched_old_lines = old_overlap(&pre.symbol, changed_lines);
        if !touched_old_lines.is_empty() {
            deleted.push(PairedDeletedSymbol {
                before: pre.symbol.clone(),
                touched_old_lines,
            });
        }
    }

    edited.sort_by(|a, b| a.after.cmp(&b.after));
    introduced.sort_by(|a, b| a.after.cmp(&b.after));
    deleted.sort_by(|a, b| a.before.cmp(&b.before));
    moved.sort_by(|a, b| a.after.cmp(&b.after));
    signature_changes.sort_by(|a, b| a.after.cmp(&b.after));

    PairedSymbolChanges {
        edited,
        introduced,
        deleted,
        moved,
        signature_changes,
    }
}
/// One diff endpoint's image and the analyzer built over it.
///
/// Declaration order is drop order: the analyzer releases its reads before the
/// owner of the object database it reads through is removed.
pub(crate) struct EndpointAnalysis {
    analyzer: RevisionAnalyzer,
    image: RevisionImage,
    /// Keeps the private bare repository backing an immutable image alive when
    /// the endpoint outlives its [`PreparedDiff`].
    _owner: Option<Arc<EphemeralOdbDir>>,
}

impl EndpointAnalysis {
    pub(crate) fn analyzer(&self) -> &dyn IAnalyzer {
        self.analyzer.analyzer()
    }

    pub(crate) fn workspace(&self) -> &WorkspaceAnalyzer {
        self.analyzer.workspace()
    }

    /// The root the endpoint's files are addressed under: a synthetic spelling
    /// for a committed endpoint, the project root itself for the working tree.
    #[cfg(all(test, unix))]
    pub(crate) fn root(&self) -> &Path {
        self.image.root()
    }
}

/// [`analyze_prepared_diff`]'s result together with the endpoint analyses that
/// produced it, so a derived analysis can ask further questions of the very
/// same two revision images instead of re-materializing and re-parsing them.
pub(crate) struct AnalyzedDiff {
    pub(crate) result: DiffAnalysisResult,
    pub(crate) base: EndpointAnalysis,
    pub(crate) target: EndpointAnalysis,
}

pub(crate) fn analyze_prepared_diff(
    prepared: &PreparedDiff,
    include_tests: bool,
) -> Result<DiffAnalysisResult, String> {
    analyze_prepared_diff_with_endpoints(prepared, include_tests).map(|analyzed| analyzed.result)
}

pub(crate) fn analyze_prepared_diff_with_endpoints(
    prepared: &PreparedDiff,
    include_tests: bool,
) -> Result<AnalyzedDiff, String> {
    analyze_prepared_diff_scoped(prepared, include_tests, &CallScope::ChangedFiles)
}

/// The call facts a diff compares, with what reading them needs.
enum CallScope<'a> {
    ChangedLines {
        /// The checkout both endpoints belong to.
        root: &'a Path,
        options: &'a DiffAnalysisOptions,
    },
    ChangedFiles,
}

impl CallScope<'_> {
    fn edges(&self) -> DiffCallEdges {
        match self {
            Self::ChangedLines { .. } => DiffCallEdges::ChangedLines,
            Self::ChangedFiles => DiffCallEdges::ChangedFiles,
        }
    }
}

fn analyze_prepared_diff_scoped(
    prepared: &PreparedDiff,
    include_tests: bool,
    scope: &CallScope<'_>,
) -> Result<AnalyzedDiff, String> {
    let PreparedDiffBase {
        changed_paths,
        target_paths,
        image: base_image,
    } = materialize_prepared_diff_base(prepared)?;
    let target_image = {
        let _scope = profiling::scope("diff_exact.materialize_target");
        prepared.materialize_target(&target_paths)?
    };
    analyze_prepared_diff_from_images(
        prepared,
        include_tests,
        base_image,
        target_image,
        changed_paths,
        scope,
    )
}

pub(crate) fn analyze_prepared_diff_with_target_image(
    prepared: &PreparedDiff,
    include_tests: bool,
    whole_target: &EndpointAnalysis,
) -> Result<AnalyzedDiff, String> {
    let PreparedDiffBase {
        changed_paths,
        target_paths,
        image: base_image,
    } = materialize_prepared_diff_base(prepared)?;
    let target_image = {
        let _scope = profiling::scope("diff_exact.materialize_target_scope");
        select_target_scope_from_whole_image(prepared, whole_target, &target_paths)?
    };
    analyze_prepared_diff_from_images(
        prepared,
        include_tests,
        base_image,
        target_image,
        changed_paths,
        &CallScope::ChangedFiles,
    )
}

struct PreparedDiffBase {
    changed_paths: Vec<String>,
    target_paths: Vec<String>,
    image: RevisionImage,
}

fn materialize_prepared_diff_base(prepared: &PreparedDiff) -> Result<PreparedDiffBase, String> {
    let (changed_paths, base_paths, target_paths) = symbol_change_paths(prepared);
    let base_repository = prepared.repository_for(prepared.base);
    let image = {
        let _scope = profiling::scope("diff_exact.materialize_base");
        RevisionImage::materialize(
            &base_repository.repo,
            prepared.base,
            Some(&base_paths),
            &base_repository.alternate_object_dirs,
            prepared.shared_cache(),
            Some(&prepared.retention_budget),
            &prepared.cancellation,
        )?
    };
    Ok(PreparedDiffBase {
        changed_paths,
        target_paths,
        image,
    })
}

/// One-based lines per workspace-relative path.
type SelectedLines = BTreeMap<String, BTreeSet<usize>>;

fn is_go_path(path: &str) -> bool {
    path_language(Path::new(path)) == Language::Go
}

fn selects_lines(selected: &SelectedLines) -> bool {
    selected.values().any(|lines| !lines.is_empty())
}

/// Git ends a line at LF only, while the analyzer also ends one at a lone CR.
/// Select every analyzer line that overlaps a selected Git line of `path`. A
/// file the endpoint cannot read keeps its Git lines, and the graph then
/// reports the file as unavailable.
fn analyzer_lines(
    analyzer: &dyn IAnalyzer,
    path: &str,
    lines: &BTreeSet<usize>,
) -> BTreeSet<usize> {
    if lines.is_empty() {
        return BTreeSet::new();
    }
    let source = analyzer
        .project()
        .file_by_rel_path(Path::new(path))
        .and_then(|file| analyzer.indexed_source(&file));
    match source {
        Some(source) => analyzer_lines_of(&source, lines.clone()),
        None => lines.clone(),
    }
}

fn analyzer_lines_of(source: &str, lines: BTreeSet<usize>) -> BTreeSet<usize> {
    if !source.as_bytes().contains(&b'\r') {
        return lines;
    }
    let starts = compute_line_starts(source);
    let mut selected = BTreeSet::new();
    let mut start = 0;
    for (index, text) in source.split_inclusive('\n').enumerate() {
        let end = start + text.len();
        if lines.contains(&(index + 1)) {
            let first = find_line_index_for_offset(&starts, start);
            let last = find_line_index_for_offset(&starts, end - 1);
            selected.extend(first + 1..=last + 1);
        }
        start = end;
    }
    selected
}

/// Open every Go file of a committed endpoint, reusing the unchanged rows of
/// `base` when it is given. An endpoint image holds the changed files and what
/// they name, which cannot prove that a Go call has no second candidate; the
/// whole tree can.
fn open_committed_go_view(
    prepared: &PreparedDiff,
    snapshot: Snapshot,
    root: &Path,
    base: Option<&PinnedTreeView>,
) -> Result<PinnedTreeView, String> {
    let _phase = prepared
        .cancellation
        .enter_phase(format!("opening the Go files of {}", snapshot.label()));
    let repository = prepared.repository_for(snapshot);
    let tree = snapshot_tree(&repository.repo, snapshot)?.id().into();
    let objects = Arc::new(RevisionObjectDatabase::new(
        &repository.repo,
        &repository.alternate_object_dirs,
    ));
    let logical_root = TreeLogicalRoot::for_repo(&LogicalRepoId::from_explicit_id(format!(
        "analyze-diff:{}",
        root.display()
    )));
    // The object database repository may be private to this request, so the
    // checkout is what names the host context and the pack catalog.
    let project = RevisionImageProject::from_revision_tree(
        objects,
        tree,
        logical_root.as_path().to_path_buf(),
        None,
        HostExternalContext::for_committed_revision(Some(root.to_path_buf())),
        Some(root.to_path_buf()),
    )
    .map_err(|error| format!("unable to inventory tree {tree}: {error}"))?;
    if prepared.cancellation.is_cancelled() {
        return Err(format!("cancelled after listing {}", snapshot.label()));
    }
    let blobs = Some(project.blob_identities());
    let project: Arc<dyn Project> = Arc::new(project);
    let cancellation = &prepared.cancellation;
    match (base, prepared.shared_cache()) {
        (Some(base), Some(cache)) => {
            WorkspaceAnalyzer::open_tree_view_from_base(base, project, cache, blobs, cancellation)
        }
        (_, cache) => WorkspaceAnalyzer::open_tree_view(
            project,
            AnalyzerConfig::default(),
            Some(&BTreeSet::from([Language::Go])),
            cache,
            blobs,
            &prepared.retention_budget,
            cancellation,
        ),
    }
    .map_err(|error| format!("unable to open the Go files of tree {tree}: {error}"))
}

/// Activate the installed packs a committed endpoint selects.
fn activate_installed_models(
    workspace: &WorkspaceAnalyzer,
    options: &DiffAnalysisOptions,
    shipped_models: bool,
    cancellation: &CancellationToken,
) -> Result<(), String> {
    if let Some(refusal) = &options.semantic_models_refused {
        return Err(refusal.clone());
    }
    if let Some(host) = &options.host_activation {
        workspace.bind_host_activation_context(Arc::clone(host))?;
    }
    let project = workspace.analyzer().project();
    let config =
        load_workspace_packs_config_for_project(project).map_err(|error| error.to_string())?;
    activate_workspace_semantic_sources(
        workspace,
        &AnalyzerConfig::default(),
        WorkspaceActivationSources {
            catalog_root: project.root(),
            workspace_model_root: options.workspace_semantic_models.then(|| project.root()),
            config: config.as_ref(),
            intrinsic_shipped_models: shipped_models,
        },
        cancellation,
    )
    .map(|_| ())
    .map_err(|error| error.to_string())
}

fn graph_reason(code: &str, message: String) -> UsageGraphIncompleteReason {
    UsageGraphIncompleteReason {
        refused_ecosystem: None,
        discovery_error: None,
        path: None,
        module_path: None,
        code: code.into(),
        message,
    }
}

/// The declarations the graph's nodes stand for.
fn graph_declarations(analyzer: &dyn IAnalyzer, graph: &UsageGraphResult) -> Vec<CodeUnit> {
    let ids = graph
        .nodes
        .iter()
        .map(|node| &node.id)
        .collect::<BTreeSet<_>>();
    graph
        .nodes
        .iter()
        .filter_map(|node| analyzer.project().file_by_rel_path(Path::new(&node.path)))
        .collect::<BTreeSet<_>>()
        .iter()
        .flat_map(|file| analyzer.declarations(file))
        .filter(|unit| ids.contains(&unit.declaration_id()))
        .collect()
}

/// The calls of the selected Go lines, attributed over the whole endpoint, with
/// what `read` takes from the graph and its declarations. One scope covers every
/// read, so a read that fails in `read` leaves the graph incomplete too.
fn go_line_graph<T>(
    workspace: &WorkspaceAnalyzer,
    lines: &SelectedLines,
    cancellation: &CancellationToken,
    read: impl FnOnce(&dyn IAnalyzer, &UsageGraphResult, &[CodeUnit]) -> T,
) -> (UsageGraphResult, T) {
    let analyzer = workspace.analyzer();
    let scope = AnalyzerQueryScope::with_cancellation(analyzer, cancellation);
    let mut graph = usage_graph_at_lines(analyzer, lines, cancellation);
    let named = graph_declarations(analyzer, &graph);
    if named.len() < graph.nodes.len() {
        graph.complete = false;
        graph.edges.clear();
        graph.incomplete_reasons.push(graph_reason(
            "query_failed",
            "a declaration of the selected calls is missing from the index".into(),
        ));
    }
    // Only declarations that share a graph name can make it ambiguous.
    let sharing = named
        .iter()
        .flat_map(|unit| analyzer.declarations_sharing_name(unit));
    ensure_unambiguous_attribution_among(analyzer, sharing, &mut graph);
    let answer = read(analyzer, &graph, &named);
    if let Err(gap) = scope.read_completion() {
        graph.complete = false;
        graph
            .incomplete_reasons
            .push(graph_reason("read_incomplete", format!("{gap:?}")));
    }
    (graph, answer)
}

/// The `declarations` of the graph that its edges call. The endpoint image names
/// only the symbols of its own files, and a whole view also calls into others.
fn called_symbols(
    analyzer: &dyn IAnalyzer,
    graph: &UsageGraphResult,
    declarations: &[CodeUnit],
    include_tests: bool,
) -> Vec<SymbolSnapshot> {
    let called = graph
        .edges
        .iter()
        .map(|edge| &edge.to_id)
        .collect::<BTreeSet<_>>();
    let mut symbols = Vec::new();
    for unit in declarations {
        if unit.is_synthetic() || !called.contains(&unit.declaration_id()) {
            continue;
        }
        let path = brokk_bifrost_core::path_utils::rel_path_string(unit.source());
        let is_test = declaration_test_status(analyzer, unit, &path, !include_tests);
        if is_test == Some(true) && !include_tests {
            continue;
        }
        let Some(range) = brokk_bifrost_analysis::analyzer::primary_range(&analyzer.ranges(unit))
        else {
            continue;
        };
        let key = SymbolKey {
            fqn: unit.fq_name(),
            kind: kind_name(unit.kind()).to_string(),
            language: language_for_path(unit.source().rel_path()),
        };
        symbols.push(SymbolSnapshot {
            symbol: CommitSymbol {
                fqn: key.fqn.clone(),
                name: unit.identifier().to_string(),
                kind: key.kind.clone(),
                signature: analyzer
                    .signatures(unit)
                    .first()
                    .map(|signature| signature.to_string())
                    .or_else(|| unit.signature().map(str::to_string))
                    .unwrap_or_default(),
                path,
                start_line: range.start_line,
                end_line: range.end_line,
                language: key.language.clone(),
                is_test,
            },
            key,
            token_sig: None,
        });
    }
    symbols
}

fn committed_go_graph<T: Default>(
    view: &Result<PinnedTreeView, String>,
    options: &DiffAnalysisOptions,
    lines: &SelectedLines,
    image: &dyn IAnalyzer,
    cancellation: &CancellationToken,
    read: impl FnOnce(&dyn IAnalyzer, &UsageGraphResult, &[CodeUnit]) -> T,
) -> (UsageGraphResult, T) {
    let view = match view {
        Ok(view) => view.analyzer(),
        Err(error) => {
            let graph = unavailable_go_graph(image, cancellation, error.clone());
            return (graph, T::default());
        }
    };
    // A diff does not wait for a download the host has running.
    let pending = shipped_semantic_packs_pending();
    let activated = activate_installed_models(view, options, pending.is_none(), cancellation);
    let (mut graph, answer) = go_line_graph(view, lines, cancellation, read);
    if let Err(error) = activated {
        graph.complete = false;
        graph.incomplete_reasons.push(graph_reason(
            "semantic_models_unavailable",
            format!("the installed semantic models of this endpoint did not activate: {error}"),
        ));
    }
    if let Some(pending) = pending.filter(|_| !graph.complete) {
        graph.incomplete_reasons.push(graph_reason(
            "semantic_models_pending",
            format!("semantic models are still being installed: {pending}"),
        ));
    }
    (graph, answer)
}

fn unavailable_go_graph(
    image: &dyn IAnalyzer,
    cancellation: &CancellationToken,
    message: String,
) -> UsageGraphResult {
    let code = if cancellation.is_timed_out() {
        "time_budget"
    } else if cancellation.is_cancelled() {
        "cancelled"
    } else {
        "unavailable_canonical_facts"
    };
    unavailable_graph(image, code, message)
}

/// The Go graphs of both endpoints, and the symbols the target graph calls.
struct GoLineGraphs {
    before: UsageGraphResult,
    after: UsageGraphResult,
    called: Vec<SymbolSnapshot>,
}

/// Read the Go graphs of both endpoints. `images` are the endpoint images, which
/// only describe an endpoint whose Go files could not be read.
///
/// No whole view of a working tree is proven to match the disk yet (#22945), so
/// Go lines selected there stay unresolved. The base is then not opened either:
/// every change to report would need the target.
fn go_line_graphs(
    prepared: &PreparedDiff,
    root: &Path,
    options: &DiffAnalysisOptions,
    before: &SelectedLines,
    after: &SelectedLines,
    images: [&dyn IAnalyzer; 2],
    include_tests: bool,
) -> GoLineGraphs {
    assert!(prepared.base.is_immutable(), "a diff base is committed");
    let open = |snapshot: Snapshot, base| {
        if selects_lines(after) && !prepared.target.is_immutable() {
            return Err(
                "Go calls are not resolved when the target is the working tree; \
                 commit the change and pass that commit as `target`"
                    .to_string(),
            );
        }
        // A started listing runs to its end (#22947), so start none too late.
        if prepared.cancellation.is_cancelled() {
            return Err(format!("cancelled before reading {}", snapshot.label()));
        }
        open_committed_go_view(prepared, snapshot, root, base)
    };
    // A target opened after the base starts from it and stores only what differs.
    let base = selects_lines(before).then(|| open(prepared.base, None));
    let target = selects_lines(after).then(|| {
        let base = base.as_ref().and_then(|base| base.as_ref().ok());
        open(prepared.target, base)
    });
    let context = brokk_bifrost_analysis::analyzer::CarriedContext::current();
    let [image_before, image_after] = images;
    let cancellation = &prepared.cancellation;
    let (before, (after, called)) = rayon::join(
        || {
            context.run(|| {
                let Some(view) = &base else {
                    return usage_graph_at_lines(image_before, before, cancellation);
                };
                let read = |_: &_, _: &_, _: &_| ();
                committed_go_graph(view, options, before, image_before, cancellation, read).0
            })
        },
        || {
            context.run(|| {
                let Some(view) = &target else {
                    let graph = usage_graph_at_lines(image_after, after, cancellation);
                    return (graph, Vec::new());
                };
                let read = |analyzer: &_, graph: &_, declarations: &_| {
                    called_symbols(analyzer, graph, declarations, include_tests)
                };
                committed_go_graph(view, options, after, image_after, cancellation, read)
            })
        },
    );
    GoLineGraphs {
        before,
        after,
        called,
    }
}

/// Add an endpoint's Go graph to the graph of its other languages, to report the
/// endpoint as one. The changes are compared before, so that a gap in one of the
/// two graphs withholds no change of the other.
fn merge_go_graph(graph: &mut UsageGraphResult, go: UsageGraphResult) {
    let UsageGraphResult {
        scope_obligations,
        withheld_references,
        withheld_references_complete,
        complete,
        session_subset,
        nodes,
        edges,
        truncated_symbols,
        incomplete_reasons,
        file_notes,
        build_configurations,
        csharp_compilations: _,
    } = go;
    graph.scope_obligations.extend(scope_obligations);
    graph.withheld_references.extend(withheld_references);
    graph.withheld_references_complete &= withheld_references_complete;
    graph.complete &= complete;
    graph.session_subset = graph.session_subset.take().or(session_subset);
    graph.nodes.extend(nodes);
    graph.edges.extend(edges);
    graph.truncated_symbols.extend(truncated_symbols);
    graph.incomplete_reasons.extend(incomplete_reasons);
    graph.file_notes.extend(file_notes);
    graph.build_configurations.extend(build_configurations);
}

fn analyze_prepared_diff_from_images(
    prepared: &PreparedDiff,
    include_tests: bool,
    base_image: RevisionImage,
    target_image: RevisionImage,
    changed_paths: Vec<String>,
    scope: &CallScope<'_>,
) -> Result<AnalyzedDiff, String> {
    let call_edges = scope.edges();
    let PreparedSymbolChanges {
        symbol_changes,
        context,
    } = analyze_prepared_symbol_changes_from_images(
        prepared,
        include_tests,
        base_image,
        target_image,
        changed_paths,
    )?;
    let PatchSymbols {
        mut edited,
        mut introduced,
        mut deleted,
        mut moved,
        signature_changes,
    } = symbol_changes.into_patch_symbols();
    // Each image is rejoined to the analyzer built over it, and
    // `EndpointAnalysis` declares the analyzer first so the analyzer drops
    // before the object database owner it reads through.
    let SymbolChangesContext {
        mut incomplete,
        _base_image: base_image,
        _target_image: target_image,
        base_analyzer,
        target_analyzer,
        mut after,
        base_tests,
        target_tests,
        changed_paths,
    } = context;
    let base = prepared.base;
    let target = prepared.target;
    let file_changes = &prepared.file_changes;

    for analyzer in [base_analyzer.analyzer(), target_analyzer.analyzer()] {
        if call_edges == DiffCallEdges::ChangedFiles {
            crate::result_incomplete::ensure_resolution_allowing_cancellation(
                analyzer,
                &prepared.cancellation,
            )?;
            continue;
        }
        // Selected Go lines are read from whole views, never from these images,
        // so Go is not prepared here and its preparation cannot fail the diff.
        let mut languages = analyzer.languages();
        languages.remove(&Language::Go);
        let languages = languages.into_iter().collect::<Vec<_>>();
        if let Err(crate::result_incomplete::ResolutionPrepStop::Unavailable(message)) =
            ensure_resolution_of_languages(analyzer, &languages, &prepared.cancellation)
        {
            return Err(message);
        }
    }
    let base_scope = AnalyzerQueryScope::new(base_analyzer.analyzer());
    let target_scope = AnalyzerQueryScope::new(target_analyzer.analyzer());
    let import_changes = if prepared.cancellation.is_cancelled() {
        Vec::new()
    } else {
        import_changes(
            base_analyzer.analyzer(),
            target_analyzer.analyzer(),
            &changed_paths,
        )
    };
    let (mut base_graph_paths, mut target_graph_paths) = endpoint_graph_paths(file_changes);
    // A changed file proven to hold test code only roots no graph, so a
    // reference it leaves unresolved does not open the calls that stay.
    let test_files = |analyzer: &dyn IAnalyzer, paths: &mut Vec<String>| {
        if include_tests {
            return HashSet::new();
        }
        paths
            .extract_if(.., |path| is_proven_test_file(analyzer, path))
            .collect::<HashSet<_>>()
    };
    let base_test_files = test_files(base_analyzer.analyzer(), &mut base_graph_paths);
    let target_test_files = test_files(target_analyzer.analyzer(), &mut target_graph_paths);
    let (mut selected_before, mut selected_after) = (SelectedLines::new(), SelectedLines::new());
    if call_edges == DiffCallEdges::ChangedLines {
        for (path, lines) in &prepared.changed_lines {
            if !is_parseable_path(path) {
                continue;
            }
            if !base_test_files.contains(path) {
                let lines = analyzer_lines(base_analyzer.analyzer(), path, &lines.old);
                selected_before.insert(path.clone(), lines);
            }
            if !target_test_files.contains(path) {
                let lines = analyzer_lines(target_analyzer.analyzer(), path, &lines.new);
                selected_after.insert(path.clone(), lines);
            }
        }
    }
    let mut go_graphs = None;
    if let CallScope::ChangedLines { root, options } = scope {
        let go_before = selected_before
            .extract_if(.., |path, _| is_go_path(path))
            .collect();
        let go_after = selected_after
            .extract_if(.., |path, _| is_go_path(path))
            .collect();
        if selects_lines(&go_before) || selects_lines(&go_after) {
            go_graphs = Some(go_line_graphs(
                prepared,
                root,
                options,
                &go_before,
                &go_after,
                [base_analyzer.analyzer(), target_analyzer.analyzer()],
                include_tests,
            ));
        }
    }
    // Parsing is serialized by the shared-store build lock. Once both
    // analyzers exist, their independent query work can share the query pool.
    let cancellation = &prepared.cancellation;
    let attribution = brokk_bifrost_analysis::analyzer::CarriedContext::current();
    let (mut graph_before, mut graph_after) = rayon::join(
        || {
            attribution.run(|| {
                if call_edges == DiffCallEdges::ChangedLines {
                    return usage_graph_at_lines(
                        base_analyzer.analyzer(),
                        &selected_before,
                        cancellation,
                    );
                }
                usage_graph_with_cancellation(
                    base_analyzer.analyzer(),
                    UsageGraphParams {
                        include_same_owner: false,
                        include_tests: true,
                        paths: Some(base_graph_paths),
                        depth: 1,
                    },
                    cancellation.clone(),
                )
            })
        },
        || {
            attribution.run(|| {
                if call_edges == DiffCallEdges::ChangedLines {
                    return usage_graph_at_lines(
                        target_analyzer.analyzer(),
                        &selected_after,
                        cancellation,
                    );
                }
                usage_graph_with_cancellation(
                    target_analyzer.analyzer(),
                    UsageGraphParams {
                        include_same_owner: false,
                        include_tests: true,
                        paths: Some(target_graph_paths),
                        depth: 1,
                    },
                    cancellation.clone(),
                )
            })
        },
    );
    if call_edges == DiffCallEdges::ChangedLines {
        ensure_unambiguous_diff_attribution(base_analyzer.analyzer(), &mut graph_before);
        ensure_unambiguous_diff_attribution(target_analyzer.analyzer(), &mut graph_after);
    }
    let mut pairs = vec![(graph_before, graph_after)];
    if let Some(go) = go_graphs {
        for symbol in go.called {
            after.entry(symbol.key.clone()).or_insert(symbol);
        }
        pairs.push((go.before, go.after));
    }
    let renames = fqn_renames(&moved);
    let mut deltas = HashMap::new();
    let mut dependency_symbols = Vec::new();
    for (before, after_graph) in &mut pairs {
        // Test code is removed by its caller only. Production code cannot call
        // code that exists only in tests, so its callee has a production
        // declaration too, even when a `#[cfg(test)]` variant hides it.
        for (graph, tests) in [
            (&mut *before, &base_tests),
            (&mut *after_graph, &target_tests),
        ] {
            graph
                .edges
                .retain(|edge| !tests.contains(&(edge.from.clone(), edge.language.clone())));
        }
        if call_edges == DiffCallEdges::ChangedLines {
            refuse_uncertain_moved_correspondence(before, after_graph, &moved);
        }
        // Every key names its language, so the pairs share none.
        let changes = diff_call_edges(before, after_graph, &renames, &after, call_edges);
        deltas.extend(changes.deltas);
        dependency_symbols.extend(changes.dependency_symbols);
    }
    sort_symbols(&mut dependency_symbols);
    let (graph_before, graph_after) = pairs
        .into_iter()
        .reduce(|(mut before, mut after), go| {
            merge_go_graph(&mut before, go.0);
            merge_go_graph(&mut after, go.1);
            (before, after)
        })
        .expect("the endpoint images always have a graph pair");
    let call_analysis = DiffCallAnalysis::from_graphs(call_edges, &graph_before, &graph_after);

    // Hand each patch symbol the callee delta recorded under its name, so the
    // consumer never has to join a flat edge list against the symbol lists. A
    // symbol that was both edited and moved appears in two lists and takes the
    // same delta twice, which is why this reads the map instead of draining it.
    //
    // Claims are per direction, not per symbol: a one-sided record claims only
    // the direction it can express. An fqn that names a function at one endpoint
    // and a class at the other is introduced and deleted at once, and each
    // record then still reports its own half rather than swallowing both.
    let mut claimed_added: HashSet<CallerKey> = HashSet::new();
    let mut claimed_removed: HashSet<CallerKey> = HashSet::new();
    for pair in &mut edited {
        let key = symbol_edge_key(&pair.after);
        if let Some(delta) = deltas.get(&key) {
            pair.added_calls.clone_from(&delta.added);
            pair.removed_calls.clone_from(&delta.removed);
        }
        claimed_added.insert(key.clone());
        claimed_removed.insert(key);
    }
    for record in &mut moved {
        let key = symbol_edge_key(&record.after);
        if let Some(delta) = deltas.get(&key) {
            record.added_calls.clone_from(&delta.added);
            record.removed_calls.clone_from(&delta.removed);
        }
        claimed_added.insert(key.clone());
        claimed_removed.insert(key);
    }
    for record in &mut introduced {
        let key = symbol_edge_key(&record.after);
        if let Some(delta) = deltas.get(&key) {
            record.calls.clone_from(&delta.added);
        }
        claimed_added.insert(key);
    }
    for record in &mut deleted {
        let key = symbol_edge_key(&record.before);
        if let Some(delta) = deltas.get(&key) {
            record.called.clone_from(&delta.removed);
        }
        claimed_removed.insert(key);
    }
    let unattributed_call_edge_changes =
        flatten_unattributed(deltas, &claimed_added, &claimed_removed);

    let patch_symbols = PatchSymbols {
        edited,
        introduced,
        deleted,
        moved,
        signature_changes,
    };
    let large_callsite_symbols = large_callsite_symbols(
        graph_before.truncated_symbols,
        graph_after.truncated_symbols,
    );

    incomplete.extend(crate::result_incomplete::query_read_incomplete(&base_scope));
    incomplete.extend(crate::result_incomplete::query_read_incomplete(
        &target_scope,
    ));
    drop(target_scope);
    drop(base_scope);
    Ok(AnalyzedDiff {
        result: DiffAnalysisResult {
            incomplete,
            call_analysis,
            endpoints: DiffEndpoints {
                base: base.label(),
                target: target.label(),
            },
            file_changes: file_changes.clone(),
            patch_symbols,
            dependency_symbols,
            import_changes,
            unattributed_call_edge_changes,
            large_callsite_symbols,
        },
        base: EndpointAnalysis {
            analyzer: base_analyzer,
            image: base_image,
            // The endpoint reads its sources from the isolated object
            // database, so it carries the directory that holds it.
            _owner: prepared
                .repository_for(prepared.base)
                ._temp
                .as_ref()
                .map(Arc::clone),
        },
        target: EndpointAnalysis {
            analyzer: target_analyzer,
            image: target_image,
            _owner: prepared
                .repository_for(prepared.target)
                ._temp
                .as_ref()
                .map(Arc::clone),
        },
    })
}

struct DiffRepository {
    repo: Repository,
    /// Object directories explicitly trusted by the host for this request.
    /// libgit2 attaches them in memory; Git subprocesses receive the identical
    /// closed set through `GIT_ALTERNATE_OBJECT_DIRECTORIES`.
    alternate_object_dirs: Vec<PathBuf>,
    // Must outlive `repo`: it owns the private bare repository backing an
    // immutable comparison.
    _temp: Option<Arc<EphemeralOdbDir>>,
}

fn open_repository(
    root: &Path,
    options: &DiffAnalysisOptions,
    bare: bool,
) -> Result<DiffRepository, String> {
    let repo = if bare {
        let discovered = Repository::open(root)
            .map_err(|err| format!("not a git repository at project root: {err}"))?;
        let source_objects = discovered.commondir().join("objects");
        let temp = Arc::new(EphemeralOdbDir::new("immutable-odb")?);
        let repo = Repository::init_bare(temp.path()).map_err(|err| {
            format!(
                "unable to create isolated immutable diff repository {}: {err}",
                temp.path().display()
            )
        })?;
        add_odb_alternate(&repo, &source_objects, "repository object directory")?;
        let mut alternate_object_dirs = vec![source_objects];
        let repo = attach_snapshot_alternate(repo, options, &mut alternate_object_dirs)?;
        return Ok(DiffRepository {
            repo,
            alternate_object_dirs,
            _temp: Some(temp),
        });
    } else {
        Repository::open(root)
    }
    .map_err(|err| format!("not a git repository at project root: {err}"))?;
    let mut alternate_object_dirs = Vec::new();
    attach_snapshot_alternate(repo, options, &mut alternate_object_dirs).map(|repo| {
        DiffRepository {
            repo,
            alternate_object_dirs,
            _temp: None,
        }
    })
}

fn attach_snapshot_alternate(
    repo: Repository,
    options: &DiffAnalysisOptions,
    alternate_object_dirs: &mut Vec<PathBuf>,
) -> Result<Repository, String> {
    if let Some(path) = options.snapshot_object_dir.as_deref() {
        add_odb_alternate(&repo, path, "configured diff snapshot object directory")?;
        alternate_object_dirs.push(path.to_path_buf());
    }
    Ok(repo)
}

fn add_odb_alternate(repo: &Repository, path: &Path, description: &str) -> Result<(), String> {
    if !path.is_dir() {
        return Err(format!(
            "{description} {} does not exist or is not a directory",
            path.display()
        ));
    }
    let path_str = path
        .to_str()
        .ok_or_else(|| format!("{description} {} is not valid UTF-8", path.display()))?;
    repo.odb()
        .and_then(|odb| odb.add_disk_alternate(path_str))
        .map_err(|err| format!("unable to attach {description} {}: {err}", path.display()))
}

/// A diff's file changes, changed lines, and, for a working-tree target, the
/// overlay that describes its listing against the base tree.
#[derive(Debug)]
struct DiffMetadata {
    file_changes: Vec<FileChange>,
    changed_lines: BTreeMap<String, ChangedLines>,
    worktree_overlay: Option<WorktreeOverlay>,
    // These paths still participate in source verification, including when a
    // previously selected untracked file has turned into a nested repository.
    worktree_directory_paths: Vec<String>,
}

fn diff_metadata(
    repo: &Repository,
    base: Snapshot,
    target: Snapshot,
) -> Result<DiffMetadata, WorktreeDiffError> {
    let base_tree = snapshot_tree(repo, base)?;
    let mut opts = DiffOptions::new();
    let mut diff = match target {
        Snapshot::Commit(_) | Snapshot::Tree(_) => {
            let target_tree = snapshot_tree(repo, target)?;
            repo.diff_tree_to_tree(Some(&base_tree), Some(&target_tree), Some(&mut opts))
                .map_err(|err| format!("diff failed: {err}"))
        }
        Snapshot::Worktree => {
            // A bare repository has no worktree endpoint. Validate it before the
            // skip-worktree guard reads the workdir: the guard's generic
            // no-working-directory error otherwise replaces the documented
            // `target` guidance.
            worktree_root(repo)?;
            // Bundled libgit2 ignores `SKIP_WORKTREE` when diffing the worktree,
            // which would emit absent sparse entries as deletions. Certify before
            // and after diff generation (before rename detection) until the
            // follow-up `base -> index` synthesis lands (#13089).
            let guard = brokk_bifrost_core::gitblob::SkipWorktreeDiffGuard::capture(repo)?;
            // `git diff <base>` semantics: staged and unstaged changes combined,
            // plus brand-new files as `added` (ignored files stay excluded).
            // `show_untracked_content` is what makes an untracked file's lines
            // appear as `+` hunks, which is how its symbols get attributed.
            opts.include_untracked(true)
                .recurse_untracked_dirs(true)
                .show_untracked_content(true);
            let diff = brokk_bifrost_core::gitblob::diff_tree_to_workdir_with_index(
                repo,
                Some(&base_tree),
                Some(&mut opts),
            )?;
            guard.verify(repo, &diff)?;
            Ok(diff)
        }
    }?;
    let _ = diff.find_similar(None);
    if target == Snapshot::Worktree {
        let mut invalid = BTreeSet::new();
        for delta in diff.deltas() {
            for raw in [delta.old_file().path_bytes(), delta.new_file().path_bytes()]
                .into_iter()
                .flatten()
            {
                if representable_worktree_path(raw).is_none() {
                    invalid.insert(escaped_git_path(raw));
                }
            }
        }
        if !invalid.is_empty() {
            return Err(WorktreeDiffError::UnrepresentablePath(
                invalid.into_iter().collect(),
            ));
        }
    }
    // The same deltas describe the worktree endpoint's listing against the
    // base tree; no second status walk.
    let overlay = (target == Snapshot::Worktree)
        .then(|| worktree_overlay(&diff))
        .flatten();

    let mut changes = Vec::new();
    let mut worktree_directory_paths = Vec::new();
    for delta in diff.deltas() {
        let old = delta.old_file();
        let new = delta.new_file();
        if target == Snapshot::Worktree
            && delta.status() == Delta::Untracked
            && new.exists()
            && new.mode() == git2::FileMode::Tree
            && !old.exists()
        {
            let path = new
                .path_bytes()
                .and_then(representable_worktree_path)
                .expect("untracked directory has a validated worktree path");
            worktree_directory_paths.push(path.to_owned());
            continue;
        }
        let old_path = old.path().map(path_string);
        let new_path = new.path().map(path_string);
        let display_path = new_path
            .clone()
            .or_else(|| old_path.clone())
            .unwrap_or_default();
        changes.push(FileChange {
            old_path: old_path.filter(|old| Some(old) != new_path.as_ref()),
            path: new_path,
            status: delta_status(delta.status()).to_string(),
            insertions: 0,
            deletions: 0,
            is_binary: false,
            is_test: test_paths::is_test_like_path(
                &display_path,
                path_language(Path::new(&display_path)),
            ),
            is_parseable: is_parseable_path(&display_path),
        });
    }

    // One walk feeds two consumers keyed differently on purpose. `changed_lines`
    // is keyed per side -- `+` lines under the postimage path and `-` lines
    // under the preimage path -- because symbol ranges resolve against the
    // endpoint they came from, so a rename must not cross-contaminate. The
    // per-file counts are keyed by the delta's display path, matching how
    // `changes` is looked up below, and cover every file the diff touches
    // rather than only the parseable ones.
    let mut changed_lines: BTreeMap<String, ChangedLines> = BTreeMap::new();
    let mut counts: BTreeMap<String, FileLineCounts> = BTreeMap::new();
    diff.print(DiffFormat::Patch, |delta, _hunk, line| {
        // A delta always names at least one side; a hypothetical pathless one
        // accumulates under the empty key, which no `FileChange` ever looks up.
        let display_path = delta
            .new_file()
            .path()
            .or_else(|| delta.old_file().path())
            .map(path_string)
            .unwrap_or_default();
        let counts = counts.entry(display_path).or_default();
        // Git emits no line hunks for binary content, so a binary delta reaches
        // this callback only as a `Binary files ... differ` marker; that plus
        // the flag libgit2 sets once it has inspected the content is what makes
        // `is_binary` true with both counts left at 0.
        if delta.flags().contains(git2::DiffFlags::BINARY) || line.origin() == 'B' {
            counts.is_binary = true;
        }
        match line.origin() {
            '+' => {
                counts.insertions += 1;
                if let (Some(path), Some(line_no)) =
                    (delta.new_file().path().map(path_string), line.new_lineno())
                {
                    changed_lines
                        .entry(path)
                        .or_default()
                        .new
                        .insert(line_no as usize);
                }
            }
            '-' => {
                counts.deletions += 1;
                if let (Some(path), Some(line_no)) =
                    (delta.old_file().path().map(path_string), line.old_lineno())
                {
                    changed_lines
                        .entry(path)
                        .or_default()
                        .old
                        .insert(line_no as usize);
                }
            }
            _ => {}
        }
        true
    })
    .map_err(|err| format!("unable to enumerate diff lines: {err}"))?;

    for change in &mut changes {
        // A delta the walk never reported a line for keeps the zeroes it was
        // built with, which is already the right answer for it.
        if let Some(counts) = change
            .path
            .as_ref()
            .or(change.old_path.as_ref())
            .and_then(|path| counts.get(path))
        {
            change.insertions = counts.insertions;
            change.deletions = counts.deletions;
            change.is_binary = counts.is_binary;
        }
    }
    changes.sort_by(|a, b| {
        a.path
            .as_deref()
            .or(a.old_path.as_deref())
            .cmp(&b.path.as_deref().or(b.old_path.as_deref()))
    });
    Ok(DiffMetadata {
        file_changes: changes,
        changed_lines,
        worktree_overlay: overlay,
        worktree_directory_paths,
    })
}

fn snapshot_tree(repo: &Repository, snapshot: Snapshot) -> Result<git2::Tree<'_>, String> {
    match snapshot {
        Snapshot::Commit(oid) => repo
            .find_commit(oid)
            .and_then(|commit| commit.tree())
            .map_err(|err| format!("unable to read tree for commit {oid}: {err}")),
        Snapshot::Tree(oid) => repo
            .find_tree(oid)
            .map_err(|err| format!("unable to read tree {oid}: {err}")),
        Snapshot::Worktree => Err("working tree has no immutable Git tree".to_string()),
    }
}

/// An analyzable image of one diff endpoint.
///
/// An immutable endpoint -- a commit or a bare tree -- is analyzed through a
/// [`RevisionImageProject`] over its resolved tree: every byte is served from
/// the repository's object database under a synthetic root that names no
/// directory. Nothing is copied to disk and no placeholder inode is created.
/// The working-tree endpoint is analyzed in place from the real project root.
///
/// What a snapshot names depends on which materializer built it. The two
/// path-restricted ones (`materialize`, `materialize_symbols`) name the diff's
/// own changed paths plus what `select_snapshot_files` adds for name
/// resolution and newly-referenced packages.
/// A symbol-only worktree image names only its selected paths and ambient
/// identity manifests; it deliberately has no view stamp or live delegate
/// because symbol pairing never resolves dependencies.
/// `materialize_file_dependencies` names the whole selected ecosystem, because
/// a file graph that omits a file reads its absence as absence.
/// Either way the image names every file it claims to analyze, with the blob
/// id that identifies it.
pub(crate) enum RevisionImage {
    Snapshot {
        /// The tree-backed project every read goes through. Its synthetic root
        /// names no directory.
        project: Arc<RevisionImageProject>,
        /// The regular files the project admits, in path order.
        files: Vec<PathBuf>,
        /// Everything the project's listing left out, exactly as its
        /// `all_files_with_omissions` reports it.
        omissions: Arc<Vec<WorkspaceFileOmission>>,
        /// The object database the project reads through, shared with a scoped
        /// image cut from this whole one.
        objects: Arc<RevisionObjectDatabase>,
    },
    Worktree {
        root: PathBuf,
        files: Vec<PathBuf>,
        /// The root Unknown, until `PreparedDiff::materialize_target` replaces
        /// it with the bounded-tree record of a path-restricted image.
        omissions: Arc<Vec<WorkspaceFileOmission>>,
        live_delegate: Arc<FilesystemProject>,
        live_inventory: Arc<BTreeSet<ProjectFile>>,
    },
    SymbolOnlyWorktree {
        root: PathBuf,
        files: Vec<PathBuf>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RevisionImageBuildError {
    SymbolOnlyWorktreeCannotResolve,
    Analyzer(StoreError),
}

impl std::fmt::Display for RevisionImageBuildError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SymbolOnlyWorktreeCannotResolve => formatter
                .write_str("symbol-only worktree images cannot resolve calls or file dependencies"),
            Self::Analyzer(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for RevisionImageBuildError {}

impl From<RevisionImageBuildError> for String {
    fn from(error: RevisionImageBuildError) -> Self {
        error.to_string()
    }
}

impl RevisionImage {
    fn require_dependency_resolution(&self) -> Result<(), RevisionImageBuildError> {
        if matches!(self, Self::SymbolOnlyWorktree { .. }) {
            return Err(RevisionImageBuildError::SymbolOnlyWorktreeCannotResolve);
        }
        Ok(())
    }
}

/// Exercise the worktree materialization boundary from host integration tests.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn worktree_revision_project_for_test(root: &Path) -> Result<Arc<dyn Project>, String> {
    let repo = Repository::discover(root).map_err(|error| error.to_string())?;
    let image = RevisionImage::materialize(
        &repo,
        Snapshot::Worktree,
        None,
        &[],
        None,
        None,
        &brokk_bifrost_core::cancellation::CancellationToken::default(),
    )?;
    Ok(image.project().0)
}

/// The listing omission of an image that cannot say what it left out.
fn root_unknown_omissions() -> Vec<WorkspaceFileOmission> {
    vec![WorkspaceFileOmission {
        directory_entries: None,
        link_target: None,
        path: PathBuf::new(),
        reason: WorkspaceFileOmissionReason::Unknown,
        bounded: None,
    }]
}

/// The base-to-worktree changes of a working-tree endpoint, from the diff that
/// `diff_metadata` already computes: paths the worktree holds that the base
/// tree lacks or changed, and base-tree paths it deleted. Sorted and unique.
/// Ignored files are not in the diff, as the worktree listing excludes them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct WorktreeOverlay {
    present: Vec<String>,
    absent: Vec<String>,
}

/// The overlay the deltas of a base-to-worktree diff describe, or `None` when
/// they do not describe the worktree's listing exactly: a symbolic link, a
/// gitlink or submodule change, a non-regular mode or nested repository, a
/// type change, a conflict, or a path that is not UTF-8. The caller then keeps
/// the root Unknown omission instead of claiming nothing else is missing.
fn worktree_overlay(diff: &git2::Diff<'_>) -> Option<WorktreeOverlay> {
    let regular = |file: &git2::DiffFile<'_>| {
        !file.exists()
            || matches!(
                file.mode(),
                git2::FileMode::Blob
                    | git2::FileMode::BlobGroupWritable
                    | git2::FileMode::BlobExecutable
            )
    };
    let mut present = BTreeSet::new();
    let mut absent = BTreeSet::new();
    for delta in diff.deltas() {
        if !regular(&delta.old_file()) || !regular(&delta.new_file()) {
            return None;
        }
        let old = delta.old_file().path().map(|path| path.to_str());
        let new = delta.new_file().path().map(|path| path.to_str());
        let (old, new) = (
            old.map(|path| path.map(str::to_string)),
            new.map(|path| path.map(str::to_string)),
        );
        // `Some(None)` is a path that is not UTF-8.
        if matches!(old, Some(None)) || matches!(new, Some(None)) {
            return None;
        }
        let (old, new) = (old.flatten(), new.flatten());
        match delta.status() {
            git2::Delta::Added | git2::Delta::Untracked | git2::Delta::Copied => {
                present.insert(new?);
            }
            git2::Delta::Modified => {
                present.insert(new?);
            }
            git2::Delta::Deleted => {
                absent.insert(old?);
            }
            git2::Delta::Renamed => {
                absent.insert(old?);
                present.insert(new?);
            }
            _ => return None,
        }
    }
    // A path deleted and re-added (a rename onto a deleted path) is present.
    absent.retain(|path| !present.contains(path));
    Some(WorktreeOverlay {
        present: present.into_iter().collect(),
        absent: absent.into_iter().collect(),
    })
}

/// The listing omissions of a bounded image: one typed `BoundedTree` row that
/// names the tree `tree` and the `files` the image holds, answered lazily
/// through a resolver on `objects`. A working-tree endpoint passes its
/// `overlay`: `tree` is then the comparison's base tree. When the record
/// cannot be built, because a materialized path is not UTF-8 or the object
/// database cannot read the tree, the row is the root Unknown, which says
/// anything may be missing.
fn bounded_tree_omissions(
    tree: Oid,
    files: &[PathBuf],
    overlay: &WorktreeOverlay,
    objects: &Arc<RevisionObjectDatabase>,
) -> Vec<WorkspaceFileOmission> {
    let unknown = root_unknown_omissions;
    let mut paths = Vec::with_capacity(files.len());
    for file in files {
        if file.to_str().is_none() {
            return unknown();
        }
        paths.push(brokk_bifrost_core::path_utils::workspace_relative_slash_path(file));
    }
    let record = BoundedTreeOmission::with_overlay(
        tree,
        paths,
        overlay.present.iter().cloned(),
        overlay.absent.iter().cloned(),
    );
    debug_assert!(
        objects
            .with_repository(|repo| {
                repo.find_tree(tree).is_ok_and(|root| {
                    record.materialized().iter().all(|path| {
                        root.get_path(Path::new(path)).is_ok()
                            || record.overlay_present().contains(path)
                    })
                })
            })
            .unwrap_or(false),
        "every materialized path of a bounded image is an entry of its tree {tree} or its overlay"
    );
    let sets = bounded_listing::BoundedSets {
        tree,
        materialized: Arc::clone(record.materialized()),
        overlay_present: Arc::clone(record.overlay_present()),
        overlay_absent: Arc::clone(record.overlay_absent()),
        digest: record.digest(),
    };
    match bounded_listing::GitTreeResolver::open(Arc::clone(objects), sets) {
        Ok(resolver) => vec![WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: PathBuf::new(),
            reason: WorkspaceFileOmissionReason::BoundedTree,
            bounded: Some(Arc::new(record.with_resolver(Arc::new(resolver)))),
        }],
        Err(_) => unknown(),
    }
}

fn worktree_root(repo: &Repository) -> Result<PathBuf, String> {
    repo.workdir().map(Path::to_path_buf).ok_or_else(|| {
        "repository has no working tree (a bare repository has none); pass an explicit `target` commit"
            .to_string()
    })
}

impl RevisionImage {
    /// Wrap one constructed revision project as an image.
    ///
    /// The file list and omissions are read back from the project, so the
    /// image and the project an analyzer reads through can never disagree
    /// about membership.
    fn snapshot_from_project(
        project: RevisionImageProject,
        objects: Arc<RevisionObjectDatabase>,
    ) -> Result<Self, String> {
        let project = Arc::new(project);
        let files = project.visible_files();
        let (_, omissions, _) = project
            .all_files_with_omissions()
            .map_err(|error| format!("unable to list immutable revision image: {error}"))?
            .into_parts();
        Ok(Self::Snapshot {
            project,
            files,
            omissions,
            objects,
        })
    }

    /// `paths: None` admits every file in the snapshot.
    /// `paths: Some(_)` restricts the image to those paths plus what
    /// [`select_snapshot_files_from_tree`] adds for name resolution.
    ///
    /// No revision source is written to disk: the image's [`Project`] serves
    /// every byte from the repository's object database.
    ///
    /// `cache` reaches only the path-restricted branch, whose import expansion
    /// analyzes the changed files to find the packages they now reference. The
    /// complete-tree branch has no expansion step to route: it already holds
    /// every file of the revision.
    fn materialize(
        repo: &Repository,
        snapshot: Snapshot,
        paths: Option<&[String]>,
        alternate_object_dirs: &[PathBuf],
        cache: Option<&SharedAnalyzerCache>,
        budget: Option<&brokk_bifrost_core::retention_budget::RetentionBudget>,
        cancellation: &CancellationToken,
    ) -> Result<Self, String> {
        match snapshot {
            Snapshot::Commit(_) | Snapshot::Tree(_) => {
                let tree = snapshot_tree(repo, snapshot)?;
                let tree_oid = tree.id().into();
                let objects = Arc::new(RevisionObjectDatabase::new(repo, alternate_object_dirs));
                match paths {
                    Some(paths) => {
                        let root =
                            RevisionImageProject::synthetic_revision_root("diff-target", tree_oid);
                        let host_external = revision_host_external(repo);
                        let selected = select_snapshot_files_from_tree(
                            repo,
                            &tree,
                            paths,
                            &root,
                            cache,
                            budget,
                            &objects,
                            cancellation,
                        )?;
                        let selected_paths = selected
                            .iter()
                            .map(|(path, _)| path.clone())
                            .collect::<Vec<_>>();
                        let omissions = bounded_tree_omissions(
                            tree.id(),
                            &selected_paths,
                            &WorktreeOverlay::default(),
                            &objects,
                        );
                        let project = RevisionImageProject::from_bounded_tree(
                            Arc::clone(&objects),
                            tree_oid,
                            root,
                            selected,
                            omissions,
                            host_external,
                            None,
                        )
                        .map_err(|error| {
                            format!("unable to build path-restricted revision image: {error}")
                        })?;
                        Self::snapshot_from_project(project, objects)
                    }
                    None => {
                        let root =
                            RevisionImageProject::synthetic_revision_root("diff-whole", tree_oid);
                        let host_external = revision_host_external(repo);
                        let project = RevisionImageProject::from_revision_tree(
                            Arc::clone(&objects),
                            tree_oid,
                            root,
                            None,
                            host_external,
                            None,
                        )
                        .map_err(|error| {
                            format!("unable to inventory immutable revision tree: {error}")
                        })?;
                        Self::snapshot_from_project(project, objects)
                    }
                }
            }
            Snapshot::Worktree => {
                let root = worktree_root(repo)?;
                let live_delegate = Arc::new(FilesystemProject::new(&root).map_err(|err| {
                    format!("unable to open working tree {}: {err}", root.display())
                })?);
                // The file set's root must match the live delegate's canonical
                // root. On macOS the working tree is under the /var ->
                // /private/var symlink, so the raw workdir spelling differs
                // from the root `FilesystemProject::new` records.
                let root = live_delegate.root().to_path_buf();
                let files = match paths {
                    Some(paths) => worktree_files(
                        repo,
                        &live_delegate,
                        paths,
                        budget.expect("worktree materialization requires owner budget"),
                    )?,
                    None => live_delegate
                        .all_files()
                        .map_err(|err| {
                            format!("unable to list working tree {}: {err}", root.display())
                        })?
                        .into_iter()
                        .map(|file| file.rel_path().to_path_buf())
                        .collect(),
                };
                let live_inventory = live_delegate.all_files_shared().map_err(|err| {
                    format!(
                        "unable to capture working tree inventory {}: {err}",
                        root.display()
                    )
                })?;
                Ok(Self::Worktree {
                    root,
                    files,
                    omissions: Arc::new(root_unknown_omissions()),
                    live_delegate,
                    live_inventory,
                })
            }
        }
    }

    /// Materialize only what callable discovery needs: the changed files plus
    /// ambient ancestor manifests that establish package/crate identity.
    ///
    /// Exact diff analysis uses [`Self::materialize`] because call resolution
    /// also needs imported target packages. Callable pairing never resolves
    /// calls, so recursively exporting those packages is wasted work and can
    /// be slower than exporting a complete large revision.
    fn materialize_symbols(
        repo: &Repository,
        snapshot: Snapshot,
        paths: &[String],
        alternate_object_dirs: &[PathBuf],
    ) -> Result<Self, String> {
        match snapshot {
            Snapshot::Commit(_) | Snapshot::Tree(_) => {
                let tree = snapshot_tree(repo, snapshot)?;
                let tree_oid = tree.id().into();
                let objects = Arc::new(RevisionObjectDatabase::new(repo, alternate_object_dirs));
                let selected = select_snapshot_symbol_files_from_tree(repo, &tree, paths)?;
                let selected_paths = selected
                    .iter()
                    .map(|(path, _)| path.clone())
                    .collect::<Vec<_>>();
                let omissions = bounded_tree_omissions(
                    tree.id(),
                    &selected_paths,
                    &WorktreeOverlay::default(),
                    &objects,
                );
                let root = RevisionImageProject::synthetic_revision_root("diff-symbols", tree_oid);
                let host_external = revision_host_external(repo);
                let project = RevisionImageProject::from_bounded_tree(
                    Arc::clone(&objects),
                    tree_oid,
                    root,
                    selected,
                    omissions,
                    host_external,
                    None,
                )
                .map_err(|error| format!("unable to build symbol revision image: {error}"))?;
                Self::snapshot_from_project(project, objects)
            }
            Snapshot::Worktree => {
                let root = worktree_root(repo)?;
                // Only point probes are needed, and a whole-workspace
                // `FilesystemProject` compiles every ignore file at
                // construction. A symbol-only image must not inspect unrelated
                // subtrees, so probe only the changed paths and candidate
                // manifest names through a contained root.
                let held = ContainedRoot::open(&root).map_err(|error| {
                    format!("unable to open working tree {}: {error}", root.display())
                })?;
                let files = worktree_symbol_files_in_root(&held, paths)?;
                Ok(Self::SymbolOnlyWorktree { root, files })
            }
        }
    }

    /// Materialize the bounded immutable image consumed by blast-radius's
    /// coarse file-dependency graph. Every analyzer-visible source file in a
    /// selected usage ecosystem is retained, along with the package/build
    /// inputs that existing workspace analyzers read for that ecosystem.
    ///
    /// `materialize` remains the complete-tree operation for `paths: None`;
    /// keeping this operation separate prevents a caller from accidentally
    /// changing that long-standing whole-revision contract.
    fn materialize_file_dependencies(
        repo: &Repository,
        snapshot: Snapshot,
        languages: &BTreeSet<Language>,
        alternate_object_dirs: &[PathBuf],
    ) -> Result<Self, String> {
        match snapshot {
            Snapshot::Commit(_) | Snapshot::Tree(_) => {
                let tree = snapshot_tree(repo, snapshot)?;
                let tree_oid = tree.id().into();
                let objects = Arc::new(RevisionObjectDatabase::new(repo, alternate_object_dirs));
                let filter = |path: &Path| file_dependency_tree_path(path, languages);
                let path_filter: &dyn Fn(&Path) -> bool = &filter;
                let root = RevisionImageProject::synthetic_revision_root(
                    "diff-file-dependencies",
                    tree_oid,
                );
                let host_external = revision_host_external(repo);
                let project = RevisionImageProject::from_revision_tree(
                    Arc::clone(&objects),
                    tree_oid,
                    root,
                    Some(path_filter),
                    host_external,
                    None,
                )
                .map_err(|error| {
                    format!("unable to inventory file-dependency revision tree: {error}")
                })?;
                Self::snapshot_from_project(project, objects)
            }
            Snapshot::Worktree => {
                let root = worktree_root(repo)?;
                let project = FilesystemProject::new(&root).map_err(|err| {
                    format!("unable to list working tree {}: {err}", root.display())
                })?;
                // Match the live delegate's canonical root; see the whole-image
                // materializer for the macOS /var -> /private/var reason.
                let root = project.root().to_path_buf();
                let files = project
                    .all_files()
                    .map_err(|err| {
                        format!("unable to list working tree {}: {err}", root.display())
                    })?
                    .into_iter()
                    .map(|file| file.rel_path().to_path_buf())
                    .filter(|path| file_dependency_tree_path(path, languages))
                    .collect();
                let live_delegate = Arc::new(project);
                let live_inventory = live_delegate.all_files_shared().map_err(|err| {
                    format!(
                        "unable to capture working tree inventory {}: {err}",
                        root.display()
                    )
                })?;
                Ok(Self::Worktree {
                    root,
                    files,
                    omissions: Arc::new(root_unknown_omissions()),
                    live_delegate,
                    live_inventory,
                })
            }
        }
    }

    pub(crate) fn root(&self) -> &Path {
        match self {
            Self::Snapshot { project, .. } => project.root(),
            Self::Worktree { root, .. } | Self::SymbolOnlyWorktree { root, .. } => root,
        }
    }

    pub(crate) fn files(&self) -> &[PathBuf] {
        match self {
            Self::Snapshot { files, .. }
            | Self::Worktree { files, .. }
            | Self::SymbolOnlyWorktree { files, .. } => files,
        }
    }

    /// The resolver of this image's bounded-tree omission, when it recorded one.
    fn bounded_listing_resolver(
        &self,
    ) -> Option<Arc<dyn brokk_bifrost_core::analyzer::project::BoundedListingResolver>> {
        let (Self::Snapshot { omissions, .. } | Self::Worktree { omissions, .. }) = self else {
            return None;
        };
        let mut bounded = omissions
            .iter()
            .filter_map(|omission| omission.bounded.as_ref());
        match (bounded.next(), bounded.next()) {
            (Some(record), None) => record.resolver().cloned(),
            _ => None,
        }
    }

    /// The project an analyzer of this image reads through, paired with the
    /// revision's own blob ids when it has them.
    ///
    /// A worktree image has neither: its root is the live project root, which
    /// is a real Git repository, so the analyzer's ordinary identity source
    /// both answers for it and sees the uncommitted edits this image must
    /// respect, and its bytes are the files on disk.
    fn project(&self) -> (Arc<dyn Project>, Option<Arc<RevisionBlobIdentities>>) {
        match self {
            Self::Snapshot { project, .. } => {
                let blobs = project.blob_identities();
                let project = Arc::clone(project);
                (project, Some(blobs))
            }
            // Worktree bytes are read from disk, unlike an immutable
            // revision's listed snapshot. Always allocate a fresh view id,
            // even when the host has a watched or manually updated workspace.
            // No certification of these mutable bytes may be reused by a
            // subsequent materialization.
            Self::Worktree {
                omissions,
                live_delegate,
                live_inventory,
                ..
            } => {
                let files =
                    FileSetProject::new(self.root().to_path_buf(), self.files().iter().cloned());
                (
                    Arc::new(
                        files
                            .with_omissions(Arc::clone(omissions))
                            .with_live_delegate(
                                Arc::clone(live_delegate),
                                Arc::clone(live_inventory),
                            ),
                    ),
                    None,
                )
            }
            Self::SymbolOnlyWorktree { .. } => (
                Arc::new(FileSetProject::new(
                    self.root().to_path_buf(),
                    self.files().iter().cloned(),
                )),
                None,
            ),
        }
    }

    /// A scoped target image of `tree`, cut from the whole target image
    /// `whole`. It holds some files of the tree, so it records a bounded-tree
    /// omission, not the exact rows of `whole`.
    fn bounded_subset_from_whole(
        whole: &Self,
        tree: &git2::Tree<'_>,
        root: PathBuf,
        selected: Vec<(PathBuf, Oid)>,
    ) -> Result<Self, String> {
        let Self::Snapshot {
            project, objects, ..
        } = whole
        else {
            unreachable!("a scoped target image requires an immutable whole image");
        };
        let selected_paths = selected
            .iter()
            .map(|(path, _)| path.clone())
            .collect::<Vec<_>>();
        let omissions = bounded_tree_omissions(
            tree.id(),
            &selected_paths,
            &WorktreeOverlay::default(),
            objects,
        );
        let host_external = project.host_external_context().cloned().unwrap_or_default();
        let scoped = RevisionImageProject::from_bounded_tree(
            Arc::clone(objects),
            tree.id().into(),
            root,
            selected,
            omissions,
            host_external,
            None,
        )
        .map_err(|error| format!("unable to build scoped target image: {error}"))?;
        Self::snapshot_from_project(scoped, Arc::clone(objects))
    }
}

/// The host context of an immutable image built from `repo`.
///
/// `host_root` enables host-side toolchain/dependency discovery (such as Go
/// `go list`) without passing `<checkout>/.git` (whose `.git` segment trips
/// analyzer-owned path guards). The host workspace fallback is tree-only: every
/// `.bifrost/*` document and `.bifrost/semantic-models` is answered by the
/// committed tree alone, so untracked documents in the live checkout never leak
/// into an immutable revision and no synthetic image root is ever probed on the
/// host filesystem.
fn revision_host_external(repo: &Repository) -> HostExternalContext {
    HostExternalContext::for_committed_revision(Some(
        repo.workdir().unwrap_or_else(|| repo.path()).to_path_buf(),
    ))
}

fn select_target_scope_from_whole_image(
    prepared: &PreparedDiff,
    whole_target: &EndpointAnalysis,
    target_paths: &[String],
) -> Result<RevisionImage, String> {
    let target_repository = prepared.repository_for(prepared.target);
    let tree = snapshot_tree(&target_repository.repo, prepared.target)?;
    let RevisionImage::Snapshot {
        project: whole_project,
        objects,
        ..
    } = &whole_target.image
    else {
        unreachable!("a scoped target image requires an immutable whole image")
    };
    let whole_blobs = whole_project.blob_identities();
    let root = RevisionImageProject::synthetic_revision_root("diff-target-scope", tree.id().into());
    let selected = select_snapshot_files_from_tree(
        &target_repository.repo,
        &tree,
        target_paths,
        &root,
        prepared.shared_cache(),
        Some(&prepared.retention_budget),
        objects,
        &prepared.cancellation,
    )?;
    // The scoped image must name the same blobs the whole image serves for the
    // same paths: a scoped answer that disagreed with the whole one would mean
    // the selection read a different object database.
    let whole_root = whole_project.root().to_path_buf();
    for (rel, oid) in &selected {
        let whole_file = ProjectFile::new(whole_root.clone(), rel.clone());
        // An analyzer-owned coordinate the whole image never admits has no
        // blob identity to compare; every path it does serve must agree.
        if let Some(whole_oid) = whole_blobs.oid_for(&whole_file) {
            assert_eq!(
                whole_oid,
                *oid,
                "whole target image file {} does not match the selected target blob",
                rel.display()
            );
        }
    }
    RevisionImage::bounded_subset_from_whole(&whole_target.image, &tree, root, selected)
}

/// Every regular file anywhere under the workspace-relative `dir`, recursively,
/// through the project's own directory listing.
///
/// An import-expansion target names a package, not a fixed layout: a Go
/// package's files sit directly in one directory, but a Rust crate's own
/// source lives a level down in `src/`, and a Java package is nested one
/// directory per name segment. Walking the whole subtree once, instead of just
/// its direct children, is correct for all of those without needing to know
/// which shape a given language uses.
///
/// A directory is entered only when the enumeration classifies the entry as a
/// directory without following links, so a symlink (including a loop such as
/// `pkg/loop -> ..`) or a non-directory entry is never traversed, and a file is
/// collected only under its own name.
fn project_dir_file_paths(project: &dyn Project, dir: &Path) -> Vec<PathBuf> {
    use brokk_bifrost_core::analyzer::project::DirectoryEntryKind;
    if project.path_kind(dir) != WorkspacePathKind::Directory {
        return Vec::new();
    }
    let mut paths = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(current) = pending.pop() {
        let Ok(entries) = project.directory_entries(&current) else {
            continue;
        };
        for (entry, kind) in entries {
            // A link, gitlink or other entry is discarded without a target stat.
            match kind {
                DirectoryEntryKind::File
                    if project.path_kind(entry.rel_path()) == WorkspacePathKind::File =>
                {
                    paths.push(entry.rel_path().to_path_buf());
                }
                DirectoryEntryKind::Directory
                    if project.path_kind(entry.rel_path()) == WorkspacePathKind::Directory =>
                {
                    pending.push(entry.rel_path().to_path_buf());
                }
                _ => {}
            }
        }
    }
    paths
}

/// The workspace-relative paths of the submodules (gitlinks) the Git index
/// holds. A submodule's files are not in the base tree, which holds only the
/// gitlink, so a bounded worktree image never materializes them: they stay
/// omitted and the image fails closed.
fn worktree_gitlinks(repo: &Repository, root: &Path) -> Result<Vec<PathBuf>, String> {
    let prefix = brokk_bifrost_core::gitblob::workspace_prefix(repo, root)?;
    Ok(repo
        .index()
        .map_err(|error| format!("unable to read the Git index: {error}"))?
        .iter()
        .filter(|entry| entry.mode == 0o160000)
        .filter_map(|entry| {
            let path = PathBuf::from(String::from_utf8_lossy(&entry.path).into_owned());
            path.strip_prefix(&prefix).ok().map(Path::to_path_buf)
        })
        .collect())
}

/// Collect the changed paths that actually exist as regular files on disk,
/// plus everything [`symbol_identity_ancestor_paths_project`] and
/// [`worktree_import_expansion_targets`] add for the same reasons
/// `select_snapshot_files` does for a committed endpoint.
///
/// A path deleted in the working tree still appears in the diff but has no
/// file to analyze, so it is skipped the same way a missing tree entry is.
///
/// Every existence check goes through the project's [`Project::path_kind`], so
/// it uses the contained root, refuses symlinks that leave the workspace, and
/// never opens the ambient filesystem directly.
fn worktree_files(
    repo: &Repository,
    project: &FilesystemProject,
    paths: &[String],
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<Vec<PathBuf>, String> {
    let held = ContainedRoot::open(project.root()).map_err(|error| {
        format!(
            "unable to open working tree {}: {error}",
            project.root().display()
        )
    })?;
    let mut present = worktree_symbol_files(project, &held, paths)?
        .into_iter()
        .collect::<BTreeSet<_>>();
    let changed = worktree_regular_file_paths(project, &held, paths)?;
    let gitlinks = worktree_gitlinks(repo, project.root())?;
    for target in worktree_import_expansion_targets(project, &held, &gitlinks, &changed, budget)? {
        match target {
            ImportExpansionTarget::Directory(dir) => {
                present.extend(project_dir_file_paths(project, &dir));
            }
            ImportExpansionTarget::File(file) => {
                if project.path_kind(&file) == WorkspacePathKind::File
                    && is_contained_regular_file(&held, &file)
                {
                    present.insert(file);
                }
            }
        }
    }
    present.retain(|path| !gitlinks.iter().any(|gitlink| path.starts_with(gitlink)));
    Ok(present.into_iter().collect())
}

fn is_contained_regular_file(held: &ContainedRoot, rel: &Path) -> bool {
    held.is_contained_regular_file(rel)
}

fn worktree_symbol_files(
    project: &dyn Project,
    held: &ContainedRoot,
    paths: &[String],
) -> Result<Vec<PathBuf>, String> {
    let mut present = worktree_regular_file_paths(project, held, paths)?
        .into_iter()
        .collect::<BTreeSet<_>>();
    present.extend(symbol_identity_ancestor_paths_project(project, held, paths));
    Ok(present.into_iter().collect())
}

fn worktree_symbol_files_in_root(
    held: &ContainedRoot,
    paths: &[String],
) -> Result<Vec<PathBuf>, String> {
    let mut present = BTreeSet::new();
    for raw_path in paths {
        let rel = safe_tree_entry_path(raw_path)?;
        if is_contained_regular_file(held, &rel) {
            present.insert(rel);
        }
    }
    for current in symbol_identity_ancestor_directories(paths) {
        let Ok(dir) = held.open_sub_dir(&current) else {
            continue;
        };
        let Ok(entries) = dir.read_dir_held() else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            // Filter by manifest name before probing metadata so directories
            // with tens of thousands of unrelated siblings do not stat them.
            if !(symbol_identity_file(Path::new(name))
                || name == "modules.txt"
                    && brokk_bifrost_go::packages::go_vendor_root(&current.join(name)).is_some())
            {
                continue;
            }
            let relative = current.join(name);
            if is_contained_regular_file(held, &relative) {
                present.insert(relative);
            }
        }
    }
    Ok(present.into_iter().collect())
}

fn worktree_regular_file_paths(
    project: &dyn Project,
    held: &ContainedRoot,
    paths: &[String],
) -> Result<Vec<PathBuf>, String> {
    let mut present = Vec::with_capacity(paths.len());
    for raw_path in paths {
        let rel = safe_tree_entry_path(raw_path)?;
        if project.path_kind(&rel) == WorkspacePathKind::File
            && is_contained_regular_file(held, &rel)
        {
            present.push(rel);
        }
    }
    Ok(present)
}

/// Analyzer configuration and package-identity files sitting directly inside
/// an ancestor directory of a changed path, up to the project root,
/// deduplicated across `paths`. Project analog of
/// [`symbol_identity_ancestor_paths`].
fn symbol_identity_ancestor_paths_project(
    project: &dyn Project,
    held: &ContainedRoot,
    paths: &[String],
) -> Vec<PathBuf> {
    use brokk_bifrost_core::analyzer::project::DirectoryEntryKind;
    let mut ambient = Vec::new();
    for current in symbol_identity_ancestor_directories(paths) {
        for (entry, kind) in project.directory_entries(&current).unwrap_or_default() {
            let rel = entry.rel_path();
            if kind == DirectoryEntryKind::File
                && symbol_identity_file(rel)
                && project.path_kind(rel) == WorkspacePathKind::File
                && is_contained_regular_file(held, rel)
            {
                ambient.push(rel.to_path_buf());
            }
        }
    }
    ambient
}

/// The kind of a worktree entry only when every path component below the
/// trusted project root is a real directory or file.
///
/// `Project::path_kind` uses the project's contained root, so a symlink that
/// leaves the workspace is `Refused` and a non-regular entry is `Other`; both
/// answer `None` here. That also covers the case a final-file check alone
/// misses: `root/linked/other.ts` where `linked` is a symlink to an outside
/// directory.
fn project_entry_kind(project: &dyn Project, candidate: &Path) -> Option<bool> {
    match project.path_kind(candidate) {
        WorkspacePathKind::Directory => Some(true),
        WorkspacePathKind::File => Some(false),
        _ => None,
    }
}

fn symbol_identity_ancestor_directories(paths: &[String]) -> Vec<PathBuf> {
    let mut visited_dirs = BTreeSet::new();
    let mut directories = Vec::new();
    for raw_path in paths {
        let Ok(rel) = safe_tree_entry_path(raw_path) else {
            continue;
        };
        let mut dir = rel.parent();
        while let Some(current) = dir {
            // Every ancestor of a visited directory was visited in the same
            // pass, so once a directory repeats the remaining parents did too.
            if !visited_dirs.insert(current.to_path_buf()) {
                break;
            }
            directories.push(current.to_path_buf());
            dir = current.parent();
        }
    }
    directories
}

/// Something an import's own repo-relative directory/file might resolve to,
/// generic across languages: `paths`' own imports, discovered through each
/// file's `ImportAnalysisProvider` -- the same interface every language's
/// real analyzer already implements -- not per-language parsing.
///
/// This answers "what does the diff's own code now reference" -- not "what
/// else references the diff", which needs a reverse index of the whole
/// repository to answer cheaply, a different and harder problem than this
/// one.
///
/// The two endpoint kinds ask the question differently, and each has its own
/// entry point: [`snapshot_import_expansion_targets`] checks a candidate's
/// existence against the revision's Git tree and reads the shared cache, while
/// [`worktree_import_expansion_targets`] asks the live project's contained
/// path probe.
pub(crate) enum ImportExpansionTarget {
    Directory(PathBuf),
    File(PathBuf),
}

/// What `rel` imports, resolved to workspace-relative paths through the
/// analyzer's own project.
///
/// The two `*_import_expansion_targets` entry points answer the same question
/// for a whole path set at once and throw away which file asked, because their
/// consumer only needs the union to select. A caller building adjacency between
/// two files needs the attribution, so it asks per file here instead of
/// re-deriving import syntax.
pub(crate) fn resolved_imports_of(
    analyzer: &dyn IAnalyzer,
    rel: &Path,
) -> Vec<ImportExpansionTarget> {
    let Some(provider) = analyzer.import_analysis_provider() else {
        return Vec::new();
    };
    let Some(file) = analyzer.project().file_by_rel_path(rel) else {
        return Vec::new();
    };
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    let importing_dir = rel.parent().unwrap_or_else(|| Path::new(""));
    import_expansion_targets_for_file(
        provider,
        token,
        &file,
        importing_dir,
        &|candidate| project_entry_kind(analyzer.project(), candidate),
        &|candidate| project_entry_kind(analyzer.project(), candidate) == Some(false),
    )
}

/// Import expansion for a committed endpoint, whose `changed_paths` are
/// genuine blobs of `tree` and whose analyzer is built over a bounded
/// in-memory project of the selected files.
///
/// This build shares the repository's content-addressed cache. The blobs it
/// parses are the diff's own changed files, which the endpoint analyzer of the
/// same request parses again moments later and every later request against this
/// revision reads instead of parsing. `cache` of `None` means the host has no
/// usable persisted cache; the same build then runs against an ephemeral store
/// and returns the same targets.
///
/// A candidate's existence is checked against `tree`, because the image holds
/// only the files selected so far -- the whole point of the expansion is to
/// name the ones it does not yet hold.
struct SnapshotTreeContext<'a> {
    repo: &'a Repository,
    objects: &'a Arc<RevisionObjectDatabase>,
    tree: &'a git2::Tree<'a>,
    root: &'a Path,
}

fn snapshot_import_expansion_targets(
    context: &SnapshotTreeContext<'_>,
    selected: &[(PathBuf, Oid)],
    changed_paths: &[PathBuf],
    cache: Option<&SharedAnalyzerCache>,
    budget: Option<&brokk_bifrost_core::retention_budget::RetentionBudget>,
    cancellation: &CancellationToken,
) -> Result<Vec<ImportExpansionTarget>, String> {
    if cancellation.is_cancelled() {
        return Ok(Vec::new());
    }
    let SnapshotTreeContext {
        repo,
        objects,
        tree,
        root,
    } = context;
    let budget = cache
        .map(SharedAnalyzerCache::retention_budget)
        .or(budget)
        .expect("snapshot import expansion needs the shared cache or the owner's budget");
    let selected_paths = selected
        .iter()
        .map(|(path, _)| path.clone())
        .collect::<Vec<_>>();
    let omissions = bounded_tree_omissions(
        tree.id(),
        &selected_paths,
        &WorktreeOverlay::default(),
        objects,
    );
    let host_external = revision_host_external(repo);
    let project = RevisionImageProject::from_bounded_tree(
        Arc::clone(objects),
        tree.id().into(),
        root.to_path_buf(),
        selected.to_vec(),
        omissions,
        host_external,
        None,
    )
    .map_err(|error| format!("unable to build import-expansion image: {error}"))?;
    let analyzer = RevisionAnalyzer::over_revision_project(project, cache, budget, cancellation)
        .map_err(|error| format!("Failed to build import-expansion analyzer: {error}"))?;
    // Like worktree_import_expansion_targets, this reads only Tier-1 syntactic
    // import_info_of. Tier-2 resolution on this throwaway partial projection
    // would leave orphaned unit summaries when its shared-cache lease drops.
    Ok(collect_import_expansion_targets(
        analyzer.analyzer(),
        changed_paths,
        |candidate| {
            tree.get_path(candidate)
                .ok()
                .map(|entry| entry.kind() == Some(ObjectType::Tree))
        },
        |candidate| {
            tree.get_path(candidate).ok().is_some_and(|entry| {
                entry.kind() == Some(ObjectType::Blob) && is_regular_file_mode(entry.filemode())
            })
        },
    ))
}

/// Import expansion for the working-tree endpoint, where the project root is
/// the live project root and a candidate's existence is checked through the
/// project's contained path probe.
///
/// This build stays ephemeral, for the reason [`build_analyzer`] states: a
/// partial view of a live root must not become that workspace's cached picture
/// of itself. It is the same discrimination [`RevisionAnalyzer::build`] makes
/// when it withholds the shared cache from a worktree image.
fn worktree_import_expansion_targets(
    project: &dyn Project,
    held: &ContainedRoot,
    gitlinks: &[PathBuf],
    changed_paths: &[PathBuf],
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<Vec<ImportExpansionTarget>, String> {
    let analyzer = build_analyzer(project.root(), changed_paths, budget)?;
    Ok(collect_import_expansion_targets(
        analyzer.analyzer(),
        changed_paths,
        |candidate| project_entry_kind(project, candidate),
        |candidate| {
            project_entry_kind(project, candidate) == Some(false)
                && is_contained_regular_file(held, candidate)
                && !gitlinks
                    .iter()
                    .any(|gitlink| candidate.starts_with(gitlink))
        },
    ))
}

/// Resolve every import of `changed_paths` through `analyzer`, keeping the
/// candidates `entry_kind` says the endpoint actually holds.
///
/// `entry_kind` reports `Some(true)` for a directory, `Some(false)` for a file,
/// and `None` for a path the endpoint does not hold.
fn collect_import_expansion_targets(
    analyzer: &dyn IAnalyzer,
    changed_paths: &[PathBuf],
    entry_kind: impl Fn(&Path) -> Option<bool>,
    regular_file: impl Fn(&Path) -> bool,
) -> Vec<ImportExpansionTarget> {
    let Some(provider) = analyzer.import_analysis_provider() else {
        return Vec::new();
    };
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();

    let mut targets = Vec::new();
    for rel in changed_paths {
        let Some(file) = analyzer.project().file_by_rel_path(rel) else {
            continue;
        };
        let importing_dir = rel.parent().unwrap_or_else(|| Path::new(""));
        targets.extend(import_expansion_targets_for_file(
            provider,
            token,
            &file,
            importing_dir,
            &entry_kind,
            &regular_file,
        ));
    }
    targets
}

fn import_expansion_targets_for_file(
    provider: &dyn ImportAnalysisProvider,
    token: QueryToken<'_>,
    file: &ProjectFile,
    importing_dir: &Path,
    entry_kind: &impl Fn(&Path) -> Option<bool>,
    regular_file: &impl Fn(&Path) -> bool,
) -> Vec<ImportExpansionTarget> {
    let mut targets = Vec::new();
    for info in provider.import_info_of(token, file) {
        let normalize = |candidate: &Path| {
            let mut path = PathBuf::new();
            for part in candidate.components() {
                match part {
                    Component::Normal(name) => path.push(name),
                    Component::CurDir => {}
                    Component::ParentDir if path.pop() => {}
                    _ => return None,
                }
            }
            (!path.as_os_str().is_empty()).then_some(path)
        };
        let is_file =
            |candidate: &Path| normalize(candidate).is_some_and(|path| regular_file(&path));
        // The language resolver adds the files it would pick, such as `a.mts`
        // for `./a.mjs`. The generic guess below still runs, so a file it
        // selects is never dropped when the resolver does not model a case.
        if let Some(paths) = provider.import_target_paths(file, &info, &is_file) {
            targets.extend(
                paths
                    .into_iter()
                    .filter_map(|path| normalize(&path))
                    .map(ImportExpansionTarget::File),
            );
        }
        for import_target in import_targets(&info) {
            if let Some((path, is_directory)) =
                resolve_import_target(importing_dir, &import_target, entry_kind)
            {
                targets.push(if is_directory {
                    ImportExpansionTarget::Directory(path)
                } else {
                    ImportExpansionTarget::File(path)
                });
            }
        }
    }
    targets
}

/// A best-effort import target for languages without an endpoint resolver.
/// It selects additional paths for the partial diff image and scoring.
#[derive(Debug)]
enum ImportTarget {
    /// Resolve relative to the importing file's own directory, climbing `up`
    /// parent directories first (0 = same directory).
    Relative { up: usize, rest: Vec<String> },
    /// A logical/absolute path, tried as a suffix (longest first) against the
    /// snapshot's real directory structure.
    Absolute(Vec<String>),
}

/// `ImportTarget`s for one `ImportInfo`. Uses only parser-derived structure,
/// normalizing two well-known shapes (Rust's leading `crate`/`self`/`super`
/// segment, Python's leading-dot relative segment) rather than recovering
/// import structure from `raw_snippet`.
fn import_targets(info: &ImportInfo) -> Vec<ImportTarget> {
    let Some(path) = &info.path else {
        return Vec::new();
    };

    // JS/TS module specifiers are AST string-literal values, kept as one
    // structured segment because their slash-separated path is not a
    // language identifier path. Interpret that path with `Path` components,
    // never by scanning the raw import declaration.
    if path.kind.is_none()
        && let [module_specifier] = path.segments.as_slice()
    {
        return js_ts_import_target(module_specifier).into_iter().collect();
    }

    if let Some((first, rest)) = path.segments.split_first() {
        let dots = first.chars().take_while(|ch| *ch == '.').count();
        if dots > 0 {
            let mut rest = rest.to_vec();
            let remainder = &first[dots..];
            if !remainder.is_empty() {
                rest.insert(0, remainder.to_string());
            }
            return vec![ImportTarget::Relative { up: dots - 1, rest }];
        }
        if matches!(first.as_str(), "crate" | "self" | "super") {
            return if rest.is_empty() {
                Vec::new()
            } else {
                vec![ImportTarget::Absolute(rest.to_vec())]
            };
        }
        return vec![ImportTarget::Absolute(path.segments.clone())];
    }
    Vec::new()
}

fn js_ts_import_target(module_specifier: &str) -> Option<ImportTarget> {
    let mut relative = false;
    let mut up = 0usize;
    let mut rest = Vec::new();
    for component in Path::new(module_specifier).components() {
        match component {
            Component::CurDir => relative = true,
            Component::ParentDir if rest.is_empty() => {
                relative = true;
                up += 1;
            }
            Component::ParentDir => return None,
            Component::Normal(segment) => rest.push(segment.to_string_lossy().into_owned()),
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if rest.is_empty() {
        return None;
    }
    if relative {
        Some(ImportTarget::Relative { up, rest })
    } else {
        Some(ImportTarget::Absolute(rest))
    }
}

fn resolve_import_target(
    importing_dir: &Path,
    target: &ImportTarget,
    mut exists: impl FnMut(&Path) -> Option<bool>,
) -> Option<(PathBuf, bool)> {
    match target {
        ImportTarget::Relative { up, rest } => {
            let mut dir = importing_dir.to_path_buf();
            for _ in 0..*up {
                dir = dir.parent()?.to_path_buf();
            }
            let candidate = rest.iter().fold(dir, |acc, segment| acc.join(segment));
            resolve_candidate(&candidate, &mut exists)
        }
        // An absolute path's directory-meaningful part can sit at either end:
        // Go names a package at the tail, behind a module prefix to strip
        // (`k8s.io/kubernetes/pkg/controller` -> `pkg/controller`), while a
        // `use`/`from`-style import often names a leaf item at the tail, with
        // the directory as a prefix (`crate_b::make_thing` -> `crate_b`).
        // Prefixes (longest first) catch the second shape; a full prefix scan
        // costs nothing extra when the first shape is what actually matches,
        // since every prefix attempt but one is a cheap tree/disk miss.
        ImportTarget::Absolute(segments) => (1..=segments.len())
            .rev()
            .find_map(|end| {
                let candidate = PathBuf::from(segments[..end].join("/"));
                resolve_candidate(&candidate, &mut exists)
            })
            .or_else(|| {
                (1..segments.len()).find_map(|start| {
                    let candidate = PathBuf::from(segments[start..].join("/"));
                    resolve_candidate(&candidate, &mut exists)
                })
            }),
    }
}

/// `candidate` itself if it names a real entry, else `candidate` with a
/// common source extension appended, for an import that omits the file
/// suffix (JS/TS, and Python's dotted-module style).
///
/// `candidate` comes from parsing an import statement's own text -- content
/// an attacker controls in any file under review, not a value this code
/// constructed itself. An absolute literal (`import x from "/etc/passwd"`) or
/// one carrying an embedded `..` (`"a/../../../../tmp"`, surviving because
/// only a *leading* `./`/`../` run is stripped upstream) must never reach the
/// `exists` closure: on the working-tree endpoint that closure joins
/// `candidate` onto the real project root with `Path::join`, which discards
/// the root entirely for an absolute argument and lets the OS resolve an
/// embedded `..` past it, checking or walking a directory outside the
/// project entirely. Rejecting anything but an all-`Normal`-component path
/// here, before the first `exists` call, closes that off for every caller
/// (git-tree and filesystem alike) in one place, matching the same
/// containment `safe_tree_entry_path` already enforces for every other path
/// this file writes to disk.
fn resolve_candidate(
    candidate: &Path,
    exists: &mut impl FnMut(&Path) -> Option<bool>,
) -> Option<(PathBuf, bool)> {
    if candidate.as_os_str().is_empty()
        || !candidate
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
    {
        return None;
    }
    if let Some(is_directory) = exists(candidate) {
        return Some((candidate.to_path_buf(), is_directory));
    }
    const EXTENSIONS: &[&str] = &[
        "go", "rs", "py", "js", "jsx", "mjs", "cjs", "ts", "tsx", "java", "kt", "scala", "cs",
        "cpp", "cc", "h", "hpp", "php", "rb",
    ];
    EXTENSIONS.iter().find_map(|extension| {
        let with_extension = candidate.with_extension(extension);
        exists(&with_extension).map(|is_directory| (with_extension, is_directory))
    })
}

/// Select the tree entries named by `paths` as `(relative path, blob id)`.
///
/// This is a pure in-memory tree lookup: no byte is written and no directory
/// is created. A path that is absent, a symbolic link, a gitlink or any other
/// non-regular entry is skipped, exactly as the export walker it replaces
/// skipped it. The first spelling of a repeated path wins.
fn select_tree_paths(tree: &git2::Tree, paths: &[String]) -> Result<Vec<(PathBuf, Oid)>, String> {
    let mut selected = Vec::with_capacity(paths.len());
    let mut seen = BTreeSet::new();
    for raw_path in paths {
        let rel = safe_tree_entry_path(raw_path)?;
        if !seen.insert(rel.clone()) {
            continue;
        }
        let Ok(entry) = tree.get_path(&rel) else {
            continue;
        };
        if entry.kind() != Some(ObjectType::Blob) || !is_regular_file_mode(entry.filemode()) {
            continue;
        }
        selected.push((rel, entry.id()));
    }
    Ok(selected)
}

/// Select the changed files plus ambient ancestor manifests used to establish
/// their package/crate identity. Callable discovery needs this bounded image,
/// but does not resolve imported callees.
fn select_snapshot_symbol_files_from_tree(
    repo: &Repository,
    tree: &git2::Tree,
    paths: &[String],
) -> Result<Vec<(PathBuf, Oid)>, String> {
    let mut selected = select_tree_paths(tree, paths)?;
    let already_selected = selected
        .iter()
        .map(|(path, _)| path.clone())
        .collect::<BTreeSet<_>>();
    let ambient = symbol_identity_ancestor_paths(repo, tree, paths)
        .into_iter()
        .filter(|path| !already_selected.contains(Path::new(path)))
        .collect::<Vec<_>>();
    selected.extend(select_tree_paths(tree, &ambient)?);
    Ok(selected)
}

/// Extend the symbol image with every package the changed files' imports
/// concretely reference. Exact call analysis needs those files to be analyzer
/// inputs; callable discovery deliberately stops before this step.
///
/// `cache` is the repository's shared analyzer cache, which the import-expansion
/// analyzer built below reads and writes; see
/// [`snapshot_import_expansion_targets`].
#[allow(clippy::too_many_arguments)]
fn select_snapshot_files_from_tree(
    repo: &Repository,
    tree: &git2::Tree,
    paths: &[String],
    root: &Path,
    cache: Option<&SharedAnalyzerCache>,
    budget: Option<&brokk_bifrost_core::retention_budget::RetentionBudget>,
    objects: &Arc<RevisionObjectDatabase>,
    cancellation: &CancellationToken,
) -> Result<Vec<(PathBuf, Oid)>, String> {
    let mut selected = select_snapshot_symbol_files_from_tree(repo, tree, paths)?;
    // Compared as paths, not strings: the changed paths keep Git's `/` while
    // resolved imports are joined with the native separator, and on Windows
    // the two spellings of one file must not both be selected.
    let already_selected = selected
        .iter()
        .map(|(path, _)| path.clone())
        .collect::<BTreeSet<_>>();
    let changed: Vec<PathBuf> = paths
        .iter()
        .filter_map(|path| safe_tree_entry_path(path).ok())
        .collect();
    let mut expansion = BTreeSet::new();
    let context = SnapshotTreeContext {
        repo,
        objects,
        tree,
        root,
    };
    for target in snapshot_import_expansion_targets(
        &context,
        &selected,
        &changed,
        cache,
        budget,
        cancellation,
    )? {
        match target {
            ImportExpansionTarget::Directory(dir) => {
                expansion.extend(
                    tree_dir_file_paths(repo, tree, &dir)
                        .into_iter()
                        .map(PathBuf::from),
                );
            }
            ImportExpansionTarget::File(file) => {
                expansion.insert(file);
            }
        }
    }
    expansion.retain(|path| !already_selected.contains(path));
    // Git-relative spellings: `select_tree_paths` splits on `/` only, and a
    // resolved import is joined with the native separator.
    let mut expansion_strings = expansion
        .iter()
        .map(|path| brokk_bifrost_core::path_utils::workspace_relative_slash_path(path))
        .collect::<Vec<_>>();
    let expansion_set = expansion;
    let expansion_ambient = symbol_identity_ancestor_paths(repo, tree, &expansion_strings)
        .into_iter()
        .filter(|path| {
            !already_selected.contains(Path::new(path)) && !expansion_set.contains(Path::new(path))
        })
        .collect::<Vec<_>>();
    expansion_strings.extend(expansion_ambient);
    selected.extend(select_tree_paths(tree, &expansion_strings)?);
    Ok(selected)
}

fn file_dependency_tree_path(path: &Path, languages: &BTreeSet<Language>) -> bool {
    let source_language = path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(Language::from_extension)
        .unwrap_or(Language::None);
    if languages.contains(&source_language) {
        return true;
    }

    ecosystem_identity_file(path, languages)
}

/// Return whether `path` is a package/build identity input for one selected
/// usage ecosystem. The dependency-input registry is the source of truth for
/// resolver-owned inputs; the small additions cover analyzer identity facts
/// that are not dependency-pack inputs (Python package markers and compiler
/// configuration files).
fn ecosystem_identity_file(path: &Path, languages: &BTreeSet<Language>) -> bool {
    DependencyPackEcosystem::ALL
        .into_iter()
        .filter(|ecosystem| {
            ecosystem
                .languages()
                .iter()
                .any(|language| languages.contains(language))
        })
        .any(|ecosystem| ecosystem.is_file_dependency_input(path))
}

/// Whether a file is structured package/workspace identity used while naming
/// declarations in a bounded callable-discovery image.
///
/// Exact call analysis deliberately uses the broader materialization path.
/// Callable discovery does not need neighboring source or fixture files, and
/// sweeping every direct child of an ancestor directory is not bounded in
/// practice: TypeScript's compiler baseline directory has more than 20,000
/// siblings. Keep only the checked-in configuration facts the analyzers
/// already consume, plus Python package markers.
fn symbol_identity_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    matches!(
        name,
        "__init__.py"
            | "pyproject.toml"
            | "setup.py"
            | "setup.cfg"
            | "Cargo.toml"
            | "Cargo.lock"
            | "go.mod"
            | "go.work"
            | "package.json"
            | "package-lock.json"
            | "npm-shrinkwrap.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "pnpm-workspace.yaml"
            | "tsconfig.json"
            | "jsconfig.json"
            | "pom.xml"
            | "settings.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "settings.gradle"
            | "settings.gradle.kts"
            | "gradle.properties"
            | "gradle.lockfile"
            | "libs.versions.toml"
            | ".java-version"
            | ".sdkmanrc"
            | ".tool-versions"
            | "compile_commands.json"
            | "compile_flags.txt"
            | "CMakeLists.txt"
            | "Gemfile"
            | ".ruby-version"
            | "composer.json"
            | ".php-version"
            | "Directory.Build.props"
            | "Directory.Build.targets"
            | "Directory.Packages.props"
            | "NuGet.config"
    ) || matches!(
        path.extension().and_then(|extension| extension.to_str()),
        Some("csproj" | "fsproj" | "vbproj")
    )
}

/// Structured identity inputs sitting directly inside ancestor directories of
/// changed paths, up to the snapshot root, deduplicated across `paths`.
fn symbol_identity_ancestor_paths(
    repo: &Repository,
    tree: &git2::Tree,
    paths: &[String],
) -> Vec<String> {
    fn push_blobs(dir: &git2::Tree, prefix: &str, out: &mut Vec<String>) {
        for entry in dir.iter() {
            if entry.kind() == Some(ObjectType::Blob)
                && is_regular_file_mode(entry.filemode())
                && let Some(name) = entry.name()
                && symbol_identity_file(Path::new(name))
            {
                out.push(format!("{prefix}{name}"));
            }
        }
    }

    let mut ambient = Vec::new();
    for current in symbol_identity_ancestor_directories(paths) {
        if current.as_os_str().is_empty() {
            push_blobs(tree, "", &mut ambient);
        } else if let Ok(dir_tree) = tree
            .get_path(&current)
            .and_then(|entry| entry.to_object(repo))
            .and_then(|object| object.peel_to_tree())
        {
            // Git-relative spellings always use `/`, including on Windows,
            // where `display()` would join nested components with `\`.
            let prefix = format!(
                "{}/",
                brokk_bifrost_core::path_utils::workspace_relative_slash_path(&current)
            );
            push_blobs(&dir_tree, &prefix, &mut ambient);
        }
    }
    ambient
}

/// Every regular file anywhere under `dir` (workspace-relative), recursively.
///
/// An import-expansion target names a package, not a fixed layout: a Go
/// package's files sit directly in one directory, but a Rust crate's own
/// source lives a level down in `src/`, and a Java package is nested one
/// directory per name segment. Walking the whole subtree once, instead of
/// just its direct children, is correct for all of those without needing to
/// know which shape a given language uses.
fn tree_dir_file_paths(repo: &Repository, tree: &git2::Tree, dir: &Path) -> Vec<String> {
    let dir_tree_id = if dir.as_os_str().is_empty() {
        tree.id()
    } else {
        let Ok(entry) = tree.get_path(dir) else {
            return Vec::new();
        };
        entry.id()
    };
    let Ok(dir_tree) = repo.find_tree(dir_tree_id) else {
        return Vec::new();
    };
    let prefix = if dir.as_os_str().is_empty() {
        String::new()
    } else {
        // Git-relative spellings always use `/`, including on Windows.
        format!(
            "{}/",
            brokk_bifrost_core::path_utils::workspace_relative_slash_path(dir)
        )
    };
    let mut paths = Vec::new();
    let _ = dir_tree.walk(TreeWalkMode::PreOrder, |parent, entry| {
        if entry.kind() == Some(ObjectType::Blob)
            && is_regular_file_mode(entry.filemode())
            && let Some(name) = entry.name()
        {
            paths.push(format!("{prefix}{parent}{name}"));
        }
        TreeWalkResult::Ok
    });
    paths
}

/// Build a throwaway analyzer over exactly `files` under a live project root.
///
/// One production caller remains: [`worktree_import_expansion_targets`], whose
/// root is the *live* project root for a working-tree endpoint. It may not
/// write an on-disk cache under that root's workspace identity, because a
/// partial file set must not become the workspace's cached picture of itself.
/// `build_ephemeral_footgun` states that requirement at the call site instead of
/// relying on `FileSetProject::persistence_root()` happening to be `None`.
///
/// The rule is about the *live root*, not about partiality or about immutable
/// revisions. Every immutable path shares the repository's content-addressed
/// cache: a `blast_radius` or `analyze_diff` endpoint image through
/// [`build_revision_analyzer_with_budget`] or [`build_file_dependency_analyzer`], a
/// committed endpoint's import expansion through
/// [`RevisionAnalyzer::over_revision_project`], and `correspond_revisions` through
/// [`RevisionExport::build_workspace_with_cache_and_cancellation`]. A revision's facts are keyed
/// by blob content and are reusable across requests that select different files.
/// A live root's workspace projection belongs to that workspace.
pub(crate) fn build_analyzer(
    root: &Path,
    files: &[PathBuf],
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<WorkspaceAnalyzer, String> {
    let project = Arc::new(FileSetProject::new(
        root.to_path_buf(),
        files.iter().cloned(),
    ));
    WorkspaceAnalyzer::build_ephemeral_footgun_with_budget(
        project,
        AnalyzerConfig::default(),
        budget,
    )
    .map_err(|error| format!("Failed to build diff endpoint analyzer: {error}"))
}

/// An analyzer over one diff-endpoint image, together with the workspace
/// projection rows the image published into a shared analyzer cache.
///
/// The projection is declared after the analyzer so it drops after it: every
/// query the request makes still sees the image's files mounted, and the rows
/// naming a temp-directory root are gone before the request returns.
pub(crate) struct RevisionAnalyzer {
    workspace: WorkspaceAnalyzer,
    _projection: Option<WorkspaceProjectionLease>,
    /// Lets store-side readers of a bounded image's Rust listing certificate
    /// reach the image's resolver (`bounded_listing_resolver`) for as long as
    /// the analysis lives.
    _bounded_listing: Option<brokk_bifrost_store::analyzer::store::BoundedListingRegistration>,
}

impl RevisionAnalyzer {
    fn build_with_budget(
        image: &RevisionImage,
        cache: Option<&SharedAnalyzerCache>,
        languages: Option<&BTreeSet<Language>>,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        cancellation: &CancellationToken,
    ) -> Result<Self, brokk_bifrost_store::analyzer::store::StoreError> {
        let (project, blobs) = image.project();
        // Only an immutable tree-backed image may share the repository's
        // cache. A worktree image's root is the *live* project root, and
        // publishing a partial file listing under that workspace identity
        // would replace the workspace's own picture of itself.
        let cache = match image {
            RevisionImage::Snapshot { .. } => cache,
            RevisionImage::Worktree { .. } | RevisionImage::SymbolOnlyWorktree { .. } => None,
        };
        let (workspace, projection) =
            build_with_revision_projection(image.root(), cache, || match blobs {
                Some(blobs) => WorkspaceAnalyzer::build_revision_image_with_cancellation(
                    project,
                    AnalyzerConfig::default(),
                    languages,
                    cache,
                    blobs,
                    budget,
                    cancellation,
                ),
                None => WorkspaceAnalyzer::build_isolated_revision_with_budget(
                    project,
                    AnalyzerConfig::default(),
                    languages,
                    budget,
                ),
            })?;
        let bounded_listing = image.bounded_listing_resolver().and_then(|resolver| {
            let snapshots = workspace
                .analyzer()
                .selected_workspace_snapshots_for_reads()?;
            let rust = snapshots.get("rust")?.clone();
            Some(
                brokk_bifrost_store::analyzer::store::register_bounded_listing_resolver(
                    rust, resolver,
                ),
            )
        });
        Ok(Self {
            workspace,
            _projection: projection,
            _bounded_listing: bounded_listing,
        })
    }

    /// Build over a bounded in-memory revision project: the tree-backed
    /// project already names exactly the files this analyzer may read.
    ///
    /// A bounded listing is safe to publish here for the reason a complete one
    /// is: the root is a synthetic spelling whose workspace rows the returned
    /// lease removes, and the parsed facts that stay behind are keyed by blob
    /// content, which a partial selection cannot make partial.
    fn over_revision_project(
        project: RevisionImageProject,
        cache: Option<&SharedAnalyzerCache>,
        retention_budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        cancellation: &CancellationToken,
    ) -> Result<Self, brokk_bifrost_store::analyzer::store::StoreError> {
        let root = project.root().to_path_buf();
        let blobs = project.blob_identities();
        let (workspace, projection) = build_with_revision_projection(&root, cache, || {
            WorkspaceAnalyzer::build_revision_image_with_cancellation(
                Arc::new(project),
                AnalyzerConfig::default(),
                None,
                cache,
                blobs,
                retention_budget,
                cancellation,
            )
        })?;
        Ok(Self {
            workspace,
            _projection: projection,
            _bounded_listing: None,
        })
    }

    pub(crate) fn analyzer(&self) -> &dyn IAnalyzer {
        self.workspace.analyzer()
    }

    fn workspace(&self) -> &WorkspaceAnalyzer {
        &self.workspace
    }
}

/// Build the complete analyzer of one diff-endpoint image.
///
/// An immutable image reads and writes the repository's shared
/// content-addressed cache, so a blob it shares with the worktree, a linked
/// worktree, or an earlier revision request is read instead of re-parsed.
/// Without a usable cache the same build runs against an ephemeral store: the
/// answers are identical, only the parse bill differs.
fn build_revision_analyzer_with_budget(
    image: &RevisionImage,
    cache: Option<&SharedAnalyzerCache>,
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    cancellation: &CancellationToken,
) -> Result<RevisionAnalyzer, RevisionImageBuildError> {
    image.require_dependency_resolution()?;
    RevisionAnalyzer::build_with_budget(image, cache, None, budget, cancellation).map_err(|error| {
        RevisionImageBuildError::Analyzer(error.context("Failed to build diff endpoint analyzer"))
    })
}

fn build_symbol_revision_analyzer_with_budget(
    image: &RevisionImage,
    cache: Option<&SharedAnalyzerCache>,
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    cancellation: &CancellationToken,
) -> Result<RevisionAnalyzer, StoreError> {
    RevisionAnalyzer::build_with_budget(image, cache, None, budget, cancellation)
        .map_err(|error| error.context("Failed to build diff symbol analyzer"))
}

/// Build the file-dependency view of one revision image, restricted to the
/// usage ecosystems the coarse graph will walk.
///
/// The project still names every analyzer-visible file, so an omitted graph
/// node is never mistaken for negative dependency evidence.
pub(crate) fn build_file_dependency_analyzer(
    image: &RevisionImage,
    cache: Option<&SharedAnalyzerCache>,
    languages: &BTreeSet<Language>,
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    cancellation: &CancellationToken,
) -> Result<RevisionAnalyzer, RevisionImageBuildError> {
    image.require_dependency_resolution()?;
    RevisionAnalyzer::build_with_budget(image, cache, Some(languages), budget, cancellation)
        .map_err(|error| {
            RevisionImageBuildError::Analyzer(
                error.context("Failed to build file-dependency analyzer"),
            )
        })
}

/// The omit mode reads syntax products directly for languages whose declaration
/// identity is file-local (apart from the manifests already in the image).
/// The remaining languages keep their configured workspace parse.
fn light_symbol_language(language: Language) -> bool {
    brokk_bifrost_analysis::analyzer::languages::language_support_for_hook(
        language,
        "supports_light_adapter",
    )
    .is_some_and(|support| support.supports_light_adapter())
}

struct OmitEndpoint {
    denied_packages: BTreeSet<String>,
    shadowed: Vec<SymbolSnapshot>,
    incomplete: Vec<crate::result_incomplete::ToolResultIncomplete>,
    symbols: BTreeMap<SymbolKey, SymbolSnapshot>,
    imports: BTreeMap<String, BTreeSet<String>>,
}

fn ensure_omit_not_cancelled(cancellation: &CancellationToken) -> Result<(), String> {
    if cancellation.is_cancelled() {
        return Err(format!(
            "Failed to build diff endpoint analyzer: {}",
            brokk_bifrost_store::analyzer::store::StoreError::cancelled(
                "diff endpoint analysis cancelled"
            )
        ));
    }
    Ok(())
}

fn omit_endpoint(
    image: &RevisionImage,
    include_tests: bool,
    cancellation: &CancellationToken,
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<OmitEndpoint, String> {
    let (project, _) = image.project();
    let mut incomplete = Vec::new();
    let mut symbols = BTreeMap::new();
    let mut pending_symbols: Vec<(CodeUnit, SymbolSnapshot)> = Vec::new();
    let mut imports = BTreeMap::new();
    let mut fallback = BTreeSet::new();
    let mut denied_packages = BTreeSet::new();
    let mut go_modules = brokk_bifrost_go::packages::GoModuleObservationBatch::default();
    let worktree = std::cell::OnceCell::new();
    // The symbol-only worktree lists regular files only. A filtered link,
    // directory or failed listing cannot prove the absence of a nearer module.
    // Check only the metadata paths reached by the Go module walk.
    let admits_go_metadata = |path: &Path| {
        use brokk_bifrost_core::contained_read::ChildComponentProbe;
        let Ok(held) = worktree.get_or_init(|| ContainedRoot::open(image.root())) else {
            return false;
        };
        let Ok(parent) = held.open_sub_dir(path.parent().expect("Go metadata path")) else {
            return false;
        };
        match parent.probe_child_component(path.file_name().expect("Go metadata name")) {
            ChildComponentProbe::Absent => project.path_kind(path) == WorkspacePathKind::Absent,
            ChildComponentProbe::NonDirectory {
                is_symlink: false,
                is_regular: true,
            } => project.path_kind(path) == WorkspacePathKind::File,
            _ => false,
        }
    };
    for path in image.files() {
        ensure_omit_not_cancelled(cancellation)?;
        let language = path_language(path);
        if language == Language::None {
            continue;
        }
        if !light_symbol_language(language) {
            fallback.insert(language);
            continue;
        }
        let file = project
            .file_by_rel_path(path)
            .expect("revision image files belong to its project");
        let unavailable = |cause| crate::result_incomplete::ToolResultIncomplete {
            reason: crate::result_incomplete::ToolResultIncompleteReason::StructureUnavailable,
            detail: Some(format!("{path:?}: {cause}")),
        };
        // Revision projects decode non-UTF-8 source consistently with the
        // analyzer and may serve bytes from the endpoint's object database.
        let Ok(source) = project.read_source(&file) else {
            incomplete.push(unavailable("source read failed"));
            continue;
        };
        let adapter = brokk_bifrost_analysis::analyzer::languages::language_support_for_hook(
            language,
            "light_adapter",
        )
        .and_then(|support| support.light_adapter_for_project(Arc::clone(&project)))
        .expect("light language has an adapter");
        let mut parser = tree_sitter::Parser::new();
        if !brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::set_parser_for_file(
            &mut parser,
            adapter.as_ref(),
            &file,
            &source,
        ) {
            incomplete.push(unavailable("parser unavailable"));
            continue;
        }
        let tree = match brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::parse_admitted_source_with_policy(
            &mut parser,
            adapter.as_ref(),
            &source,
            None,
            std::time::Instant::now()
                + brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::COMPLETE_FILE_PARSE_BUDGET,
            brokk_bifrost_analysis::analyzer::source_admission::SourceAdmissionPolicy::current(),
        ) {
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BoundedParse::Complete(tree) => tree,
            // The full analyzer publishes no declarations for a refused or
            // incomplete parse of this file either.
            _ => {
                incomplete.push(unavailable("source parse refused or incomplete"));
                continue;
            },
        };
        let placement = match (image, language) {
            (RevisionImage::SymbolOnlyWorktree { .. }, Language::Go) => {
                Some(go_modules.capture_with_policy(
                    project.as_ref(),
                    &file,
                    |_| None,
                    admits_go_metadata,
                ))
            }
            _ => None,
        };
        if !placement.as_ref().map_or_else(
            || adapter.package_identity_available(&file),
            |observed| observed.identity_available(),
        ) {
            denied_packages.insert(brokk_bifrost_core::path_utils::rel_path_string(&file));
            incomplete.push(unavailable("source package identity unavailable"));
            continue;
        }
        if adapter.missing_path_module_is_unresolved()
            && adapter.path_synthetic_module_unit(&file).is_none()
        {
            incomplete.push(unavailable("source module identity unavailable"));
            continue;
        }
        let parsed = {
            let _phase = profiling::scope("diff_omit.declaration_projection");
            brokk_bifrost_core::profile_count!("diff_omit.projection_calls", 1);
            brokk_bifrost_core::profile_count!(
                "diff_omit.projection_source_bytes",
                source.len() as u64
            );
            if let Some(observed) = placement {
                // Reuse the admitted answer. A second walk could observe a
                // different worktree between admission and projection.
                use brokk_bifrost_go::declarations::{
                    determine_go_package_name, parse_go_file_with_package_name,
                };
                let declared = determine_go_package_name(tree.root_node(), &source);
                let name = observed
                    .package_name(&file, &declared)
                    .expect("admitted identity");
                parse_go_file_with_package_name(&file, &source, &tree, declared, name)
                    .into_declaration_projection()
            } else {
                adapter.parse_declaration_projection(&file, &source, &tree)
            }
        };
        for unit in parsed.declarations() {
            if unit.is_synthetic() {
                continue;
            }
            let rel = brokk_bifrost_core::path_utils::rel_path_string(unit.source());
            let is_test = if parsed.test_region_units.contains(unit)
                || test_paths::is_test_like_path(&rel, path_language(unit.source().rel_path()))
            {
                Some(true)
            } else if adapter.local_test_evidence_proves_production() {
                Some(false)
            } else {
                if !include_tests {
                    incomplete.push(unavailable(
                        "test status unknown: the files that decide it are outside the scoped diff image",
                    ));
                }
                None
            };
            if is_test == Some(true) && !include_tests {
                continue;
            }
            let Some(range) =
                brokk_bifrost_analysis::analyzer::primary_range(parsed.declaration_ranges(unit))
            else {
                continue;
            };
            let language = language_for_path(unit.source().rel_path());
            let kind = kind_name(unit.kind()).to_string();
            let key = SymbolKey {
                fqn: unit.fq_name(),
                kind: kind.clone(),
                language: language.clone(),
            };
            let signature = parsed
                .signatures
                .get(unit)
                .and_then(|entries| entries.first())
                .cloned()
                .or_else(|| unit.signature().map(str::to_string))
                .unwrap_or_default();
            let name = unit.identifier().to_string();
            let token_sig = match body_token_signature_for_bytes(
                &source,
                &name,
                range.start_byte,
                range.end_byte,
            ) {
                Ok(signature) => signature,
                Err(BodyRangeUnavailable) => {
                    incomplete.push(unavailable("declaration byte range unavailable"));
                    None
                }
            };
            pending_symbols.push((
                unit.clone(),
                SymbolSnapshot {
                    key,
                    token_sig,
                    symbol: CommitSymbol {
                        fqn: unit.fq_name(),
                        name,
                        kind,
                        signature,
                        path: rel,
                        start_line: range.start_line,
                        end_line: range.end_line,
                        language,
                        is_test,
                    },
                },
            ));
        }
        imports.insert(
            brokk_bifrost_core::path_utils::rel_path_string(&file),
            parsed
                .imports
                .iter()
                .map(|info| info.raw_snippet.clone())
                .collect(),
        );
    }
    ensure_omit_not_cancelled(cancellation)?;
    // The store returns all declarations in CodeUnit order. In particular,
    // overloaded declarations can share one snapshot key; the final unit in
    // that order must win just as it does in `symbol_snapshot_map`.
    pending_symbols.sort_by(|left, right| left.0.cmp(&right.0));
    let mut shadowed = Vec::new();
    for (_, snapshot) in pending_symbols {
        if let Some(previous) = symbols.insert(snapshot.key.clone(), snapshot) {
            shadowed.push(previous);
        }
    }
    if !fallback.is_empty() {
        // The ephemeral store avoids a background workspace build lock while
        // retaining Rust module placement (#21034, #19098). Its temp directory
        // drops on success, error and cancellation; reuse is tracked in #21065.
        let analyzer =
            RevisionAnalyzer::build_with_budget(image, None, Some(&fallback), budget, cancellation)
                .map_err(|error| format!("Failed to build diff endpoint analyzer: {error}"))?;
        ensure_omit_not_cancelled(cancellation)?;
        let query = AnalyzerQueryScope::new(analyzer.analyzer());
        let (fallback_symbols, _) = symbol_snapshot_map_with_cancellation(
            analyzer.analyzer(),
            include_tests,
            Some(cancellation),
        );
        symbols.extend(fallback_symbols);
        ensure_omit_not_cancelled(cancellation)?;
        for path in image.files() {
            ensure_omit_not_cancelled(cancellation)?;
            if fallback.contains(&path_language(path)) {
                imports.insert(
                    brokk_bifrost_core::path_utils::rel_path_string(&ProjectFile::new(
                        image.root(),
                        path,
                    )),
                    imports_for_path(analyzer.analyzer(), path),
                );
            }
        }
        incomplete.extend(crate::result_incomplete::query_read_incomplete(&query));
    }
    ensure_omit_not_cancelled(cancellation)?;
    Ok(OmitEndpoint {
        denied_packages,
        shadowed,
        symbols,
        imports,
        incomplete,
    })
}

fn analyze_prepared_omit(
    prepared: &PreparedDiff,
    include_tests: bool,
) -> Result<
    (
        PairedSymbolChanges,
        Vec<ImportChange>,
        Vec<crate::result_incomplete::ToolResultIncomplete>,
    ),
    String,
> {
    let (changed_paths, base_paths, target_paths) = symbol_change_paths(prepared);
    let base_repository = prepared.repository_for(prepared.base);
    let target_repository = prepared.repository_for(prepared.target);
    let base_image = RevisionImage::materialize_symbols(
        &base_repository.repo,
        prepared.base,
        &base_paths,
        &base_repository.alternate_object_dirs,
    )?;
    let target_image = RevisionImage::materialize_symbols(
        &target_repository.repo,
        prepared.target,
        &target_paths,
        &target_repository.alternate_object_dirs,
    )?;
    let mut before = {
        let _phase = prepared.cancellation.enter_phase(format!(
            "parsing declarations for the base endpoint {}",
            prepared.base.label()
        ));
        omit_endpoint(
            &base_image,
            include_tests,
            &prepared.cancellation,
            &prepared.retention_budget,
        )?
    };
    let mut after = {
        let _phase = prepared.cancellation.enter_phase(format!(
            "parsing declarations for the target endpoint {}",
            prepared.target.label()
        ));
        omit_endpoint(
            &target_image,
            include_tests,
            &prepared.cancellation,
            &prepared.retention_budget,
        )?
    };
    ensure_omit_not_cancelled(&prepared.cancellation)?;
    // A denied package is not a deletion or addition. Withhold both sides
    // of the affected file change, including its import delta.
    let mut denied = before.denied_packages;
    denied.extend(after.denied_packages);
    if !denied.is_empty() {
        for change in &prepared.file_changes {
            if change.status == "renamed"
                && let (Some(old), Some(new)) = (&change.old_path, &change.path)
                && (denied.contains(old) || denied.contains(new))
            {
                denied.insert(old.clone());
                denied.insert(new.clone());
            }
        }
        for (symbols, shadowed) in [
            (&mut before.symbols, before.shadowed),
            (&mut after.symbols, after.shadowed),
        ] {
            symbols.retain(|_, snapshot| !denied.contains(&snapshot.symbol.path));
            // Platform-specific Go files may declare the same name. If the
            // winner is denied, keep the last eligible unit in CodeUnit order.
            for snapshot in shadowed.into_iter().rev() {
                if !denied.contains(&snapshot.symbol.path) {
                    symbols.entry(snapshot.key.clone()).or_insert(snapshot);
                }
            }
        }
    }
    let symbols = pair_symbol_snapshots(prepared, &before.symbols, &after.symbols);
    let imports = changed_paths
        .into_iter()
        .filter(|path| !denied.contains(path))
        .filter_map(|path| {
            let old = before.imports.get(&path).cloned().unwrap_or_default();
            let new = after.imports.get(&path).cloned().unwrap_or_default();
            let added: Vec<_> = new.difference(&old).cloned().collect();
            let removed: Vec<_> = old.difference(&new).cloned().collect();
            (!added.is_empty() || !removed.is_empty()).then_some(ImportChange {
                path,
                added,
                removed,
            })
        })
        .collect();
    let mut incomplete = before.incomplete;
    for entry in after.incomplete {
        if !incomplete.contains(&entry) {
            incomplete.push(entry);
        }
    }
    Ok((symbols, imports, incomplete))
}

#[cfg(test)]
fn symbol_snapshot_map(
    analyzer: &dyn IAnalyzer,
    include_tests: bool,
) -> BTreeMap<SymbolKey, SymbolSnapshot> {
    symbol_snapshot_map_with_cancellation(analyzer, include_tests, None).0
}

/// One endpoint's symbols, and the names that only the test code left out of
/// them declares. This is the one place in a diff that decides which
/// declarations are test code, so the call graphs are built with their tests
/// and then lose the calls made by these names. Code whose status is unknown is a symbol like any other
/// and keeps its calls (#13186).
fn symbol_snapshot_map_with_cancellation(
    analyzer: &dyn IAnalyzer,
    include_tests: bool,
    cancellation: Option<&CancellationToken>,
) -> (BTreeMap<SymbolKey, SymbolSnapshot>, HashSet<CallerKey>) {
    // File-local declarations can still name cancelled scans without starting
    // a Rust placement flight or suppressing their source-only symbols.
    if !analyzer.languages().contains(&Language::Rust) {
        return symbol_snapshot_map_once(analyzer, include_tests);
    }
    crate::result_incomplete::retry_rust_placement(
        analyzer,
        cancellation,
        || symbol_snapshot_map_once(analyzer, include_tests),
        |_, _| {},
    )
}

/// The declarations of every source file in the endpoint's image.
///
/// A diff endpoint can hold only the files its diff needs. Asking for exactly
/// those files keeps the sources the image left out on purpose from making the
/// answer incomplete, while a listed file that cannot be read is still reported
/// by path (#23815).
fn image_declarations(analyzer: &dyn IAnalyzer) -> Vec<CodeUnit> {
    let project = analyzer.project();
    let files: Vec<ProjectFile> = match project.all_files() {
        Ok(files) => files
            .into_iter()
            .filter(|file| project.admits_source_path(file.rel_path()))
            .collect(),
        Err(error) => {
            analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceUnavailable(
                format!("the diff endpoint's files could not be listed: {error}").into(),
            ));
            return Vec::new();
        }
    };
    // A read of the combined analyzer fails as a whole when one language's
    // configuration cannot be read. Each language is asked on its own, and reads
    // only the files it owns, so the others keep their declarations.
    let languages: Vec<&dyn IAnalyzer> = match resolve_analyzer::<MultiAnalyzer>(analyzer) {
        Some(multi) => multi
            .delegates()
            .values()
            .map(|delegate| delegate.analyzer())
            .collect(),
        None => vec![analyzer],
    };
    let mut units = Vec::new();
    for language in languages {
        match language
            .declarations_for_files_answer(&files)
            .into_inventory_result()
        {
            Ok(inventory) => {
                for file in &inventory.refused {
                    analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
                        format!("source admission refused for `{}`", file.path().display()).into(),
                    ));
                }
                units.extend(inventory.units);
            }
            Err(reason) => analyzer.record_query_incomplete(reason),
        }
    }
    units
}

fn symbol_snapshot_map_once(
    analyzer: &dyn IAnalyzer,
    include_tests: bool,
) -> (BTreeMap<SymbolKey, SymbolSnapshot>, HashSet<CallerKey>) {
    let _query_scope = AnalyzerQueryScope::new(analyzer);
    let mut out: BTreeMap<SymbolKey, SymbolSnapshot> = BTreeMap::new();
    let mut tests = HashSet::new();
    // Read each file at most once: many declarations share a source, and the
    // body hash only needs the file's text sliced by byte range. The text is the
    // endpoint's selected source and must match the bytes its ranges were
    // indexed from; an unavailable file is cached as such, so every declaration
    // in it lacks a signature and the cause is recorded once per file.
    let mut file_text: HashMap<ProjectFile, Option<Arc<str>>> = HashMap::new();
    for unit in image_declarations(analyzer) {
        if unit.is_synthetic() {
            continue;
        }
        let path = brokk_bifrost_core::path_utils::rel_path_string(unit.source());
        // Symbol-level test filtering (#1102): filter a declaration only when it
        // is itself in a structurally-evidenced test region or under a test-tree
        // path, so production symbols in a file with inline tests still surface.
        let is_test = declaration_test_status(analyzer, &unit, &path, !include_tests);
        if is_test == Some(true) && !include_tests {
            let ecosystem = UsageEcosystem::of(path_language(unit.source().rel_path()));
            tests.insert((unit.fq_name(), ecosystem.as_str().to_string()));
            continue;
        }
        let Some(range) = brokk_bifrost_analysis::analyzer::primary_range(&analyzer.ranges(&unit))
        else {
            continue;
        };
        let language = language_for_path(unit.source().rel_path());
        let kind = kind_name(unit.kind()).to_string();
        let key = SymbolKey {
            fqn: unit.fq_name(),
            kind: kind.clone(),
            language: language.clone(),
        };
        let signature = analyzer
            .signatures(&unit)
            .first()
            .map(|s| s.to_string())
            .or_else(|| unit.signature().map(str::to_string))
            .unwrap_or_default();
        let name = unit.identifier().to_string();
        let text = file_text.entry(unit.source().clone()).or_insert_with(|| {
            let text = selected_indexed_source(analyzer, unit.source()).ok();
            if text.is_none() {
                analyzer.record_query_incomplete(QueryReadIncomplete::StructureUnavailable(
                    unit.source().clone(),
                ));
            }
            text
        });
        let token_sig = text.as_deref().and_then(|text| {
            match body_token_signature_for_bytes(text, &name, range.start_byte, range.end_byte) {
                Ok(signature) => signature,
                Err(BodyRangeUnavailable) => {
                    analyzer.record_query_incomplete(QueryReadIncomplete::StructureUnavailable(
                        unit.source().clone(),
                    ));
                    None
                }
            }
        });
        out.insert(
            key.clone(),
            SymbolSnapshot {
                key,
                token_sig,
                symbol: CommitSymbol {
                    fqn: unit.fq_name(),
                    name,
                    kind,
                    signature,
                    path,
                    start_line: range.start_line,
                    end_line: range.end_line,
                    language,
                    is_test,
                },
            },
        );
    }
    for snapshot in out.values() {
        tests.remove(&symbol_edge_key(&snapshot.symbol));
    }
    (out, tests)
}

/// How the two endpoints' symbols line up.
struct EndpointPairing<'a> {
    /// `(preimage, postimage)` for every symbol both endpoints hold.
    pairs: Vec<(&'a SymbolSnapshot, &'a SymbolSnapshot)>,
    postimage_only: Vec<&'a SymbolSnapshot>,
    preimage_only: Vec<&'a SymbolSnapshot>,
    /// Symbols paired by the body-similarity rule rather than by identity or a
    /// Git rename, keyed on BOTH endpoints' keys, each mapped to the pair's
    /// similarity score. These relocated (and possibly were renamed or lightly
    /// edited), but the hunks that deleted them from one place and inserted
    /// them at another are not edits to report -- see the classifier, which
    /// also surfaces the score on the resulting [`MovedSymbol`].
    fallback_paired: HashMap<&'a SymbolKey, f64>,
}

/// Match preimage symbols to postimage symbols.
///
/// Two symbols pair when their key -- fqn, kind and language -- is identical,
/// which covers everything a patch leaves in place (an unqualified fqn -- a
/// bare name, as flat-namespace languages produce -- must additionally keep
/// its path; see the guard below). The second rule exists
/// because a fully-qualified name derived from a path does not survive a file
/// move: when Git reports a rename, a preimage symbol under the old path pairs
/// with a postimage symbol under the new one, provided the name, kind and
/// language single one candidate out on each side.
///
/// Without that rule a moved module reports every symbol it declares as both
/// deleted and introduced, and every call between two of them as churn.
///
/// Overloads are exactly the case the uniqueness requirement rejects: two
/// same-named declarations in a renamed file offer no evidence about which
/// preimage one became which postimage one, so both stay unpaired.
///
/// The third rule catches what the first two miss: a symbol moved to a file Git
/// did not report as a rename, or renamed in place -- possibly with light
/// internal edits -- keeps neither its key nor a rename bucket. Leftovers are
/// paired by token-similarity of their bodies, greedily and one-to-one above a
/// threshold, so a relocated-and-renamed symbol still lines up. Trivial bodies
/// never participate. Only cross-file candidates pair this way: a same-file
/// symbol whose name and body both changed is a rewrite of one declaration, so
/// it stays a deletion plus an introduction (#4423).
fn pair_endpoints<'a>(
    before: &'a BTreeMap<SymbolKey, SymbolSnapshot>,
    after: &'a BTreeMap<SymbolKey, SymbolSnapshot>,
    file_changes: &[FileChange],
) -> EndpointPairing<'a> {
    // First rule: identity of the key (fqn, kind, language) -- with one guard.
    // In flat-namespace languages (JavaScript most prominently) a symbol's fqn
    // can be its bare unqualified name, so two UNRELATED same-name functions in
    // different files share an identity key: a deleted `updateConfig` in a.js
    // would identity-pair with a brand-new `updateConfig` in b.js, fabricating
    // a "moved" symbol and suppressing the real delete+introduce. When the fqn
    // carries no qualifier (fqn == bare name), identity across DIFFERENT paths
    // is no evidence at all, so such a pair must also agree on the path.
    // Refused pairs fall through to the leftover sets, where the rename bucket
    // (rule 2) or body similarity (rule 3, which also tags a similarity score)
    // can legitimately claim a genuine cross-file move; this guard only
    // refuses suspect identity pairs, it never creates new ones.
    let flat_identity_conflict = |pre: &SymbolSnapshot, post: &SymbolSnapshot| {
        (pre.symbol.fqn == pre.symbol.name || post.symbol.fqn == post.symbol.name)
            && pre.symbol.path != post.symbol.path
    };
    let mut pairs = Vec::new();
    let mut preimage_only = Vec::new();
    let mut postimage_only = Vec::new();
    for (key, post) in after {
        match before.get(key) {
            Some(pre) if !flat_identity_conflict(pre, post) => pairs.push((pre, post)),
            _ => postimage_only.push(post),
        }
    }
    for (key, pre) in before {
        match after.get(key) {
            Some(post) if !flat_identity_conflict(pre, post) => {}
            _ => preimage_only.push(pre),
        }
    }

    let renamed_paths: HashMap<&str, &str> = file_changes
        .iter()
        .filter_map(|change| Some((change.old_path.as_deref()?, change.path.as_deref()?)))
        .collect();

    // Bucket both leftovers under the postimage path so a rename lines them up,
    // then keep only the buckets where one preimage symbol faces exactly one
    // postimage symbol.
    type SymbolIdentity<'i> = (&'i str, &'i str, &'i str, &'i str);
    let mut candidates: HashMap<
        SymbolIdentity<'_>,
        (Vec<&'a SymbolSnapshot>, Vec<&'a SymbolSnapshot>),
    > = HashMap::new();
    for pre in preimage_only.iter().copied() {
        let Some(new_path) = renamed_paths.get(pre.symbol.path.as_str()).copied() else {
            continue;
        };
        candidates
            .entry((
                new_path,
                pre.symbol.name.as_str(),
                pre.key.kind.as_str(),
                pre.key.language.as_str(),
            ))
            .or_default()
            .0
            .push(pre);
    }
    for post in postimage_only.iter().copied() {
        candidates
            .entry((
                post.symbol.path.as_str(),
                post.symbol.name.as_str(),
                post.key.kind.as_str(),
                post.key.language.as_str(),
            ))
            .or_default()
            .1
            .push(post);
    }
    let mut moved_keys: HashSet<&SymbolKey> = HashSet::new();
    for (pre, post) in candidates
        .into_values()
        .filter(|(pre, post)| pre.len() == 1 && post.len() == 1)
        .map(|(pre, post)| (pre[0], post[0]))
    {
        moved_keys.insert(&pre.key);
        moved_keys.insert(&post.key);
        pairs.push((pre, post));
    }
    preimage_only.retain(|snapshot| !moved_keys.contains(&snapshot.key));
    postimage_only.retain(|snapshot| !moved_keys.contains(&snapshot.key));

    // Third rule: pair the remaining leftovers by body SIMILARITY. A symbol cut
    // from one place and pasted at another -- under a new name, in a file Git
    // did not report as a rename, and perhaps with a few internal edits --
    // shares no identity key and lands in no rename bucket, so it would
    // otherwise surface as delete+introduce plus the very call-edge churn
    // `fqn_renames` exists to cancel. Score every leftover preimage against
    // every leftover postimage by IDF-weighted token similarity and greedily
    // accept the best mutual matches above the threshold, one-to-one.
    // Greedy-by-descending score means the most confident relocation claims its
    // counterpart first; ties break on fqn so the result is deterministic.
    // Trivial bodies carry `token_sig == None` and never participate.
    //
    // The df pool spans EVERY tokenizable body on both endpoints -- leftovers
    // and identity-paired symbols alike -- so a token's weight reflects how
    // ordinary it is across the whole change, not just among the leftovers.
    let pre_candidates: Vec<(&'a SymbolSnapshot, &'a [String])> = preimage_only
        .iter()
        .filter_map(|pre| Some((*pre, pre.token_sig.as_deref()?)))
        .collect();
    let post_candidates: Vec<(&'a SymbolSnapshot, &'a [String])> = postimage_only
        .iter()
        .filter_map(|post| Some((*post, post.token_sig.as_deref()?)))
        .collect();
    let mut fallback_paired: HashMap<&SymbolKey, f64> = HashMap::new();
    // Hard cap: scoring is O(P x Q) over the leftover candidates, and a
    // mass-churn commit (a vendored tree drop, a generated-code rewrite) could
    // otherwise blow up analyze_diff latency. Past the cap, skip the rule
    // entirely for this diff: bounded latency beats unbounded matching on
    // pathological commits, and the fallback is the pre-feature baseline --
    // every leftover reports as plain delete+introduce -- never worse.
    let candidate_products = pre_candidates.len().saturating_mul(post_candidates.len());
    if candidate_products > 0 && candidate_products <= FUZZY_PAIRING_CANDIDATE_CAP {
        let idf = diff_local_idf(
            before
                .values()
                .chain(after.values())
                .filter_map(|snapshot| snapshot.token_sig.as_deref()),
        );
        let bag_weight = |sig: &[String]| -> f64 {
            sig.iter()
                .map(|t| {
                    idf.get(t.as_str())
                        .copied()
                        .unwrap_or(std::f64::consts::LN_2)
                })
                .sum()
        };
        let pre_weights: Vec<f64> = pre_candidates
            .iter()
            .map(|(_, sig)| bag_weight(sig))
            .collect();
        let post_weights: Vec<f64> = post_candidates
            .iter()
            .map(|(_, sig)| bag_weight(sig))
            .collect();
        let mut scored: Vec<(f64, &'a SymbolSnapshot, &'a SymbolSnapshot)> = Vec::new();
        for (pre_idx, (pre, pre_sig)) in pre_candidates.iter().enumerate() {
            for (post_idx, (post, post_sig)) in post_candidates.iter().enumerate() {
                if pre.symbol.path == post.symbol.path {
                    continue;
                }
                // Size-ratio prefilter -- a pure fast-path, not a behavior
                // change: see `within_fuzzy_weight_ratio`.
                if !within_fuzzy_weight_ratio(pre_weights[pre_idx], post_weights[post_idx]) {
                    continue;
                }
                let score = body_similarity(pre_sig, post_sig, &idf);
                if score >= BODY_MOVE_SIMILARITY_THRESHOLD {
                    scored.push((score, pre, post));
                }
            }
        }
        scored.sort_by(|(sa, pa, qa), (sb, pb, qb)| {
            sb.partial_cmp(sa)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| pa.symbol.fqn.cmp(&pb.symbol.fqn))
                .then_with(|| qa.symbol.fqn.cmp(&qb.symbol.fqn))
        });
        for (score, pre, post) in scored {
            if fallback_paired.contains_key(&pre.key) || fallback_paired.contains_key(&post.key) {
                continue;
            }
            fallback_paired.insert(&pre.key, score);
            fallback_paired.insert(&post.key, score);
            pairs.push((pre, post));
        }
    }
    preimage_only.retain(|snapshot| !fallback_paired.contains_key(&snapshot.key));
    postimage_only.retain(|snapshot| !fallback_paired.contains_key(&snapshot.key));

    EndpointPairing {
        pairs,
        postimage_only,
        preimage_only,
        fallback_paired,
    }
}

/// Replace every whole-identifier occurrence of `name` in `line` with a fixed
/// placeholder, leaving substrings (a `sum` inside `summary`) untouched.
///
/// This is what makes the body fingerprint name-independent: the symbol's own
/// name appears in its declaration line and in any recursive call, so a rename
/// would otherwise change the hash and defeat move detection. Neutralizing the
/// name -- and only the name -- lets a renamed body still match its original.
fn blank_identifier<'a>(line: &'a str, name: &str) -> Cow<'a, str> {
    if name.is_empty() {
        return Cow::Borrowed(line);
    }
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let mut out: Option<String> = None;
    let mut last = 0;
    for (idx, _) in line.match_indices(name) {
        let boundary_before = line[..idx].chars().next_back().is_none_or(|c| !is_word(c));
        let boundary_after = line[idx + name.len()..]
            .chars()
            .next()
            .is_none_or(|c| !is_word(c));
        if boundary_before && boundary_after {
            let buf = out.get_or_insert_with(|| String::with_capacity(line.len()));
            buf.push_str(&line[last..idx]);
            buf.push('\u{0}');
            last = idx + name.len();
        }
    }
    match out {
        Some(mut buf) => {
            buf.push_str(&line[last..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(line),
    }
}

/// The minimum IDF-weighted body token similarity for two leftover symbols to
/// be paired as the same symbol relocated. Chosen to accept a renamed method
/// whose body also saw a few internal renames or a small edit, while rejecting
/// merely structurally-similar but unrelated code.
///
/// Tuned on the RefactoringMiner oracle via `tools/rename-eval` (641 real
/// move/rename pairs, ~330k negatives): at 0.40 the diff-local-IDF-weighted
/// metric reaches whole-commit precision 0.896 / recall 0.815, vs 0.865 /
/// 0.712 for the previous unweighted bag Jaccard at its 0.70 threshold --
/// higher precision AND recall simultaneously. Unrelated pairs score ~0.03-0.05
/// on this scale. See `tools/rename-eval/RESULTS.md`.
const BODY_MOVE_SIMILARITY_THRESHOLD: f64 = 0.40;

/// The most leftover preimage x postimage candidate pairs the fuzzy third rule
/// of [`pair_endpoints`] will score. Scoring is O(P x Q); past this cap the
/// rule is skipped for the whole diff and leftovers report as plain
/// delete+introduce -- the pre-feature baseline, never worse than it.
const FUZZY_PAIRING_CANDIDATE_CAP: usize = 250_000;

/// The largest total-bag-weight mismatch [`pair_endpoints`] will bother
/// scoring: the larger side may outweigh the smaller by at most this factor.
const FUZZY_WEIGHT_RATIO_LIMIT: f64 = 3.0;

// The prefilter is sound only while a maximally-mismatched pair still cannot
// reach the acceptance threshold: 1 / limit must stay below it.
const _: () = assert!(1.0 / FUZZY_WEIGHT_RATIO_LIMIT < BODY_MOVE_SIMILARITY_THRESHOLD);

/// Whether two token bags' total IDF weights are close enough in size that
/// [`body_similarity`] could reach [`BODY_MOVE_SIMILARITY_THRESHOLD`].
///
/// A pure fast-path, not a behavior change: weighted bag Jaccard is bounded by
/// the ratio of the two bags' total weights -- the intersection sums
/// `w * min(ca, cb)`, at most the smaller bag's total, while the union sums
/// `w * max(ca, cb)`, at least the larger bag's total -- so a pair whose
/// totals differ by more than [`FUZZY_WEIGHT_RATIO_LIMIT`] scores below
/// `1 / limit = 0.33..`, under the 0.40 threshold, and skipping it cannot
/// change the outcome.
fn within_fuzzy_weight_ratio(weight_a: f64, weight_b: f64) -> bool {
    weight_a.max(weight_b) <= FUZZY_WEIGHT_RATIO_LIMIT * weight_a.min(weight_b)
}

/// Tokenize a declaration directly from its analyzer byte range.
///
/// `symbol_snapshot_map` may visit hundreds of declarations in one generated
/// or compiler source file. Restarting `source.lines()` at byte zero for every
/// declaration makes that pass quadratic in file length. Analyzer ranges
/// already carry exact UTF-8 byte offsets, so this slices once. The symbol's
/// own name is blanked and the slice is tokenized into word/number runs and
/// punctuation; bodies with fewer than two non-blank lines are too weak to
/// identify a move and return `Ok(None)`.
///
/// The byte range is sliced before any token work, so a range the source cannot
/// address (past its end, inverted, or inside a UTF-8 sequence) is an error
/// rather than a trivial body: it means the range and the source disagree, and
/// no signature coverage exists for the declaration.
fn body_token_signature_for_bytes(
    source: &str,
    name: &str,
    start_byte: usize,
    end_byte: usize,
) -> Result<Option<Vec<String>>, BodyRangeUnavailable> {
    let body = source
        .get(start_byte..end_byte)
        .ok_or(BodyRangeUnavailable)?;
    let mut tokens = Vec::new();
    let mut non_blank_lines = 0;
    for line in body.lines() {
        tokenize_body_line(line, name, &mut tokens, &mut non_blank_lines);
    }
    Ok(finish_body_token_signature(tokens, non_blank_lines))
}

/// A declaration byte range that its source cannot slice.
#[derive(Debug)]
struct BodyRangeUnavailable;

fn tokenize_body_line(
    line: &str,
    name: &str,
    tokens: &mut Vec<String>,
    non_blank_lines: &mut usize,
) {
    let blanked = blank_identifier(line, name);
    let before = tokens.len();
    tokenize_into(&blanked, tokens);
    if tokens.len() > before {
        *non_blank_lines += 1;
    }
}

fn finish_body_token_signature(tokens: Vec<String>, non_blank_lines: usize) -> Option<Vec<String>> {
    if non_blank_lines < 2 || tokens.is_empty() {
        return None;
    }
    Some(tokens)
}

/// Append `line`'s tokens to `out`: maximal `[A-Za-z0-9_]`/NUL runs (words,
/// numbers, and the blanked-name placeholder) and every other non-whitespace
/// character as its own token. Whitespace is dropped, so indentation and
/// spacing never affect the signature.
fn tokenize_into(line: &str, out: &mut Vec<String>) {
    let mut word = String::new();
    for ch in line.chars() {
        if ch.is_alphanumeric() || ch == '_' || ch == '\u{0}' {
            word.push(ch);
        } else {
            if !word.is_empty() {
                out.push(std::mem::take(&mut word));
            }
            if !ch.is_whitespace() {
                out.push(ch.to_string());
            }
        }
    }
    if !word.is_empty() {
        out.push(word);
    }
}

/// Per-token IDF weights over a diff-local document-frequency pool.
///
/// Each item of `pool` is one symbol body's token sequence; the pool should
/// hold EVERY tokenizable body on both endpoints of the diff (including
/// identity-paired ones), so the weights reflect what is common *in this
/// change*. With `N` bodies and `df(t)` = the number of bodies whose token
/// multiset contains `t` (each body counted once per distinct token), the
/// weight is `ln((N + 1) / (df(t) + 0.5))`: boilerplate every body shares
/// (braces, keywords, common type names) weighs near zero, while tokens unique
/// to one body dominate. Computed per diff -- no shipped background table.
fn diff_local_idf<'a>(pool: impl Iterator<Item = &'a [String]>) -> HashMap<&'a str, f64> {
    let mut df: HashMap<&str, usize> = HashMap::new();
    let mut n = 0usize;
    for sig in pool {
        n += 1;
        let distinct: HashSet<&str> = sig.iter().map(String::as_str).collect();
        for token in distinct {
            *df.entry(token).or_default() += 1;
        }
    }
    let n = n as f64;
    df.into_iter()
        .map(|(token, count)| (token, ((n + 1.0) / (count as f64 + 0.5)).ln()))
        .collect()
}

/// IDF-weighted multiset (bag) Jaccard similarity of two token sequences, in
/// `[0.0, 1.0]`.
///
/// Per token `t` with counts `ca`/`cb` in the two bags, the shared size sums
/// `w(t) * min(ca, cb)` and the total sums `w(t) * max(ca, cb)`, with `w`
/// taken from `idf` (see [`diff_local_idf`]). Weighting by rarity is what
/// separates a genuine relocation from structural coincidence: two bodies that
/// agree only on braces, keywords and common calls share almost no weight,
/// while agreement on rare identifiers -- the tokens that actually identify
/// the logic -- counts heavily. Both bags are drawn from the df pool, so every
/// token has an entry; the `ln 2` fallback (a body absent from the pool, e.g.
/// in a unit test) mirrors an unseen token's `df = 0` weight at `N = 1`.
///
/// The tolerated costs are unchanged from the unweighted version: bag
/// semantics forgive the scattered token changes a rename introduces, and
/// order-blindness means two arrangements of one token bag score alike --
/// acceptable for a move-pairing heuristic guarded by a threshold and
/// one-to-one assignment.
fn body_similarity(a: &[String], b: &[String], idf: &HashMap<&str, f64>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<&str, (u32, u32)> = HashMap::new();
    for token in a {
        counts.entry(token).or_default().0 += 1;
    }
    for token in b {
        counts.entry(token).or_default().1 += 1;
    }
    let mut intersection = 0.0;
    let mut union = 0.0;
    for (token, (ca, cb)) in counts {
        let weight = idf.get(token).copied().unwrap_or(std::f64::consts::LN_2);
        intersection += weight * f64::from(ca.min(cb));
        union += weight * f64::from(ca.max(cb));
    }
    if union == 0.0 {
        0.0
    } else {
        intersection / union
    }
}

/// Deleted lines of the patch that fall inside a preimage symbol's range.
///
/// `symbol.path` is the preimage path, which is also how `-` lines are keyed,
/// so a rename resolves against the correct side of the diff.
fn old_overlap(
    symbol: &CommitSymbol,
    changed_lines: &BTreeMap<String, ChangedLines>,
) -> Vec<usize> {
    touched_lines(
        changed_lines.get(&symbol.path).map(|lines| &lines.old),
        symbol.start_line,
        symbol.end_line,
    )
}

/// Added lines of the patch that fall inside a postimage symbol's range.
fn new_overlap(
    symbol: &CommitSymbol,
    changed_lines: &BTreeMap<String, ChangedLines>,
) -> Vec<usize> {
    touched_lines(
        changed_lines.get(&symbol.path).map(|lines| &lines.new),
        symbol.start_line,
        symbol.end_line,
    )
}

fn touched_lines(lines: Option<&BTreeSet<usize>>, start: usize, end: usize) -> Vec<usize> {
    lines
        .into_iter()
        .flat_map(|lines| lines.range(start..=end).copied())
        .collect()
}

fn import_changes(
    before: &dyn IAnalyzer,
    after: &dyn IAnalyzer,
    paths: &[String],
) -> Vec<ImportChange> {
    let mut out = Vec::new();
    for path in paths {
        let file = Path::new(path);
        let old = imports_for_path(before, file);
        let new = imports_for_path(after, file);
        let added: Vec<_> = new.difference(&old).cloned().collect();
        let removed: Vec<_> = old.difference(&new).cloned().collect();
        if !added.is_empty() || !removed.is_empty() {
            out.push(ImportChange {
                path: path.clone(),
                added,
                removed,
            });
        }
    }
    out
}

fn imports_for_path(analyzer: &dyn IAnalyzer, path: &Path) -> BTreeSet<String> {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    let Some(file) = analyzer.project().file_by_rel_path(path) else {
        return BTreeSet::new();
    };
    let structured = analyzer
        .import_analysis_provider()
        .map(|provider| {
            provider
                .import_info_of(token, &file)
                .iter()
                .map(|info| info.raw_snippet.clone())
                .collect::<BTreeSet<_>>()
        })
        .unwrap_or_default();
    if !structured.is_empty() {
        return structured;
    }
    analyzer.import_statements(&file).into_iter().collect()
}

/// A usage-graph endpoint as the graph itself names one: fqn plus language.
///
/// Kind is deliberately absent. [`UsageGraphEdge`] carries only these two
/// fields, so this is the finest key an edge can be attributed by.
type CallerKey = (String, String);

/// Added and removed callees of one symbol.
#[derive(Debug, Clone, Default)]
struct CalleeDelta {
    added: Vec<CalleeChange>,
    removed: Vec<CalleeChange>,
}

/// What comparing the two scoped usage graphs produced.
struct CallEdgeDiff {
    /// Callee deltas keyed by caller. Every caller is named the way the
    /// postimage names it, including symbols the patch moved to a new fqn.
    deltas: HashMap<CallerKey, CalleeDelta>,
    dependency_symbols: Vec<CommitSymbol>,
}

/// Key a symbol by the shared ecosystem namespace used by usage-graph edges.
/// `CommitSymbol::language` is per-dialect (`typescript`), while an edge can
/// cross JavaScript and TypeScript and therefore uses their shared ecosystem
/// label (`js_ts`).
fn symbol_edge_key(symbol: &CommitSymbol) -> CallerKey {
    let ecosystem = UsageEcosystem::of(path_language(Path::new(&symbol.path))).as_str();
    (symbol.fqn.clone(), ecosystem.to_string())
}

/// `(preimage fqn, language) -> postimage fqn` for every symbol the patch moved
/// to a new fully-qualified name.
///
/// This is what keeps a move from masquerading as call-edge churn. Moving a
/// module renames every symbol it declares, so an untouched call between two of
/// them becomes a removed edge under the old names and an added edge under the
/// new ones, and every outside caller of a moved callee reports the same
/// spurious pair. Rewriting the preimage graph through this mapping before the
/// comparison cancels both.
///
/// Ambiguity is dropped rather than guessed: overloads and same-name
/// declarations of different kinds can map one preimage name onto two postimage
/// names, and an edge endpoint carries no kind to tell them apart.
fn fqn_renames(moved: &[MovedSymbol]) -> HashMap<CallerKey, String> {
    let mut candidates: HashMap<CallerKey, BTreeSet<String>> = HashMap::new();
    for entry in moved {
        if entry.before.fqn == entry.after.fqn {
            continue;
        }
        candidates
            .entry(symbol_edge_key(&entry.before))
            .or_default()
            .insert(entry.after.fqn.clone());
    }
    candidates
        .into_iter()
        .filter(|(_, targets)| targets.len() == 1)
        .map(|(key, targets)| {
            let target = targets
                .into_iter()
                .next()
                .expect("a one-element set has a first element");
            (key, target)
        })
        .collect()
}

/// Rewrite both endpoints of every preimage edge under the postimage names.
///
/// A patch that moved nothing borrows the graph it was given: the rewrite would
/// copy every edge and its callsites to change none of them.
fn rename_edges<'e>(
    edges: &'e [UsageGraphEdge],
    renames: &HashMap<CallerKey, String>,
) -> Cow<'e, [UsageGraphEdge]> {
    if renames.is_empty() {
        return Cow::Borrowed(edges);
    }
    let renamed = |fqn: &String, language: &String| -> String {
        renames
            .get(&(fqn.clone(), language.clone()))
            .cloned()
            .unwrap_or_else(|| fqn.clone())
    };
    Cow::Owned(
        edges
            .iter()
            .map(|edge| UsageGraphEdge {
                proven: edge.proven,
                // Diffing still keys moved symbols by their before/after names.
                // Preserve the snapshot-local exact identities while rewriting
                // only the display names used by that comparison.
                from_id: edge.from_id.clone(),
                to_id: edge.to_id.clone(),
                from: renamed(&edge.from, &edge.language),
                to: renamed(&edge.to, &edge.language),
                language: edge.language.clone(),
                weight: edge.weight,
                sites: edge.sites.clone(),
            })
            .collect(),
    )
}

/// The legacy patch-symbol surface groups records by name, kind and language.
/// Do not attach exact selected-site deltas to such a group when it contains
/// distinct declarations, even when only one overload was selected.
fn ensure_unambiguous_diff_attribution(analyzer: &dyn IAnalyzer, graph: &mut UsageGraphResult) {
    ensure_unambiguous_attribution_among(analyzer, analyzer.all_declarations(), graph);
}

/// [`ensure_unambiguous_diff_attribution`] over `declarations`, which hold at
/// least every declaration that shares a name with a node of `graph`.
fn ensure_unambiguous_attribution_among(
    analyzer: &dyn IAnalyzer,
    declarations: impl Iterator<Item = CodeUnit>,
    graph: &mut UsageGraphResult,
) {
    let query = AnalyzerQueryScope::new(analyzer);
    let mut identities = graph
        .nodes
        .iter()
        .map(|node| ((node.fqn.clone(), node.language.clone()), BTreeSet::new()))
        .collect::<HashMap<_, BTreeSet<DeclarationId>>>();
    for unit in declarations {
        let language = UsageEcosystem::of(path_language(unit.source().rel_path()))
            .as_str()
            .to_string();
        if let Some(ids) = identities.get_mut(&(unit.fq_name(), language)) {
            ids.insert(unit.declaration_id());
        }
    }
    let failure = if let Some(error) = query.store_error() {
        Some(graph_reason("query_failed", error.to_string()))
    } else {
        query
            .read_completion()
            .err()
            .map(|gap| graph_reason("read_incomplete", format!("{gap:?}")))
    };
    if let Some(reason) = failure {
        graph.complete = false;
        graph.incomplete_reasons.push(reason);
        // The declarations read may not hold every group's members, so no
        // edge's attribution is known to be unique.
        graph.edges.clear();
    }
    let ambiguous = identities
        .into_iter()
        .filter(|(_, ids)| ids.len() > 1)
        .collect::<BTreeMap<_, _>>();
    if ambiguous.is_empty() {
        return;
    }
    graph.complete = false;
    graph.incomplete_reasons.push(UsageGraphIncompleteReason {
        refused_ecosystem: None,
        discovery_error: None,
        path: None,
        module_path: None,
        code: "ambiguous_diff_attribution".into(),
        message: format!("patch-symbol groups contain distinct declarations: {ambiguous:?}"),
    });
    graph.edges.retain(|edge| {
        !ambiguous.contains_key(&(edge.from.clone(), edge.language.clone()))
            && !ambiguous.contains_key(&(edge.to.clone(), edge.language.clone()))
    });
}

/// Similarity and Git rename buckets establish candidate correspondence, not
/// exact declaration identity. Refuse attribution through those candidates in
/// the exact selected scope; independently proven graph edges remain positive.
fn refuse_uncertain_moved_correspondence(
    before: &mut UsageGraphResult,
    after: &mut UsageGraphResult,
    moved: &[MovedSymbol],
) {
    for pair in moved {
        if pair.before.fqn == pair.after.fqn
            && pair.before.path == pair.after.path
            && pair.before.kind == pair.after.kind
            && pair.before.signature == pair.after.signature
            && pair.before.language == pair.after.language
        {
            continue;
        }
        for (graph, symbol) in [(&mut *before, &pair.before), (&mut *after, &pair.after)] {
            let ids = graph
                .nodes
                .iter()
                .filter(|node| node.fqn == symbol.fqn && node.path == symbol.path)
                .map(|node| node.id.clone())
                .collect::<BTreeSet<_>>();
            if ids.is_empty() {
                continue;
            }
            graph.complete = false;
            graph.incomplete_reasons.push(UsageGraphIncompleteReason {
                refused_ecosystem: None,
            discovery_error: None,
            path: None, module_path: None,
                code: "unknown_declaration_correspondence".into(),
                message: format!("relocation does not prove correspondence between {:?} and {:?}; similarity={:?}; endpoint declarations={ids:?}", pair.before, pair.after, pair.similarity),
            });
            graph
                .edges
                .retain(|edge| !ids.contains(&edge.from_id) && !ids.contains(&edge.to_id));
        }
    }
}

/// What a usage graph never built. A graph that is incomplete and holds no
/// declaration, or that carries an `unavailable_canonical_facts` reason naming
/// no pass, is absent as a whole. A reason that names a refused pass (its
/// `refused_ecosystem`) makes only that ecosystem's edges absent: the other
/// passes' nodes and edges stand. Such an ecosystem is not a graph with no
/// edges. A graph that is incomplete for another reason (a source inventory, a
/// truncated callee) is present: its edges stand.
#[derive(Default)]
struct GraphAbsence<'g> {
    whole: bool,
    ecosystems: BTreeSet<&'g str>,
    /// Incomplete for a reason no refused pass explains, so any edge may be
    /// missing from it.
    unexplained_incomplete: bool,
}

impl<'g> GraphAbsence<'g> {
    fn of(graph: &'g UsageGraphResult) -> Self {
        let mut absence = Self::default();
        if graph.complete {
            return absence;
        }
        absence.whole = graph.nodes.is_empty() && graph.edges.is_empty();
        absence.unexplained_incomplete = graph.incomplete_reasons.is_empty()
            || graph.incomplete_reasons.iter().any(|reason| {
                reason.code != "unavailable_canonical_facts" || reason.refused_ecosystem.is_none()
            });
        for reason in graph
            .incomplete_reasons
            .iter()
            .filter(|reason| reason.code == "unavailable_canonical_facts")
        {
            match reason.refused_ecosystem.as_deref() {
                Some(ecosystem) => {
                    absence.ecosystems.insert(ecosystem);
                }
                None => absence.whole = true,
            }
        }
        absence
    }

    /// Whether an edge of the graph's present passes could be missing from it:
    /// the absence proof a line-scoped added or removed relation requires.
    fn may_miss_edges(&self) -> bool {
        self.whole || self.unexplained_incomplete
    }

    /// An edge belongs to the pass of its `language`, which is the ecosystem of
    /// its target; a pass resolves only references to its own ecosystem's
    /// declarations, so an edge never spans two ecosystems.
    fn hides(&self, edge: &UsageGraphEdge) -> bool {
        self.whole || self.ecosystems.contains(edge.language.as_str())
    }
}

/// Compare the two scoped usage graphs and group the differences by caller.
///
/// Selected-line edges compare exact declaration IDs; the explicit full-file
/// scope retains its incumbent named-relation comparison for scoring. A
/// weight-only change is not a difference within either scope.
fn diff_call_edges(
    before: &UsageGraphResult,
    after: &UsageGraphResult,
    renames: &HashMap<CallerKey, String>,
    postimage: &BTreeMap<SymbolKey, SymbolSnapshot>,
    scope: DiffCallEdges,
) -> CallEdgeDiff {
    let renamed_before = match scope {
        DiffCallEdges::ChangedLines => Cow::Borrowed(before.edges.as_slice()),
        DiffCallEdges::ChangedFiles => rename_edges(&before.edges, renames),
        DiffCallEdges::Omit => unreachable!("omitted call facts do not enter edge diffing"),
    };
    let edge_key = |edge: &UsageGraphEdge| match scope {
        DiffCallEdges::ChangedLines => {
            DiffEdgeKey::Declaration(edge.from_id.clone(), edge.to_id.clone())
        }
        DiffCallEdges::ChangedFiles => DiffEdgeKey::LegacyName(EdgeKey {
            from: edge.from.clone(),
            to: edge.to.clone(),
            language: edge.language.clone(),
        }),
        DiffCallEdges::Omit => unreachable!("omitted call facts do not enter edge diffing"),
    };
    let old = renamed_before
        .iter()
        .map(|edge| (edge_key(edge), edge))
        .collect::<BTreeMap<_, _>>();
    let new = after
        .edges
        .iter()
        .map(|edge| (edge_key(edge), edge))
        .collect::<BTreeMap<_, _>>();
    let definitions = symbols_by_edge_key(postimage, &after.nodes);
    let mut deltas: HashMap<CallerKey, CalleeDelta> = HashMap::new();
    let mut deps: BTreeMap<SymbolKey, CommitSymbol> = BTreeMap::new();
    // A graph that is absent (refused, unavailable, cancelled) holds no edge at
    // all, or none of a refused pass's ecosystem, so against it every such edge
    // of the other side would read as added or removed. An absent graph or pass
    // classifies nothing; `DiffCallAnalysis` reports the
    // result incomplete. A graph that is present but incomplete still holds its
    // proven edges, and keeps the full-file classification below (#2584) as a
    // best-effort delta: `call_analysis` reports it incomplete, and
    // `score_diff` carries that into its own result (#17723).
    let absence = [GraphAbsence::of(before), GraphAbsence::of(after)];
    let absent = |edge: &UsageGraphEdge| absence.iter().any(|side| side.hides(edge));
    // A line-scoped delta is a proven relation of one side that the opposite
    // side is proven not to hold.
    let unproven_delta = |edge: &UsageGraphEdge, opposite: &GraphAbsence| {
        scope == DiffCallEdges::ChangedLines && (!edge.proven || opposite.may_miss_edges())
    };
    for (key, edge) in &new {
        if absent(edge) || old.contains_key(key) || unproven_delta(edge, &absence[0]) {
            continue;
        }
        deltas
            .entry((edge.from.clone(), edge.language.clone()))
            .or_default()
            .added
            .push(callee_change(edge));
        if let Some(symbol) = definitions.get(&edge.to_id) {
            deps.insert(
                SymbolKey {
                    fqn: symbol.fqn.clone(),
                    kind: symbol.kind.clone(),
                    language: symbol.language.clone(),
                },
                (*symbol).clone(),
            );
        }
    }
    for (key, edge) in &old {
        if absent(edge) || new.contains_key(key) || unproven_delta(edge, &absence[1]) {
            continue;
        }
        deltas
            .entry((edge.from.clone(), edge.language.clone()))
            .or_default()
            .removed
            .push(callee_change(edge));
    }
    for delta in deltas.values_mut() {
        sort_callee_changes(&mut delta.added);
        sort_callee_changes(&mut delta.removed);
    }
    let mut dependency_symbols: Vec<_> = deps.into_values().collect();
    sort_symbols(&mut dependency_symbols);
    CallEdgeDiff {
        deltas,
        dependency_symbols,
    }
}

/// Restore the `from` and `change` fields that per-symbol attribution implied,
/// for the edges no patch symbol claimed.
fn flatten_unattributed(
    deltas: HashMap<CallerKey, CalleeDelta>,
    claimed_added: &HashSet<CallerKey>,
    claimed_removed: &HashSet<CallerKey>,
) -> Vec<CallEdgeChange> {
    let mut changes: Vec<CallEdgeChange> = deltas
        .into_iter()
        .flat_map(|(key, delta)| {
            let added = if claimed_added.contains(&key) {
                Vec::new()
            } else {
                delta.added
            };
            let removed = if claimed_removed.contains(&key) {
                Vec::new()
            } else {
                delta.removed
            };
            let (from, _) = key;
            added
                .into_iter()
                .map(|callee| ("added", callee))
                .chain(removed.into_iter().map(|callee| ("removed", callee)))
                .map(move |(change, callee)| CallEdgeChange {
                    change: change.to_string(),
                    from: from.clone(),
                    to: callee.to,
                    language: callee.language,
                    weight: callee.weight,
                    sites: callee.sites,
                })
        })
        .collect();
    changes.sort_by(|a, b| {
        a.language
            .cmp(&b.language)
            .then_with(|| a.from.cmp(&b.from))
            .then_with(|| a.to.cmp(&b.to))
            .then_with(|| a.change.cmp(&b.change))
    });
    changes
}

fn sort_callee_changes(changes: &mut [CalleeChange]) {
    changes.sort_by(|a, b| a.language.cmp(&b.language).then_with(|| a.to.cmp(&b.to)));
}

fn callee_change(edge: &UsageGraphEdge) -> CalleeChange {
    CalleeChange {
        to: edge.to.clone(),
        language: edge.language.clone(),
        weight: edge.weight,
        sites: edge.sites.clone(),
    }
}

/// Join postimage graph declarations to the symbols published by the patch.
/// The graph node carries the exact target identity and kind; names alone can
/// select a field when the edge calls a method with that same name.
fn symbols_by_edge_key<'s>(
    symbols: &'s BTreeMap<SymbolKey, SymbolSnapshot>,
    nodes: &[UsageGraphNode],
) -> HashMap<DeclarationId, &'s CommitSymbol> {
    let mut by_name_kind = HashMap::new();
    for snapshot in symbols.values() {
        by_name_kind.insert(
            (
                snapshot.symbol.fqn.as_str(),
                snapshot.symbol.language.as_str(),
                snapshot.symbol.kind.as_str(),
            ),
            &snapshot.symbol,
        );
    }
    nodes
        .iter()
        .filter_map(|node| {
            let language = language_for_path(Path::new(&node.path));
            by_name_kind
                .get(&(node.fqn.as_str(), language.as_str(), node.kind.as_str()))
                .map(|symbol| (node.id.clone(), *symbol))
        })
        .collect()
}

fn large_callsite_symbols(
    before: Vec<UsageGraphTruncatedSymbol>,
    after: Vec<UsageGraphTruncatedSymbol>,
) -> Vec<LargeCallsiteSymbol> {
    let mut out: BTreeMap<(String, String), LargeCallsiteSymbol> = BTreeMap::new();
    for item in before.into_iter().chain(after) {
        out.insert(
            (item.language.clone(), item.fqn.clone()),
            LargeCallsiteSymbol {
                fqn: item.fqn,
                language: item.language,
                total_callsites: item.total_callsites,
                limit: item.limit,
            },
        );
    }
    out.into_values().collect()
}

fn sort_symbols(symbols: &mut [CommitSymbol]) {
    symbols.sort();
}

pub(crate) fn path_string(path: &Path) -> String {
    brokk_bifrost_core::path_utils::normalize_pattern(&path.to_string_lossy())
}

fn delta_status(status: Delta) -> &'static str {
    match status {
        // A working-tree diff reports never-committed files as `Untracked`;
        // relative to the base endpoint they are simply new.
        Delta::Added | Delta::Untracked => "added",
        Delta::Deleted => "deleted",
        Delta::Conflicted => "conflicted",
        Delta::Modified => "modified",
        Delta::Renamed => "renamed",
        Delta::Copied => "copied",
        Delta::Typechange => "typechange",
        _ => "unknown",
    }
}

fn is_parseable_path(path: &str) -> bool {
    Language::from_path(Path::new(path)) != Language::None
}

fn language_for_path(path: &Path) -> String {
    let language = path_language(path);
    if language == Language::None {
        "unknown".to_string()
    } else {
        format!("{language:?}").to_lowercase()
    }
}

pub(crate) fn path_language(path: &Path) -> Language {
    Language::from_path(path)
}

fn kind_name(kind: CodeUnitType) -> &'static str {
    kind.display_lowercase()
}

/// Correspond the declarations of two committed revisions of one workspace.
///
/// Both endpoints are immutable by construction: each revision is analyzed
/// through a tree-backed image, so nothing the working tree does during the
/// comparison can change either side.
///
/// Both images read and write the repository's shared content-addressed
/// analyzer cache, exactly as the `blast_radius` and `analyze_diff` revision
/// images do. A comparison of two revisions parses only the blobs the cache has
/// never seen, and the blobs the two revisions share are parsed once between
/// them; both sides' work warms every later consumer, including the live
/// worktree analyzer. The cache is opened from `workspace_root`, never from an
/// image's synthetic root: that root names no directory and has no repository
/// to resolve a cache location from.
pub fn correspond_revisions(
    workspace_root: &Path,
    base_revision: &str,
    target_revision: &str,
    limits: CorrespondenceLimits,
    retention_budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<DeclarationCorrespondence, String> {
    let builder = DeclarationCorrespondenceBuilder::new(limits);
    let base_export = export_revision(workspace_root, base_revision)?;
    let target_export = export_revision(workspace_root, target_revision)?;
    // Opening is strict. A cache that exists but will not open is reported
    // rather than worked around: the silent alternative re-parses every blob of
    // both revisions on every request, which is a performance failure worth
    // naming.
    // No budgeted host reaches this entry point today, so the cache's build
    // lock is waited on the way a CLI build waits: until the current builder
    // is done. A host that calls this inside a request budget must pass its
    // own token instead of this one.
    let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
    let cache = brokk_bifrost_analysis::analyzer::workspace::SharedAnalyzerCache::open_shared(
        workspace_root,
        retention_budget,
    )
    .map_err(|error| error.to_string())?;
    let build = |export: &RevisionExport| {
        export
            .build_workspace_with_cache_and_cancellation(
                AnalyzerConfig::default(),
                &cache,
                cache.retention_budget(),
                &cancellation,
            )
            .map_err(|error| format!("Failed to build diff endpoint analyzer: {error}"))
    };
    let base_analyzer = build(&base_export)?;
    let target_analyzer = build(&target_export)?;
    let acquire = |analyzer: &dyn IAnalyzer, endpoint: RevisionEndpoint| {
        crate::result_incomplete::retry_rust_placement(
            analyzer,
            Some(&cancellation),
            || {
                Ok(builder.acquire(
                    analyzer,
                    endpoint.clone(),
                    WorkspaceScope::whole_workspace(),
                ))
            },
            |answer, detail| *answer = Err(detail),
        )
    };
    let base = acquire(
        base_analyzer.workspace().analyzer(),
        commit_endpoint(base_export.commit_id())?,
    )?;
    let target = acquire(
        target_analyzer.workspace().analyzer(),
        commit_endpoint(target_export.commit_id())?,
    )?;
    Ok(builder.build(base, target))
}

fn commit_endpoint(commit_id: &str) -> Result<RevisionEndpoint, String> {
    ObjectName::new(commit_id)
        .map(RevisionEndpoint::Commit)
        .map_err(|error| format!("commit `{commit_id}` is not a usable object name: {error}"))
}

#[cfg(test)]
mod light_adapter_support_tests {
    use brokk_bifrost_analysis::analyzer::languages::language_support_for_hook;
    use brokk_bifrost_core::analyzer::model::Language;

    #[test]
    fn diff_analysis_light_adapter_support_matches_adapter_for_all_languages() {
        for language in Language::ANALYZABLE {
            let support = language_support_for_hook(language, "supports_light_adapter")
                .expect("analyzable language support is registered");
            assert_eq!(
                support.supports_light_adapter(),
                support.light_adapter().is_some(),
                "light adapter capability mismatch for {language:?}"
            );
        }
    }
}

#[cfg(test)]
#[path = "diff_analysis/revision_project_contract.rs"]
mod revision_project_contract;

#[cfg(test)]
mod source_fence_case_tests {
    use super::*;
    use brokk_bifrost_core::gitblob::test_repo;
    use std::fs;

    fn workspace(root: &Path) -> WorkspaceAnalyzer {
        WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(FilesystemProject::new(root).unwrap()),
            AnalyzerConfig::default(),
        )
        .unwrap()
    }

    #[test]
    fn source_fence_accepts_a_case_only_rename_after_rebuild() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = test_repo::init_repo(root);
        repo.config()
            .unwrap()
            .set_bool("core.ignorecase", true)
            .unwrap();
        fs::create_dir(root.join("Src")).unwrap();
        fs::write(root.join("Foo.ts"), "export const foo = 1;\n").unwrap();
        fs::write(root.join("Src/a.ts"), "export const nested = 2;\n").unwrap();
        let base = test_repo::commit_all(&repo, "base");
        let stale = workspace(root);
        fs::rename(root.join("Foo.ts"), root.join("temporary-file.ts")).unwrap();
        fs::rename(root.join("temporary-file.ts"), root.join("foo.ts")).unwrap();
        fs::rename(root.join("Src"), root.join("temporary-dir")).unwrap();
        fs::rename(root.join("temporary-dir"), root.join("src")).unwrap();
        let mut index = repo.index().unwrap();
        index.remove_path(Path::new("Foo.ts")).unwrap();
        index.remove_path(Path::new("Src/a.ts")).unwrap();
        index.add_path(Path::new("foo.ts")).unwrap();
        index.add_path(Path::new("src/a.ts")).unwrap();
        index.write().unwrap();
        let cancellation = CancellationToken::default();
        let params = DiffEndpointParams {
            base: Some(base.to_string()),
            target: None,
        };
        let options = DiffAnalysisOptions::default();
        let stale_fence =
            WorktreeSourceFence::capture(root, &params, &options, stale.analyzer(), &cancellation)
                .unwrap();
        let super::DiffMetadata {
            file_changes: changes,
            ..
        } = diff_metadata(&repo, Snapshot::Commit(base), Snapshot::Worktree).unwrap();
        for (old, new) in [("Foo.ts", "foo.ts"), ("Src/a.ts", "src/a.ts")] {
            assert!(
                changes
                    .iter()
                    .any(|change| change.old_path.as_deref() == Some(old)
                        && change.path.as_deref() == Some(new)),
                "{changes:?}"
            );
        }
        assert!(matches!(
            stale_fence.finish(&changes, &[], stale.analyzer(), &cancellation),
            Err(WorktreeDiffError::SourceMismatch(_))
        ));
        let fresh = workspace(root);
        let fence =
            WorktreeSourceFence::capture(root, &params, &options, fresh.analyzer(), &cancellation)
                .unwrap();
        let mut entries = ExactWorktreeEntries::default();
        for (path, expected) in [
            ("Foo.ts", false),
            ("foo.ts", true),
            ("Src/a.ts", false),
            ("src/a.ts", true),
        ] {
            assert_eq!(
                entries.contains(&fence.root, Path::new(path)),
                Some(expected),
                "{path}"
            );
        }
        assert_eq!(
            entries.parents.len(),
            2,
            "shared parent directories are cached"
        );
        if fs::metadata(root.join("FOO.TS")).is_ok() {
            assert!(fence.root.metadata(Path::new("Foo.ts")).is_ok());
            assert!(fence.root.metadata(Path::new("Src/a.ts")).is_ok());
        }
        fence
            .finish(&changes, &[], fresh.analyzer(), &cancellation)
            .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn source_fence_keeps_a_real_case_variant_name() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = test_repo::init_repo(root);
        repo.config()
            .unwrap()
            .set_bool("core.ignorecase", true)
            .unwrap();
        fs::write(root.join("a.ts"), "export const value = 1;\n").unwrap();
        let base = test_repo::commit_all(&repo, "base");
        let workspace = workspace(root);
        if fs::metadata(root.join("A.ts")).is_ok() {
            return;
        }
        fs::hard_link(root.join("a.ts"), root.join("A.ts")).unwrap();
        let cancellation = CancellationToken::default();
        let params = DiffEndpointParams {
            base: Some(base.to_string()),
            target: None,
        };
        let fence = WorktreeSourceFence::capture(
            root,
            &params,
            &DiffAnalysisOptions::default(),
            workspace.analyzer(),
            &cancellation,
        )
        .unwrap();
        let membership = brokk_bifrost_core::gitblob::WorkingTreeMembership::new(&repo).unwrap();
        assert!(membership.contains(Path::new("A.ts")).unwrap());
        let file = ProjectFile::new(root, "A.ts");
        assert!(workspace.analyzer().indexed_blob_oid(&file).is_none());
        assert!(matches!(
            fence.observe(
                &membership,
                workspace.analyzer(),
                &file,
                &cancellation,
                &mut ExactWorktreeEntries::default()
            ),
            Ok(SourceObservation::Mismatch)
        ));
        let changes = [FileChange {
            old_path: None,
            path: Some("A.ts".into()),
            status: "added".into(),
            insertions: 1,
            deletions: 0,
            is_binary: false,
            is_test: false,
            is_parseable: true,
        }];
        assert!(
            matches!(fence.finish(&changes, &[], workspace.analyzer(), &cancellation), Err(WorktreeDiffError::SourceMismatch(paths)) if paths == ["A.ts"])
        );
    }
}

#[cfg(all(test, unix))]
mod tests {

    use crate::diff_analysis::AnalyzeDiffParams;

    use crate::diff_analysis::BODY_MOVE_SIMILARITY_THRESHOLD;

    use brokk_bifrost_core::cancellation::CancellationToken;

    use crate::diff_analysis::CommitSymbol;

    use crate::diff_analysis::DiffAnalysisOptions;

    use crate::diff_analysis::DiffAnalysisResult;

    use crate::diff_analysis::DiffEndpointParams;

    use crate::diff_analysis::FileChange;

    use crate::diff_analysis::ImportTarget;

    use brokk_bifrost_core::analyzer::model::Language;
    use brokk_bifrost_core::analyzer::project::Project;

    use crate::diff_analysis::PreparedDiff;

    use crate::diff_analysis::RevisionImage;

    use brokk_bifrost_analysis::analyzer::workspace::SharedAnalyzerCache;
    use brokk_bifrost_analysis::revision_input::image::RevisionImageProject;

    use crate::diff_analysis::Snapshot;

    use crate::diff_analysis::SymbolKey;

    use crate::diff_analysis::SymbolSnapshot;

    use crate::diff_analysis::WORKTREE_ENDPOINT;

    use crate::diff_analysis::analyze_diff;

    use crate::diff_analysis::analyze_diff_at_root;

    use crate::diff_analysis::analyze_prepared_diff;

    use crate::diff_analysis::analyze_prepared_diff_with_endpoints;

    use crate::diff_analysis::analyze_prepared_diff_with_target_image;

    use crate::diff_analysis::analyze_prepared_symbol_changes;

    use crate::diff_analysis::body_similarity;

    use crate::diff_analysis::body_token_signature_for_bytes;

    use crate::diff_analysis::build_analyzer;

    use crate::diff_analysis::diff_local_idf;

    use crate::diff_analysis::pair_endpoints;

    use crate::diff_analysis::resolve_import_target;

    use crate::diff_analysis::within_fuzzy_weight_ratio;

    use crate::diff_analysis::worktree_files;

    use brokk_bifrost_analysis::revision_input::image::EphemeralOdbDir;

    use brokk_bifrost_core::gitblob::test_repo;

    use brokk_bifrost_analysis::test_support::cache_row_count;
    use brokk_bifrost_test_macros::hardwon;
    use git2::{Oid, Repository};
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    fn analyze_sentinel_and_explicit_target(
        root: &Path,
    ) -> (DiffAnalysisResult, DiffAnalysisResult) {
        let sentinel = analyze_diff_at_root(
            root,
            AnalyzeDiffParams {
                call_edges: crate::diff_analysis::DiffCallEdges::ChangedFiles,
                base: Some("HEAD~1".to_string()),
                target: None,
                include_tests: true,
            },
            &DiffAnalysisOptions::default(),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .expect("sentinel analyze_diff failed");
        let explicit = analyze_diff_at_root(
            root,
            AnalyzeDiffParams {
                call_edges: crate::diff_analysis::DiffCallEdges::ChangedFiles,
                base: Some("HEAD~1".to_string()),
                target: Some("HEAD".to_string()),
                include_tests: true,
            },
            &DiffAnalysisOptions::default(),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .expect("explicit-target analyze_diff failed");
        (sentinel, explicit)
    }

    #[test]
    fn worktree_diff_admits_an_untracked_nested_repository() {
        use super::{AnalyzerConfig, FilesystemProject, WorkspaceAnalyzer};
        use std::sync::Arc;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let repo = test_repo::init_repo(root);
        fs::write(root.join("a.ts"), "export const a = 1;\n").unwrap();
        let base = test_repo::commit_all(&repo, "base");
        for name in ["vendor", "vendor.ts"] {
            fs::create_dir(root.join(name)).unwrap();
            let _nested = test_repo::init_repo(&root.join(name));
            fs::write(root.join(name).join("lib.ts"), "export const lib = 1;\n").unwrap();
        }
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(FilesystemProject::new(root).unwrap()),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let mut options = git2::StatusOptions::new();
        options
            .include_untracked(true)
            .recurse_untracked_dirs(true)
            .no_refresh(true);
        let statuses =
            brokk_bifrost_core::gitblob::worktree_statuses(&repo, Some(&mut options)).unwrap();
        let names = statuses
            .iter()
            .map(|entry| entry.path_bytes().to_vec())
            .collect::<Vec<_>>();
        assert!(names.iter().any(|path| path == b"vendor/"), "{names:?}");
        assert!(names.iter().any(|path| path == b"vendor.ts/"), "{names:?}");
        drop(statuses);
        let cancellation = CancellationToken::default();
        let fence = super::WorktreeSourceFence::capture(
            root,
            &DiffEndpointParams {
                base: Some(base.to_string()),
                target: None,
            },
            &DiffAnalysisOptions::default(),
            workspace.analyzer(),
            &cancellation,
        )
        .unwrap();
        let vendor = brokk_bifrost_core::analyzer::model::ProjectFile::new(root, "vendor");
        let vendor_ts = brokk_bifrost_core::analyzer::model::ProjectFile::new(root, "vendor.ts");
        assert!(matches!(
            fence.before.get(&vendor),
            Some(super::SourceObservation::Excluded)
        ));
        assert!(matches!(
            fence.before.get(&vendor_ts),
            Some(super::SourceObservation::Absent)
        ));
        let metadata =
            super::diff_metadata(&repo, Snapshot::Commit(base), Snapshot::Worktree).unwrap();
        assert!(metadata.file_changes.is_empty(), "{metadata:?}");
        assert!(metadata.worktree_overlay.is_none());
        assert_eq!(
            metadata
                .worktree_directory_paths
                .iter()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["vendor", "vendor.ts"])
        );
        assert_eq!(
            super::representable_worktree_path(b"vendor.ts/"),
            Some("vendor.ts")
        );
        assert_eq!(super::representable_worktree_path(b"a//"), None);
        fence
            .finish(
                &metadata.file_changes,
                &metadata.worktree_directory_paths,
                workspace.analyzer(),
                &cancellation,
            )
            .unwrap();

        fs::remove_dir_all(root.join("vendor.ts")).unwrap();
        fs::write(root.join("vendor.ts"), "export const v = 1;\n").unwrap();
        let stale = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(FilesystemProject::new(root).unwrap()),
            AnalyzerConfig::default(),
        )
        .unwrap();
        assert!(stale.analyzer().indexed_blob_oid(&vendor_ts).is_some());
        fs::remove_file(root.join("vendor.ts")).unwrap();
        test_repo::init_repo(&root.join("vendor.ts"));
        fs::write(root.join("vendor.ts/lib.ts"), "export const lib = 1;\n").unwrap();
        let fence = super::WorktreeSourceFence::capture(
            root,
            &DiffEndpointParams {
                base: Some(base.to_string()),
                target: None,
            },
            &DiffAnalysisOptions::default(),
            stale.analyzer(),
            &cancellation,
        )
        .unwrap();
        let metadata =
            super::diff_metadata(&repo, Snapshot::Commit(base), Snapshot::Worktree).unwrap();
        assert!(metadata.file_changes.is_empty(), "{metadata:?}");
        assert!(matches!(
            fence.finish(
                &metadata.file_changes,
                &metadata.worktree_directory_paths,
                stale.analyzer(),
                &cancellation,
            ),
            Err(super::WorktreeDiffError::SourceMismatch(paths)) if paths == ["vendor.ts"]
        ));
    }

    #[cfg(unix)]
    #[test]
    fn source_fence_refuses_unrepresentable_name_restored_to_base() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(dir.path().join("file.ts"), "export const value = 1;\n").unwrap();
        fs::write(dir.path().join("a\\x.ts"), "export const bad = 1;\n").unwrap();
        let base = test_repo::commit_all(&repo, "base");
        fs::write(dir.path().join("a\\x.ts"), "export const bad = 2;\n").unwrap();
        test_repo::commit_all(&repo, "head");
        fs::write(dir.path().join("a\\x.ts"), "export const bad = 1;\n").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("a\\x.ts")).unwrap();
        index.write().unwrap();
        let workspace = build_analyzer(
            dir.path(),
            &[PathBuf::from("file.ts")],
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let super::DiffMetadata {
            file_changes: changes,
            ..
        } = super::diff_metadata(&repo, Snapshot::Commit(base), Snapshot::Worktree).unwrap();
        assert!(changes.is_empty(), "{changes:?}");
        let result = super::WorktreeSourceFence::capture(
            dir.path(),
            &DiffEndpointParams {
                base: Some(base.to_string()),
                target: None,
            },
            &DiffAnalysisOptions::default(),
            workspace.analyzer(),
            &CancellationToken::default(),
        );
        assert!(
            matches!(result, Err(super::WorktreeDiffError::UnrepresentablePath(paths)) if paths == [r#"b"a\\x.ts""#])
        );
    }

    #[cfg(unix)]
    #[test]
    fn worktree_diff_rejects_unrepresentable_old_rename_path() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(dir.path().join("old\\name.ts"), "export const value = 1;\n").unwrap();
        let base = test_repo::commit_all(&repo, "base");
        fs::rename(dir.path().join("old\\name.ts"), dir.path().join("new.ts")).unwrap();
        let mut index = repo.index().unwrap();
        index.remove_path(Path::new("old\\name.ts")).unwrap();
        index.add_path(Path::new("new.ts")).unwrap();
        index.write().unwrap();
        let tree = repo.find_commit(base).unwrap().tree().unwrap();
        let mut diff =
            brokk_bifrost_core::gitblob::diff_tree_to_workdir_with_index(&repo, Some(&tree), None)
                .unwrap();
        diff.find_similar(None).unwrap();
        assert!(
            diff.deltas()
                .any(|delta| delta.status() == git2::Delta::Renamed
                    && delta.old_file().path_bytes() == Some(b"old\\name.ts"))
        );
        let error =
            super::diff_metadata(&repo, Snapshot::Commit(base), Snapshot::Worktree).unwrap_err();
        assert!(
            matches!(error, super::WorktreeDiffError::UnrepresentablePath(paths) if paths == [r#"b"old\\name.ts""#])
        );
    }

    #[test]
    fn source_fence_reports_an_ancestor_changed_to_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::create_dir(dir.path().join("nested")).unwrap();
        fs::write(
            dir.path().join("nested/file.js"),
            "export const value = 1;\n",
        )
        .unwrap();
        let base = test_repo::commit_all(&repo, "base");
        let workspace = build_analyzer(
            dir.path(),
            &[PathBuf::from("nested/file.js")],
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let fence = super::WorktreeSourceFence::capture(
            dir.path(),
            &DiffEndpointParams {
                base: Some(base.to_string()),
                target: None,
            },
            &DiffAnalysisOptions::default(),
            workspace.analyzer(),
            &CancellationToken::default(),
        )
        .unwrap();
        fs::remove_file(dir.path().join("nested/file.js")).unwrap();
        fs::remove_dir(dir.path().join("nested")).unwrap();
        fs::write(dir.path().join("nested"), "replacement").unwrap();
        let super::DiffMetadata {
            file_changes: changes,
            ..
        } = super::diff_metadata(&repo, Snapshot::Commit(base), Snapshot::Worktree).unwrap();
        assert!(
            matches!(fence.finish(&changes, &[], workspace.analyzer(), &CancellationToken::default()), Err(super::WorktreeDiffError::SourceMismatch(paths)) if paths == ["nested/file.js"])
        );
    }

    #[test]
    fn source_fence_sees_index_removal_after_capture() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(dir.path().join("file.js"), "export const value = 1;\n").unwrap();
        let base = test_repo::commit_all(&repo, "base");
        fs::write(dir.path().join("file.js"), "export const value = 2;\n").unwrap();
        test_repo::commit_all(&repo, "second");
        let workspace = build_analyzer(
            dir.path(),
            &[PathBuf::from("file.js")],
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let fence = super::WorktreeSourceFence::capture(
            dir.path(),
            &DiffEndpointParams {
                base: Some(base.to_string()),
                target: None,
            },
            &DiffAnalysisOptions::default(),
            workspace.analyzer(),
            &CancellationToken::default(),
        )
        .unwrap();
        fs::write(dir.path().join(".gitignore"), "file.js\n").unwrap();
        let mut index = repo.index().unwrap();
        index.remove_path(Path::new("file.js")).unwrap();
        index.write().unwrap();
        let super::DiffMetadata {
            file_changes: changes,
            ..
        } = super::diff_metadata(&repo, Snapshot::Commit(base), Snapshot::Worktree).unwrap();
        assert!(
            matches!(fence.finish(&changes, &[], workspace.analyzer(), &CancellationToken::default()), Err(super::WorktreeDiffError::SourceMismatch(paths)) if paths == ["file.js"])
        );
    }

    #[cfg(unix)]
    #[test]
    fn source_fence_refuses_a_replaced_worktree_root() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("worktree");
        fs::create_dir(&root).unwrap();
        let repo = test_repo::init_repo(&root);
        fs::write(root.join("file.js"), "export const value = 1;\n").unwrap();
        let base = test_repo::commit_all(&repo, "base");
        fs::write(root.join("file.js"), "export const value = 2;\n").unwrap();
        test_repo::commit_all(&repo, "second");
        let workspace = build_analyzer(
            &root,
            &[PathBuf::from("file.js")],
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let cancellation = CancellationToken::default();
        let fence = super::WorktreeSourceFence::capture(
            &root,
            &DiffEndpointParams {
                base: Some(base.to_string()),
                target: None,
            },
            &DiffAnalysisOptions::default(),
            workspace.analyzer(),
            &cancellation,
        )
        .unwrap();
        let super::DiffMetadata {
            file_changes: changes,
            ..
        } = super::diff_metadata(&repo, Snapshot::Commit(base), Snapshot::Worktree).unwrap();
        assert!(
            changes
                .iter()
                .any(|change| change.path.as_deref() == Some("file.js"))
        );
        fence
            .finish(&changes, &[], workspace.analyzer(), &cancellation)
            .unwrap();

        fs::rename(&root, parent.path().join("original")).unwrap();
        fs::create_dir(&root).unwrap();
        let replacement = test_repo::init_repo(&root);
        fs::write(root.join("file.js"), "export const value = 1;\n").unwrap();
        let replacement_base = test_repo::commit_all(&replacement, "base");
        fs::write(root.join("file.js"), "export const value = 2;\n").unwrap();
        test_repo::commit_all(&replacement, "second");
        let super::DiffMetadata {
            file_changes: replacement_changes,
            ..
        } = super::diff_metadata(
            &replacement,
            Snapshot::Commit(replacement_base),
            Snapshot::Worktree,
        )
        .unwrap();
        assert!(
            replacement_changes
                .iter()
                .any(|change| change.path.as_deref() == Some("file.js"))
        );
        let membership =
            brokk_bifrost_core::gitblob::WorkingTreeMembership::new(&replacement).unwrap();
        let file = brokk_bifrost_core::analyzer::model::ProjectFile::new(&root, "file.js");
        assert!(matches!(
            fence.before.get(&file),
            Some(super::SourceObservation::Matches)
        ));
        assert!(matches!(
            fence.observe(
                &membership,
                workspace.analyzer(),
                &file,
                &cancellation,
                &mut super::ExactWorktreeEntries::default()
            ),
            Ok(super::SourceObservation::Matches)
        ));
        assert!(
            matches!(fence.finish(&replacement_changes, &[], workspace.analyzer(), &cancellation), Err(super::WorktreeDiffError::Other(message)) if message.contains("was replaced"))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[brokk_bifrost_test_macros::hardwon("#15494: a source alias must not open a live store inode")]
    fn source_fence_refuses_live_store_hardlink() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(dir.path().join("file.js"), "export const value = 1;\n").unwrap();
        let base = test_repo::commit_all(&repo, "base");
        let workspace = build_analyzer(
            dir.path(),
            &[PathBuf::from("file.js")],
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let store = dir.path().join("live.sqlite");
        let connection = brokk_bifrost_core::cache_db::open_owned_sqlite(
            &store,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_CREATE,
        )
        .unwrap();
        connection
            .execute_batch("CREATE TABLE item(value); BEGIN IMMEDIATE; INSERT INTO item VALUES (1)")
            .unwrap();
        fs::remove_file(dir.path().join("file.js")).unwrap();
        fs::hard_link(&store, dir.path().join("file.js")).unwrap();
        let result = super::WorktreeSourceFence::capture(
            dir.path(),
            &DiffEndpointParams {
                base: Some(base.to_string()),
                target: None,
            },
            &DiffAnalysisOptions::default(),
            workspace.analyzer(),
            &CancellationToken::default(),
        );
        assert!(
            matches!(result, Err(super::WorktreeDiffError::SourceMismatch(paths)) if paths == ["file.js"])
        );
        connection.execute_batch("ROLLBACK").unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22432: worktree source hashing observes cancellation between chunks"
    )]
    fn source_fence_cancels_during_hashing() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(
            dir.path().join("file.js"),
            format!("// {}\n", "a".repeat(100_000)),
        )
        .unwrap();
        let base = test_repo::commit_all(&repo, "base");
        let workspace = build_analyzer(
            dir.path(),
            &[PathBuf::from("file.js")],
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        fs::write(
            dir.path().join("file.js"),
            format!("// {}\n", "b".repeat(100_000)),
        )
        .unwrap();
        let token = CancellationToken::cancel_after_checks_for_test(2);
        let result = super::WorktreeSourceFence::capture(
            dir.path(),
            &DiffEndpointParams {
                base: Some(base.to_string()),
                target: None,
            },
            &DiffAnalysisOptions::default(),
            workspace.analyzer(),
            &token,
        );
        assert!(matches!(result, Err(super::WorktreeDiffError::Cancelled)));
        assert!(token.cancel_after_checks_tripped_for_test());
    }

    #[test]
    fn source_fence_accepts_explicit_base_with_unborn_head() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(dir.path().join("file.js"), "export const value = 1;\n").unwrap();
        let base = test_repo::commit_all(&repo, "base");
        let workspace = build_analyzer(
            dir.path(),
            &[PathBuf::from("file.js")],
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        repo.set_head("refs/heads/unborn").unwrap();
        let fence = super::WorktreeSourceFence::capture(
            dir.path(),
            &DiffEndpointParams {
                base: Some(base.to_string()),
                target: None,
            },
            &DiffAnalysisOptions::default(),
            workspace.analyzer(),
            &CancellationToken::default(),
        );
        assert!(fence.is_ok(), "{:?}", fence.err());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10594: the omitted-call diff path dropped an unreadable changed file without reporting incompleteness"
    )]
    fn omit_diff_reports_refused_changed_source() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(
            dir.path().join("a.js"),
            "export function value() { return 1; }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "base");
        fs::write(
            dir.path().join("a.js"),
            "export function value() { return 2; }\n\0",
        )
        .unwrap();
        test_repo::commit_all(&repo, "target");
        let result = analyze_diff_at_root(
            dir.path(),
            AnalyzeDiffParams {
                base: Some("HEAD~1".into()),
                target: Some("HEAD".into()),
                include_tests: true,
                call_edges: crate::diff_analysis::DiffCallEdges::Omit,
            },
            &DiffAnalysisOptions::default(),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert!(
            result.incomplete.iter().any(|entry| entry.reason
                == crate::result_incomplete::ToolResultIncompleteReason::StructureUnavailable
                && entry
                    .detail
                    .as_deref()
                    .is_some_and(|detail| detail.contains("a.js"))),
            "{result:#?}"
        );
    }

    #[test]
    fn omit_declaration_snapshots_match_full_analyzers_and_json() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        let files = [
            (
                "Cargo.toml",
                "[package]\nname = \"sample\"\nversion = \"0.1.0\"\n[lib]\npath = \"custom/lib.rs\"\n",
            ),
            (
                "custom/lib.rs",
                "#[path = \"extra.rs\"] mod extra;\npub fn root() -> u32 { 1 }\n#[cfg(test)] mod tests { #[test] fn check() { assert_eq!(1, 1); } }\n",
            ),
            (
                "custom/extra.rs",
                "macro_rules! item { () => { pub fn generated() -> u32 { 2 } }; }\nitem!();\n",
            ),
            (
                "normal/Cargo.toml",
                "[package]\nname = \"normal\"\nversion = \"0.1.0\"\n",
            ),
            (
                "normal/src/lib.rs",
                "pub fn conventional_root() -> u32 { 1 }\n",
            ),
            ("src/detached.rs", "pub fn detached() -> u32 { 1 }\n"),
            ("go.mod", "module example.com/sample\n\ngo 1.23\n"),
            (
                "pkg/foo.go",
                "package pkg\nimport \"fmt\"\nfunc Foo() string { return fmt.Sprint(1) }\n",
            ),
            (
                "pkg/foo_test.go",
                "package pkg\nimport \"testing\"\nfunc TestFoo(t *testing.T) {}\n",
            ),
            (
                "src/test/java/A.java",
                "package example; public class A { public int value() { return 1; } public int value(int x) { return x; } }\n",
            ),
            (
                "src/test/kotlin/B.kt",
                "package example\nclass B { fun value(): Int = 1 }\n",
            ),
            (
                "src/test/scala/C.scala",
                "package example\nclass C { def value: Int = 1 }\n",
            ),
            ("src/a.js", "export function alpha() { return 1; }\n"),
            ("src/script.js", "function scriptValue() { return 1; }\n"),
            (
                "src/a.ts",
                "export function typed(): number { return 1; }\n",
            ),
            (
                "src/script.ts",
                "function scriptTyped(): number { return 1; }\n",
            ),
            (
                "src/a.php",
                "<?php namespace Example; function value() { return 1; }\n",
            ),
            (
                "src/a.rb",
                "module Example\n  def self.value\n    1\n  end\nend\n",
            ),
            ("src/a.py", "def fallback():\n    return 1\n"),
        ];
        for (path, source) in files {
            let absolute = dir.path().join(path);
            fs::create_dir_all(absolute.parent().unwrap()).unwrap();
            fs::write(absolute, source).unwrap();
        }
        test_repo::commit_all(&repo, "base");
        for (path, source) in [
            (
                "custom/lib.rs",
                "#[path = \"extra.rs\"] mod extra;\npub fn root(value: u32) -> u32 { value + 1 }\n#[cfg(test)] mod tests { #[test] fn check() { assert_eq!(1, 1); } }\n",
            ),
            (
                "custom/extra.rs",
                "macro_rules! item { () => { pub fn generated() -> u32 { 3 } }; }\nitem!();\n",
            ),
            (
                "normal/src/lib.rs",
                "pub fn conventional_root() -> u32 { 2 }\n",
            ),
            ("src/detached.rs", "pub fn detached() -> u32 { 2 }\n"),
            (
                "pkg/foo.go",
                "package pkg\nimport \"strings\"\nfunc Foo() string { return strings.Repeat(\"x\", 2) }\n",
            ),
            (
                "src/test/java/A.java",
                "package example; public class A { public int value() { return 2; } public int value(int x) { return x; } }\n",
            ),
            (
                "src/test/kotlin/B.kt",
                "package example\nclass B { fun value(): Int = 2 }\n",
            ),
            (
                "src/test/scala/C.scala",
                "package example\nclass C { def value: Int = 2 }\n",
            ),
            ("src/a.js", "export function alpha() { return 2; }\n"),
            ("src/script.js", "function scriptValue() { return 2; }\n"),
            (
                "src/a.ts",
                "export function typed(): number { return 2; }\n",
            ),
            (
                "src/script.ts",
                "function scriptTyped(): number { return 2; }\n",
            ),
            (
                "src/a.php",
                "<?php namespace Example; function value() { return 2; }\n",
            ),
            (
                "src/a.rb",
                "module Example\n  def self.value\n    2\n  end\nend\n",
            ),
            ("src/a.py", "def fallback():\n    return 2\n"),
        ] {
            fs::write(dir.path().join(path), source).unwrap();
        }
        fs::rename(
            dir.path().join("pkg/foo_test.go"),
            dir.path().join("pkg/check_test.go"),
        )
        .unwrap();
        test_repo::commit_all(&repo, "target");

        let params = AnalyzeDiffParams {
            base: Some("HEAD~1".into()),
            target: Some("HEAD".into()),
            include_tests: true,
            call_edges: crate::diff_analysis::DiffCallEdges::Omit,
        };
        let prepared = PreparedDiff::at_root(
            dir.path(),
            DiffEndpointParams::from(&params),
            &DiffAnalysisOptions::default(),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let full = analyze_prepared_symbol_changes(&prepared, true).unwrap();
        // The cached fallback analyzer claims this same temporary image root.
        // Capture the full analyzer's rows before that second lease drops.
        let mut expected_before =
            crate::diff_analysis::symbol_snapshot_map(full.context.base_analyzer.analyzer(), true);
        let mut expected_after = crate::diff_analysis::symbol_snapshot_map(
            full.context.target_analyzer.analyzer(),
            true,
        );
        let expected_before_production =
            crate::diff_analysis::symbol_snapshot_map(full.context.base_analyzer.analyzer(), false);
        let expected_after_production = crate::diff_analysis::symbol_snapshot_map(
            full.context.target_analyzer.analyzer(),
            false,
        );
        let (old_analyzer, new_analyzer) = full.endpoint_analyzers();
        let old_imports = crate::diff_analysis::import_changes(
            old_analyzer,
            new_analyzer,
            &full.context.changed_paths,
        );
        let before = crate::diff_analysis::omit_endpoint(
            &full.context._base_image,
            true,
            &prepared.cancellation,
            &prepared.retention_budget,
        )
        .unwrap();
        let after = crate::diff_analysis::omit_endpoint(
            &full.context._target_image,
            true,
            &prepared.cancellation,
            &prepared.retention_budget,
        )
        .unwrap();
        let represented_languages: BTreeSet<_> = before
            .symbols
            .values()
            .map(|snapshot| snapshot.symbol.language.as_str())
            .collect();
        for language in [
            "rust",
            "go",
            "java",
            "kotlin",
            "scala",
            "javascript",
            "typescript",
            "php",
            "ruby",
            "python",
        ] {
            assert!(
                represented_languages.contains(language),
                "fixture did not exercise {language} declarations"
            );
        }
        // Light languages may conservatively report unknown test status. Rust
        // uses the full analyzer and must agree exactly.
        for (parsed, full) in [
            (&before.symbols, &mut expected_before),
            (&after.symbols, &mut expected_after),
        ] {
            for (key, snapshot) in full.iter_mut() {
                let local = parsed[key].symbol.is_test;
                if snapshot.symbol.language == "rust" {
                    assert_eq!(local, snapshot.symbol.is_test);
                } else {
                    assert!(local.is_none() || local == snapshot.symbol.is_test);
                    snapshot.symbol.is_test = local;
                }
            }
        }
        assert_eq!(before.symbols, expected_before, "base declarations differ",);
        assert_eq!(after.symbols, expected_after, "target declarations differ",);
        assert_eq!(
            crate::diff_analysis::omit_endpoint(
                &full.context._base_image,
                false,
                &prepared.cancellation,
                &prepared.retention_budget,
            )
            .unwrap()
            .symbols,
            expected_before_production,
            "base production declarations differ",
        );
        assert_eq!(
            crate::diff_analysis::omit_endpoint(
                &full.context._target_image,
                false,
                &prepared.cancellation,
                &prepared.retention_budget,
            )
            .unwrap()
            .symbols,
            expected_after_production,
            "target production declarations differ",
        );
        let mut incomplete = before.incomplete.clone();
        for entry in &after.incomplete {
            if !incomplete.contains(entry) {
                incomplete.push(entry.clone());
            }
        }
        assert!(
            !incomplete.is_empty(),
            "fixture must exercise fallback incompleteness"
        );
        let mut full_result = crate::diff_analysis::DiffAnalysisResult {
            incomplete,
            call_analysis: crate::diff_analysis::DiffCallAnalysis::omitted(),
            endpoints: crate::diff_analysis::DiffEndpoints {
                base: prepared.base.label(),
                target: prepared.target.label(),
            },
            file_changes: prepared.file_changes.clone(),
            patch_symbols: full.into_symbol_changes().into_patch_symbols(),
            dependency_symbols: Vec::new(),
            import_changes: old_imports,
            unattributed_call_edge_changes: Vec::new(),
            large_callsite_symbols: Vec::new(),
        };
        assert!(
            !full_result.import_changes.is_empty(),
            "import delta missing"
        );
        assert!(
            !full_result.patch_symbols.signature_changes.is_empty(),
            "signature change missing"
        );
        assert!(!full_result.patch_symbols.moved.is_empty(), "move missing");
        let light_result = analyze_diff_at_root(
            dir.path(),
            params,
            &DiffAnalysisOptions::default(),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let expected = serde_json::to_value(&mut full_result).unwrap();
        assert_eq!(serde_json::to_value(light_result).unwrap(), expected);
    }

    #[test]
    fn omit_declaration_diff_does_not_open_shared_analyzer_cache() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(
            dir.path().join("A.java"),
            "class A { int answer() { return 1; } }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "base");
        fs::write(
            dir.path().join("A.java"),
            "class A { int answer() { return 2; } }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "target");
        let _blocked_cache =
            brokk_bifrost_analysis::test_support::block_shared_analyzer_cache(dir.path());

        let result = analyze_diff_at_root(
            dir.path(),
            AnalyzeDiffParams {
                base: Some("HEAD~1".into()),
                target: Some("HEAD".into()),
                include_tests: false,
                call_edges: crate::diff_analysis::DiffCallEdges::Omit,
            },
            &DiffAnalysisOptions::default(),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert!(
            result
                .patch_symbols
                .edited
                .iter()
                .any(|pair| pair.after.name == "answer")
        );
    }

    #[test]
    #[hardwon("#21034: Rust omit diffs must not block on the shared cache build lock")]
    fn omit_rust_diff_avoids_shared_cache_and_held_build_lock() {
        fn fixture() -> tempfile::TempDir {
            let dir = tempfile::tempdir().unwrap();
            let repo = test_repo::init_repo(dir.path());
            fs::create_dir_all(dir.path().join("src")).unwrap();
            fs::write(dir.path().join(".gitignore"), ".bifrost/\n").unwrap();
            fs::write(
                dir.path().join("Cargo.toml"),
                "[package]\nname = \"mount_test\"\nversion = \"0.1.0\"\n",
            )
            .unwrap();
            fs::write(
                dir.path().join("src/lib.rs"),
                "#[path = \"odd.rs\"] mod actual;\n",
            )
            .unwrap();
            fs::write(
                dir.path().join("src/odd.rs"),
                "pub fn example() -> i32 { 1 }\n",
            )
            .unwrap();
            test_repo::commit_all(&repo, "base");
            fs::write(
                dir.path().join("src/lib.rs"),
                "#[path = \"odd.rs\"] mod actual;\n// target\n",
            )
            .unwrap();
            fs::write(
                dir.path().join("src/odd.rs"),
                "pub fn example() -> i32 { 2 }\n",
            )
            .unwrap();
            test_repo::commit_all(&repo, "target");
            fs::write(
                dir.path().join("src/lib.rs"),
                "#[path = \"odd.rs\"] mod actual;\n// worktree\n",
            )
            .unwrap();
            fs::write(
                dir.path().join("src/odd.rs"),
                "pub fn example() -> i32 { 3 }\n",
            )
            .unwrap();
            dir
        }
        fn run(root: &Path) -> Vec<serde_json::Value> {
            [("HEAD~1", Some("HEAD")), ("HEAD", None)]
                .into_iter()
                .map(|(base, target)| {
                    let result = analyze_diff_at_root(
                        root,
                        AnalyzeDiffParams {
                            base: Some(base.into()),
                            target: target.map(str::to_owned),
                            include_tests: true,
                            call_edges: crate::diff_analysis::DiffCallEdges::Omit,
                        },
                        &DiffAnalysisOptions::default(),
                        &CancellationToken::default(),
                        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
                    )
                    .unwrap();
                    assert!(
                        result
                            .patch_symbols
                            .edited
                            .iter()
                            .any(|pair| pair.after.fqn == "mount_test.actual.example"),
                        "{result:?}"
                    );
                    serde_json::to_value(result).unwrap()
                })
                .collect()
        }
        let dir = fixture();
        let expected = run(dir.path());
        assert!(!dir.path().join(".bifrost").exists());
        let db = brokk_bifrost_store::analyzer::store::analyzer_db_path(dir.path());
        fs::create_dir_all(db.parent().unwrap()).unwrap();
        let lock = brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock::acquire(
            &db,
            "held by background build",
        )
        .unwrap();
        let root = dir.path().to_path_buf();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || tx.send(run(&root)));
        let observed = rx.recv_timeout(std::time::Duration::from_secs(120));
        drop(lock);
        worker
            .join()
            .expect("diff thread panicked")
            .expect("test receives diff");
        assert_eq!(
            observed.expect("omit diff blocked on the workspace build lock"),
            expected
        );
        for (index, (base, target)) in [("HEAD~1", Some("HEAD")), ("HEAD", None)]
            .into_iter()
            .enumerate()
        {
            let cancellation = CancellationToken::default();
            let retention = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
            let prepared = PreparedDiff::at_root(
                dir.path(),
                DiffEndpointParams {
                    base: Some(base.into()),
                    target: target.map(str::to_owned),
                },
                &DiffAnalysisOptions::default(),
                &cancellation,
                &retention,
            )
            .unwrap();
            let full = analyze_prepared_symbol_changes(&prepared, true).unwrap();
            let mut incomplete = Vec::new();
            for entry in full.incomplete() {
                if !incomplete.contains(entry) {
                    incomplete.push(entry.clone());
                }
            }
            let (old, new) = full.endpoint_analyzers();
            let import_changes =
                crate::diff_analysis::import_changes(old, new, &full.context.changed_paths);
            let full_result = crate::diff_analysis::DiffAnalysisResult {
                incomplete,
                call_analysis: crate::diff_analysis::DiffCallAnalysis::omitted(),
                endpoints: crate::diff_analysis::DiffEndpoints {
                    base: prepared.base.label(),
                    target: prepared.target.label(),
                },
                file_changes: prepared.file_changes.clone(),
                patch_symbols: full.into_symbol_changes().into_patch_symbols(),
                dependency_symbols: Vec::new(),
                import_changes,
                unattributed_call_edge_changes: Vec::new(),
                large_callsite_symbols: Vec::new(),
            };
            assert_eq!(serde_json::to_value(full_result).unwrap(), expected[index]);
        }
        let blocked = fixture();
        let _blocked_cache =
            brokk_bifrost_analysis::test_support::block_shared_analyzer_cache(blocked.path());
        let blocked_results = run(blocked.path());
        assert_eq!(blocked_results.len(), 2);
    }

    #[test]
    fn omit_python_diff_uses_ephemeral_fallback_without_shared_cache() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(dir.path().join("a.py"), "def answer():\n    return 1\n").unwrap();
        test_repo::commit_all(&repo, "base");
        fs::write(dir.path().join("a.py"), "def answer():\n    return 2\n").unwrap();
        test_repo::commit_all(&repo, "target");
        let params = AnalyzeDiffParams {
            base: Some("HEAD~1".into()),
            target: Some("HEAD".into()),
            include_tests: true,
            call_edges: crate::diff_analysis::DiffCallEdges::Omit,
        };
        let run = || {
            analyze_diff_at_root(
                dir.path(),
                params.clone(),
                &DiffAnalysisOptions::default(),
                &CancellationToken::default(),
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap()
        };
        let result = run();
        assert!(
            result
                .patch_symbols
                .edited
                .iter()
                .any(|pair| pair.after.name == "answer")
        );
        assert!(!dir.path().join(".bifrost").exists());
        let _blocked_cache =
            brokk_bifrost_analysis::test_support::block_shared_analyzer_cache(dir.path());
        let blocked = run();
        assert!(
            blocked
                .patch_symbols
                .edited
                .iter()
                .any(|pair| pair.after.name == "answer")
        );
        assert_eq!(
            serde_json::to_value(blocked).unwrap(),
            serde_json::to_value(result).unwrap()
        );
    }

    #[test]
    fn omit_diff_reports_endpoint_phases_and_stops_when_cancelled() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(dir.path().join("a.rs"), "pub fn answer() -> u32 { 1 }\n").unwrap();
        test_repo::commit_all(&repo, "base");
        fs::write(dir.path().join("a.rs"), "pub fn answer() -> u32 { 2 }\n").unwrap();
        test_repo::commit_all(&repo, "target");
        let phases = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let observed = std::sync::Arc::clone(&phases);
        let cancellation = CancellationToken::default().with_phase_sink(move |phase| {
            observed.lock().unwrap().push(phase.to_string());
        });
        let prepared = PreparedDiff::at_root_without_cache(
            dir.path(),
            DiffEndpointParams {
                base: Some("HEAD~1".into()),
                target: Some("HEAD".into()),
            },
            &DiffAnalysisOptions::default(),
            &cancellation,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        crate::diff_analysis::analyze_prepared_omit(&prepared, true).unwrap();
        let phases = phases.lock().unwrap();
        assert!(
            phases
                .iter()
                .any(|phase| phase.contains("parsing declarations for the base endpoint"))
        );
        assert!(
            phases
                .iter()
                .any(|phase| phase.contains("parsing declarations for the target endpoint"))
        );
        drop(phases);

        cancellation.cancel();
        let error = crate::diff_analysis::analyze_prepared_omit(&prepared, true)
            .err()
            .expect("a cancelled diff must not return a partial result");
        assert!(error.contains("cancelled"), "{error}");
    }

    fn go_omit_worktree(root: &Path) -> DiffAnalysisResult {
        analyze_diff_at_root(
            root,
            AnalyzeDiffParams {
                base: Some("HEAD".into()),
                target: None,
                include_tests: true,
                call_edges: crate::diff_analysis::DiffCallEdges::Omit,
            },
            &DiffAnalysisOptions::default(),
            &CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    }

    fn assert_go_identity_denied(diff: &DiffAnalysisResult, file_name: &str) {
        assert!(
            diff.incomplete.iter().any(|gap| {
                gap.reason
                    == crate::result_incomplete::ToolResultIncompleteReason::StructureUnavailable
                    && gap.detail.as_deref().is_some_and(|detail| {
                        detail.contains(file_name)
                            && detail.contains("source package identity unavailable")
                    })
            }),
            "{diff:#?}"
        );
        let symbols = &diff.patch_symbols;
        assert!(symbols.introduced.is_empty(), "{diff:#?}");
        assert!(symbols.deleted.is_empty(), "{diff:#?}");
        assert!(symbols.moved.is_empty(), "{diff:#?}");
        assert!(symbols.signature_changes.is_empty(), "{diff:#?}");
        assert!(diff.import_changes.is_empty(), "{diff:#?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17983: an unobservable nearer go.mod let an outer module qualify worktree declarations"
    )]
    fn go_omit_worktree_requires_proven_manifest_absence() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let repo = test_repo::init_repo(root);
        fs::write(root.join("go.mod"), "module example.test/outer\n").unwrap();
        fs::create_dir_all(root.join("pkg/sub")).unwrap();
        fs::create_dir_all(root.join("vendor/foo/pkg")).unwrap();
        fs::write(root.join("vendor/modules.txt"), "# foo v1.0.0\nfoo/pkg\n").unwrap();
        let write_sources = |value| {
            fs::write(
                root.join("pkg/sub/edit.go"),
                format!("package sub\nimport \"fmt\"\nfunc Edited() string {{ return fmt.Sprint({value}) }}\n"),
            )
            .unwrap();
            fs::write(
                root.join("vendor/foo/pkg/api.go"),
                format!("package pkg\nfunc Healthy() int {{ return {value} }}\n"),
            )
            .unwrap();
        };
        write_sources(1);
        test_repo::commit_all(&repo, "outer module with vendored sibling");
        write_sources(2);
        fs::write(
            root.join("pkg/sub/api.go"),
            "package sub\nfunc Added() {}\n",
        )
        .unwrap();
        let check_denied = || {
            let diff = go_omit_worktree(root);
            assert_go_identity_denied(&diff, "api.go");
            assert_go_identity_denied(&diff, "edit.go");
            let [healthy] = diff.patch_symbols.edited.as_slice() else {
                panic!("expected only the vendored edit: {diff:#?}");
            };
            assert_eq!(healthy.before.fqn, "foo/pkg.Healthy");
            assert_eq!(healthy.after.fqn, healthy.before.fqn);
        };
        let manifest = root.join("pkg/go.mod");
        fs::create_dir(&manifest).unwrap();
        check_denied();
        fs::remove_dir(&manifest).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("missing", &manifest).unwrap();
            check_denied();
            fs::remove_file(&manifest).unwrap();
        }

        let absent = go_omit_worktree(root);
        assert!(absent.incomplete.is_empty(), "{absent:#?}");
        assert!(
            absent
                .patch_symbols
                .edited
                .iter()
                .any(|s| s.after.fqn == "example.test/outer/pkg/sub.Edited")
        );
        assert!(
            absent
                .patch_symbols
                .introduced
                .iter()
                .any(|s| s.after.fqn == "example.test/outer/pkg/sub.Added")
        );

        fs::write(manifest, "module example.test/inner\n").unwrap();
        let inner = go_omit_worktree(root);
        assert!(inner.incomplete.is_empty(), "{inner:#?}");
        assert!(
            inner
                .patch_symbols
                .introduced
                .iter()
                .any(|s| s.after.fqn == "example.test/inner/sub.Added")
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17983: denied worktree package identity must withhold both sides of a rename"
    )]
    fn go_omit_denied_rename_withholds_symbols_and_imports() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let repo = test_repo::init_repo(root);
        fs::write(root.join("go.mod"), "module example.test/outer\n").unwrap();
        fs::write(
            root.join("z_windows.go"),
            "package pkg\nimport \"fmt\"\nfunc Moved() { fmt.Println(1) }\n",
        )
        .unwrap();
        // Both platform variants share a symbol key before the rename.
        let write_linux = |value| {
            fs::write(
                root.join("a_linux.go"),
                format!("package pkg\nfunc Moved() {{ println({value}) }}\n"),
            )
            .unwrap();
        };
        write_linux(1);
        test_repo::commit_all(&repo, "before rename");
        write_linux(2);
        fs::create_dir_all(root.join("pkg/go.mod")).unwrap();
        fs::rename(root.join("z_windows.go"), root.join("pkg/z_windows.go")).unwrap();
        let mut index = repo.index().unwrap();
        index.remove_path(Path::new("z_windows.go")).unwrap();
        index.add_path(Path::new("pkg/z_windows.go")).unwrap();
        index.write().unwrap();

        let diff = go_omit_worktree(root);
        assert!(
            diff.file_changes.iter().any(|change| {
                change.status == "renamed"
                    && change.old_path.as_deref() == Some("z_windows.go")
                    && change.path.as_deref() == Some("pkg/z_windows.go")
            }),
            "{diff:#?}"
        );
        assert_go_identity_denied(&diff, "z_windows.go");
        let [linux] = diff.patch_symbols.edited.as_slice() else {
            panic!("expected only the Linux edit: {diff:#?}");
        };
        assert_eq!(linux.before.path, "a_linux.go");
        assert_eq!(linux.after.path, "a_linux.go");
        assert_eq!(linux.before.fqn, "example.test/outer.Moved");
        assert_eq!(linux.after.fqn, linux.before.fqn);
    }

    #[test]
    fn go_omit_worktree_without_module_is_complete() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let repo = test_repo::init_repo(root);
        fs::write(root.join("api.go"), "package pkg\n").unwrap();
        test_repo::commit_all(&repo, "without module");
        fs::write(root.join("api.go"), "package pkg\nfunc Added() {}\n").unwrap();
        let diff = go_omit_worktree(root);
        assert!(diff.incomplete.is_empty(), "{diff:#?}");
        assert!(
            diff.patch_symbols
                .introduced
                .iter()
                .any(|s| s.after.fqn == "pkg.Added")
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14788: omit-mode diffs silently dropped declarations denied by package admission"
    )]
    fn go_omit_endpoint_records_denied_package_identity() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::create_dir(dir.path().join("pkg")).unwrap();
        fs::write(dir.path().join("go.mod"), "module example.com/outer\n").unwrap();
        fs::write(dir.path().join("pkg/go.mod"), [0xff]).unwrap();
        fs::write(
            dir.path().join("pkg/api.go"),
            "package pkg\nfunc Changed() {}\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("root.go"),
            "package root\nfunc Healthy() {}\n",
        )
        .unwrap();
        let commit = test_repo::commit_all(&repo, "Go package admission");
        let paths = vec!["pkg/api.go".to_owned(), "root.go".to_owned()];
        let image =
            RevisionImage::materialize_symbols(&repo, Snapshot::Commit(commit), &paths, &[])
                .unwrap();
        let endpoint = crate::diff_analysis::omit_endpoint(
            &image,
            true,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert!(
            endpoint
                .symbols
                .keys()
                .any(|key| key.fqn == "example.com/outer.Healthy")
        );
        assert!(
            endpoint
                .symbols
                .keys()
                .all(|key| !key.fqn.ends_with(".Changed"))
        );
        assert!(endpoint.incomplete.iter().any(|gap| {
            gap.detail.as_deref().is_some_and(|detail| {
                detail.contains("pkg/api.go")
                    && detail.contains("source package identity unavailable")
            })
        }));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "d8b89d842cf3: Builds a real Git tree with nested regular files and verifies the immutable revision image preserves the complete file set and bytes"
    )]
    fn complete_revision_export_preserves_every_regular_tree_file() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::create_dir_all(dir.path().join("deep/one/two")).unwrap();
        fs::write(dir.path().join("root.ts"), "export const root = 1;\n").unwrap();
        fs::write(
            dir.path().join("deep/one/first.ts"),
            "export const first = 1;\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("deep/one/two/second.ts"),
            "export const second = 2;\n",
        )
        .unwrap();
        let commit = test_repo::commit_all(&repo, "complete tree");

        let image = RevisionImage::materialize(
            &repo,
            Snapshot::Commit(commit),
            None,
            &[],
            None,
            None,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .unwrap();
        let files = image.files().iter().cloned().collect::<BTreeSet<_>>();

        assert_eq!(
            BTreeSet::from([
                PathBuf::from("deep/one/first.ts"),
                PathBuf::from("deep/one/two/second.ts"),
                PathBuf::from("root.ts"),
            ]),
            files
        );
        // The image names a synthetic root and writes no source: every byte
        // comes from the repository's object database.
        assert!(
            !image.root().exists(),
            "an immutable image must not export its sources: {}",
            image.root().display()
        );
        let (project, _) = image.project();
        let second = project
            .file_by_rel_path(Path::new("deep/one/two/second.ts"))
            .expect("nested source file");
        assert_eq!(
            "export const second = 2;\n",
            project.read_source(&second).unwrap()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7584: an on-disk diff-base export root did not join with the paths go list reports"
    )]
    fn revision_export_root_is_a_synthetic_spelling() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(dir.path().join("root.ts"), "export const root = 1;\n").unwrap();
        let commit = test_repo::commit_all(&repo, "synthetic root");

        let first = RevisionImage::materialize(
            &repo,
            Snapshot::Commit(commit),
            None,
            &[],
            None,
            None,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .unwrap();
        let second = RevisionImage::materialize(
            &repo,
            Snapshot::Commit(commit),
            None,
            &[],
            None,
            None,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .unwrap();

        // No directory is created, and two simultaneous images of one tree
        // never share a workspace identity.
        assert!(!first.root().exists(), "{}", first.root().display());
        assert!(first.root().is_absolute());
        assert_ne!(first.root(), second.root());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16342: worktree symbol analysis followed internal file symlinks instead of matching commit-image exclusion"
    )]
    fn worktree_symbol_analysis_excludes_internal_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(dir.path().join("real.py"), "def real_fn():\n    return 1\n").unwrap();
        std::os::unix::fs::symlink("real.py", dir.path().join("alias.py")).unwrap();
        let commit = test_repo::commit_all(&repo, "symlink alias");

        let paths = vec!["alias.py".to_owned(), "real.py".to_owned()];
        let worktree =
            RevisionImage::materialize_symbols(&repo, Snapshot::Worktree, &paths, &[]).unwrap();
        let committed =
            RevisionImage::materialize_symbols(&repo, Snapshot::Commit(commit), &paths, &[])
                .unwrap();

        assert_eq!(worktree.files(), &[PathBuf::from("real.py")]);
        assert_eq!(committed.files(), worktree.files());
    }

    #[test]
    fn materialized_revision_source_reads_the_object_database() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(dir.path().join("root.ts"), "export const root = 1;\n").unwrap();
        let commit = test_repo::commit_all(&repo, "materialized source");
        let image = RevisionImage::materialize_symbols(
            &repo,
            Snapshot::Commit(commit),
            &["root.ts".to_string()],
            &[],
        )
        .unwrap();

        // The repository handle is not needed after materialization: the image
        // reopens the object database it was built over when it reads.
        drop(repo);

        let (project, _) = image.project();
        let source = project.file_by_rel_path(Path::new("root.ts")).unwrap();
        assert_eq!(
            project.read_source(&source).unwrap(),
            "export const root = 1;\n"
        );
    }

    #[test]
    fn file_dependency_image_names_its_ecosystem_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(dir.path().join("src/main.ts"), "export const main = 1;\n").unwrap();
        fs::write(
            dir.path().join("src/shared.js"),
            "export const shared = 1;\n",
        )
        .unwrap();
        fs::write(dir.path().join("package.json"), "{\"name\":\"fixture\"}\n").unwrap();
        let commit = test_repo::commit_all(&repo, "scoped graph image");

        let image = RevisionImage::materialize_file_dependencies(
            &repo,
            Snapshot::Commit(commit),
            &BTreeSet::from([Language::JavaScript, Language::TypeScript]),
            &[],
        )
        .unwrap();

        assert!(
            !image.root().exists(),
            "a file-dependency image must not export its sources: {}",
            image.root().display()
        );
        let files = image.files().iter().cloned().collect::<BTreeSet<_>>();
        assert!(files.contains(Path::new("src/main.ts")));
        assert!(files.contains(Path::new("src/shared.js")));
        assert!(files.contains(Path::new("package.json")));

        // The project serves the revision's real bytes for every named file,
        // including the manifest several dependency resolvers open by path.
        let (project, _) = image.project();
        let main = project.file_by_rel_path(Path::new("src/main.ts")).unwrap();
        assert_eq!(
            project.read_source(&main).unwrap(),
            "export const main = 1;\n"
        );
        let manifest = project.file_by_rel_path(Path::new("package.json")).unwrap();
        assert_eq!(
            project.read_source(&manifest).unwrap(),
            "{\"name\":\"fixture\"}\n"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "897138510c6a: Contrasts symbol-scoped export identity files with full import expansion across a real Go module"
    )]
    fn symbol_materialization_keeps_ambient_identity_without_import_expansion() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(dir.path().join("go.mod"), "module repro\n\ngo 1.21\n").unwrap();
        fs::create_dir_all(dir.path().join("pkga")).unwrap();
        fs::create_dir_all(dir.path().join("pkgb")).unwrap();
        fs::write(
            dir.path().join("pkga/a.go"),
            "package pkga\n\nimport \"repro/pkgb\"\n\nfunc Caller() int { return pkgb.Value() }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("pkga/unrelated.go"),
            "package pkga\n\nfunc Unrelated() int { return 2 }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("pkgb/b.go"),
            "package pkgb\n\nfunc Value() int { return 1 }\n",
        )
        .unwrap();
        let commit = test_repo::commit_all(&repo, "base");
        let paths = vec!["pkga/a.go".to_string()];

        let symbols =
            RevisionImage::materialize_symbols(&repo, Snapshot::Commit(commit), &paths, &[])
                .unwrap();
        let symbol_files = symbols.files().iter().cloned().collect::<BTreeSet<_>>();
        assert!(symbol_files.contains(Path::new("go.mod")));
        assert!(symbol_files.contains(Path::new("pkga/a.go")));
        assert!(!symbol_files.contains(Path::new("pkga/unrelated.go")));
        assert!(!symbol_files.contains(Path::new("pkgb/b.go")));

        let exact = RevisionImage::materialize(
            &repo,
            Snapshot::Commit(commit),
            Some(&paths),
            &[],
            None,
            Some(&brokk_bifrost_core::retention_budget::RetentionBudget::for_tests()),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .unwrap();
        assert!(exact.files().contains(&PathBuf::from("pkgb/b.go")));
    }

    #[test]
    fn zero_argument_worktree_diff_starts_at_the_default_branch_merge_base() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = Repository::init(root).unwrap();
        let signature = git2::Signature::now("Tester", "tester@example.com").unwrap();
        let commit = |update_ref: &str, parent: Option<Oid>, body: &str, message: &str| {
            fs::write(
                root.join("lib.go"),
                format!("package sample\n\nfunc Existing() int {{\n\treturn {body}\n}}\n"),
            )
            .unwrap();
            let mut index = repo.index().unwrap();
            index.clear().unwrap();
            index.add_path(Path::new("lib.go")).unwrap();
            index.write().unwrap();
            let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
            let parents = parent
                .into_iter()
                .map(|oid| repo.find_commit(oid).unwrap())
                .collect::<Vec<_>>();
            repo.commit(
                Some(update_ref),
                &signature,
                &signature,
                message,
                &tree,
                &parents.iter().collect::<Vec<_>>(),
            )
            .unwrap()
        };

        let common = commit("HEAD", None, "1", "common");
        let default_head = commit("refs/heads/master", Some(common), "10", "default");
        let feature_head = commit("refs/heads/feature", Some(common), "2", "feature");
        repo.set_head("refs/heads/feature").unwrap();
        repo.reference(
            "refs/remotes/origin/master",
            default_head,
            true,
            "test default branch",
        )
        .unwrap();
        repo.reference_symbolic(
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/master",
            true,
            "test remote HEAD",
        )
        .unwrap();
        fs::write(
            root.join("lib.go"),
            "package sample\n\nfunc Existing() int {\n\treturn 3\n}\n",
        )
        .unwrap();

        let result = analyze_diff_at_root(
            root,
            AnalyzeDiffParams::default(),
            &DiffAnalysisOptions::default(),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();

        assert_eq!(common.to_string(), result.endpoints.base);
        assert_eq!(WORKTREE_ENDPOINT, result.endpoints.target);
        assert_eq!(feature_head, repo.head().unwrap().target().unwrap());
        assert!(
            result
                .patch_symbols
                .edited
                .iter()
                .any(|pair| pair.after.name == "Existing"),
            "the implicit diff must include committed feature-branch changes"
        );
    }

    /// The working-tree sentinel (`target: None`) must report the same
    /// `patch_symbols`/`dependency_symbols` as an equivalent explicit target,
    /// for a working tree with no uncommitted changes. A Go file's fqn needs
    /// its module's `go.mod` to resolve correctly; without it, `Caller`
    /// resolves to two different names on the two sides of the pair
    /// (`pkga.Caller` vs. the correctly module-qualified `repro/pkga.Caller`)
    /// and looks like one symbol deleted and an unrelated one introduced.
    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2587: Compares equivalent explicit and worktree endpoints and checks Go module identity remains stable"
    )]
    fn working_tree_sentinel_matches_explicit_target_for_a_go_module() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(dir.path().join("go.mod"), "module repro\n\ngo 1.21\n").unwrap();
        fs::create_dir_all(dir.path().join("pkga")).unwrap();
        fs::write(
            dir.path().join("pkga/a.go"),
            "package pkga\n\nfunc helper() int { return 1 }\nfunc Caller() int { return helper() }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "commit 1");

        fs::write(
            dir.path().join("pkga/a.go"),
            "package pkga\n\nfunc helper() int { return 1 }\nfunc Caller() int { return helper() + 1 }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "commit 2");
        drop(repo);

        let (sentinel, explicit) = analyze_sentinel_and_explicit_target(dir.path());

        assert_eq!(
            explicit.patch_symbols.edited.len(),
            1,
            "control: explicit target must report Caller as edited"
        );
        assert_eq!(
            sentinel.patch_symbols.edited.len(),
            1,
            "the working-tree sentinel must also report Caller as edited, not \
             delete-and-reintroduce it under a different fqn"
        );
        assert_eq!(
            sentinel.patch_symbols.edited[0].after.fqn, "repro/pkga.Caller",
            "the reported fqn must be module-qualified"
        );
        assert_eq!(
            sentinel.patch_symbols.edited[0].after.fqn, explicit.patch_symbols.edited[0].after.fqn,
            "the sentinel and an equivalent explicit target must agree on the fqn"
        );
    }

    /// Same defect as the Go test above, for Rust: a crate's fqn needs its
    /// `Cargo.toml` (via `nearest_crate`'s ancestor walk) to resolve as
    /// crate-qualified rather than falling back to an unqualified name.
    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2587: Compares equivalent explicit and worktree endpoints and checks Rust crate identity remains stable"
    )]
    fn working_tree_sentinel_matches_explicit_target_for_a_rust_crate() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"repro\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("src/lib.rs"),
            "fn helper() -> i32 { 1 }\npub fn caller() -> i32 { helper() }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "commit 1");

        fs::write(
            dir.path().join("src/lib.rs"),
            "fn helper() -> i32 { 1 }\npub fn caller() -> i32 { helper() + 1 }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "commit 2");
        drop(repo);

        let (sentinel, explicit) = analyze_sentinel_and_explicit_target(dir.path());

        assert_eq!(
            explicit.patch_symbols.edited.len(),
            1,
            "control: explicit target must report caller as edited"
        );
        assert_eq!(
            sentinel.patch_symbols.edited.len(),
            1,
            "the working-tree sentinel must also report caller as edited, not \
             delete-and-reintroduce it under a different fqn"
        );
        assert!(
            sentinel.patch_symbols.edited[0].after.fqn.contains("repro"),
            "the reported fqn must be crate-qualified, got {:?}",
            sentinel.patch_symbols.edited[0].after.fqn
        );
        assert_eq!(
            sentinel.patch_symbols.edited[0].after.fqn, explicit.patch_symbols.edited[0].after.fqn,
            "the sentinel and an equivalent explicit target must agree on the fqn"
        );
    }

    /// A two-commit Go module whose second commit makes `pkga` start importing
    /// `pkgb`, so a committed endpoint's import expansion must follow the new
    /// `import "repro/pkgb"`. Returns the second commit.
    fn go_import_expansion_repo(root: &Path) -> Oid {
        let repo = test_repo::init_repo(root);
        fs::write(root.join("go.mod"), "module repro\n\ngo 1.21\n").unwrap();
        fs::create_dir_all(root.join("pkga")).unwrap();
        fs::create_dir_all(root.join("pkgb")).unwrap();
        fs::write(
            root.join("pkga/a.go"),
            "package pkga\n\nfunc helper() int { return 1 }\nfunc Caller() int { return helper() }\n",
        )
        .unwrap();
        fs::write(
            root.join("pkgb/b.go"),
            "package pkgb\n\nfunc MakeThing(x int) int { return x }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "commit 1");
        fs::write(
            root.join("pkga/a.go"),
            "package pkga\n\nimport \"repro/pkgb\"\n\nfunc helper() int { return 1 }\nfunc Caller() int { return helper() + pkgb.MakeThing(2) }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "commit 2")
    }

    /// Materialize the changed-file-scoped image of `commit`, whose selection
    /// runs the import expansion, and report the files it settled on.
    fn expanded_image_files(
        repo: &Repository,
        commit: Oid,
        cache: Option<&SharedAnalyzerCache>,
    ) -> BTreeSet<PathBuf> {
        let paths = ["pkga/a.go".to_string()];
        let image = RevisionImage::materialize(
            repo,
            Snapshot::Commit(commit),
            Some(&paths),
            &[],
            cache,
            Some(&brokk_bifrost_core::retention_budget::RetentionBudget::for_tests()),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .unwrap();
        image.files().iter().cloned().collect()
    }

    /// A committed endpoint's import expansion parses the diff's own changed
    /// files, and those parses describe blobs of the revision, so they belong in
    /// the repository's shared cache: a second identical materialization must
    /// publish nothing.
    #[test]
    fn snapshot_import_expansion_reuses_the_shared_cache() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let head = go_import_expansion_repo(root);
        let repo = Repository::open(root).unwrap();
        let cache = SharedAnalyzerCache::open_shared(
            root,
            &brokk_bifrost_core::retention_budget::RetentionBudget::new(
                brokk_bifrost_analysis::analyzer::AnalyzerConfig::default()
                    .retention_budget_bytes(),
            ),
        )
        .expect("the fixture is a git repository");

        let cold = expanded_image_files(&repo, head, Some(&cache));
        let after_cold = cache_row_count(root, "blobs");
        let warm = expanded_image_files(&repo, head, Some(&cache));
        let after_warm = cache_row_count(root, "blobs");
        drop(cache);

        assert!(
            cold.contains(Path::new("pkgb/b.go")),
            "the expansion must follow the new import into pkgb: {cold:?}"
        );
        assert_eq!(cold, warm, "warm and cold must select the same image");
        assert!(
            after_cold > 0,
            "a cold expansion publishes the changed file's parsed blob"
        );
        assert_eq!(
            after_cold, after_warm,
            "a warm expansion must publish no new blobs"
        );
        // Both images name synthetic roots that write no source, so any
        // surviving workspace row would describe a view nobody can read.
        assert_eq!(0, cache_row_count(root, "workspace_heads"));
        assert_eq!(0, cache_row_count(root, "workspace_revisions"));
        assert_eq!(0, cache_row_count(root, "workspace_file_versions"));
    }

    /// A changed file that starts calling a function in an untouched sibling
    /// package: `MakeThing`'s own file was never part of the diff, so
    /// resolving the call and attaching its full definition both depend on
    /// `snapshot_import_expansion_targets` following the new `import
    /// "repro/pkgb"` to `pkgb`'s directory and exporting it alongside the
    /// diff's own files.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2587: Changes a Go caller and verifies the new dependency is resolved from an untouched imported package"
    )]
    fn dependency_symbols_includes_a_newly_called_function_in_an_untouched_package() {
        let dir = tempfile::tempdir().unwrap();
        go_import_expansion_repo(dir.path());

        let result = analyze_diff_at_root(
            dir.path(),
            AnalyzeDiffParams {
                call_edges: crate::diff_analysis::DiffCallEdges::ChangedFiles,
                base: Some("HEAD~1".to_string()),
                target: Some("HEAD".to_string()),
                include_tests: true,
            },
            &DiffAnalysisOptions::default(),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .expect("analyze_diff failed");

        assert_eq!(
            result.patch_symbols.edited.len(),
            1,
            "sanity check: Caller itself must still be reported as edited"
        );
        assert!(
            result.patch_symbols.edited[0]
                .added_calls
                .iter()
                .any(|call| call.to.contains("MakeThing")),
            "the new call to MakeThing must be detected as an added call, got {:?}",
            result.patch_symbols.edited[0].added_calls
        );
        assert!(
            result
                .dependency_symbols
                .iter()
                .any(|symbol| symbol.fqn.contains("MakeThing")),
            "a newly-called function in an untouched sibling package must appear \
             in dependency_symbols, got {:?}",
            result.dependency_symbols
        );
    }

    /// Same fixture as above, but through the working-tree sentinel: import
    /// expansion must resolve identically on both endpoint kinds, not just
    /// the explicit-target/explicit-target case above.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2587: Exercises the Go import-closure dependency through the worktree endpoint in addition to the committed endpoint"
    )]
    fn working_tree_sentinel_also_sees_a_newly_called_function_in_an_untouched_package() {
        let dir = tempfile::tempdir().unwrap();
        go_import_expansion_repo(dir.path());

        let sentinel = analyze_diff_at_root(
            dir.path(),
            AnalyzeDiffParams {
                call_edges: crate::diff_analysis::DiffCallEdges::ChangedFiles,
                base: Some("HEAD~1".to_string()),
                target: None,
                include_tests: true,
            },
            &DiffAnalysisOptions::default(),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .expect("sentinel analyze_diff failed");

        assert!(
            sentinel
                .dependency_symbols
                .iter()
                .any(|symbol| symbol.fqn.contains("MakeThing")),
            "the working-tree sentinel must also see a newly-called function in \
             an untouched sibling package, got {:?}",
            sentinel.dependency_symbols
        );
    }

    /// A changed file's own import statement is attacker-controlled content
    /// (any file in a diff under review), not something this code
    /// constructed. An absolute-looking literal must never resolve to a real
    /// absolute path: on the working-tree endpoint, `Path::join` on an
    /// absolute argument discards `root` entirely, so an unvalidated
    /// candidate here would let `worktree_files` return a path outside the
    /// project -- which then panics deep inside `ProjectFile::new`'s
    /// `assert!(!rel_path.is_absolute())` once fed to the analyzer.
    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2587: Treats a diff-controlled absolute import as untrusted and proves expansion never emits a path outside the project"
    )]
    fn worktree_import_expansion_rejects_an_absolute_import_target() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package.json"), "{\"name\": \"repro\"}\n").unwrap();
        fs::write(
            dir.path().join("a.ts"),
            "import thing from \"/etc/passwd\";\nexport function caller() { return thing; }\n",
        )
        .unwrap();

        let repo = Repository::init(dir.path()).unwrap();
        let project = brokk_bifrost_core::analyzer::project::FilesystemProject::new(dir.path())
            .expect("filesystem project");
        let files = worktree_files(
            &repo,
            &project,
            &["a.ts".to_string()],
            &brokk_bifrost_core::retention_budget::RetentionBudget::new(1024 * 1024 * 1024),
        )
        .expect("worktree_files failed");

        assert!(
            files.iter().all(|file| file.is_relative()),
            "worktree_files must never return an absolute path, got {files:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2587: Checks filesystem import expansion cannot follow a symlinked directory into an outside project"
    )]
    fn worktree_import_expansion_does_not_follow_a_symlinked_directory() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(
            outside.path().join("other.ts"),
            "export function makeThing() { return 1; }\n",
        )
        .unwrap();
        symlink(outside.path(), dir.path().join("linked")).unwrap();
        fs::write(
            dir.path().join("a.ts"),
            "import { makeThing } from './linked/other';\nexport function caller() { return makeThing(); }\n",
        )
        .unwrap();

        let repo = Repository::init(dir.path()).unwrap();
        let project = brokk_bifrost_core::analyzer::project::FilesystemProject::new(dir.path())
            .expect("filesystem project");
        let files = worktree_files(
            &repo,
            &project,
            &["a.ts".to_string()],
            &brokk_bifrost_core::retention_budget::RetentionBudget::new(1024 * 1024 * 1024),
        )
        .expect("worktree_files failed");

        assert!(
            files
                .iter()
                .all(|file| file != Path::new("linked/other.ts")),
            "worktree import expansion must not walk through symlinked directories: {files:?}"
        );
    }

    /// Same attack, via an import whose literal carries an embedded `..`
    /// rather than being outright absolute. Unit-tests `resolve_import_target`
    /// directly with
    /// a spy `exists` closure: this is the choke point that must reject the
    /// candidate *before* checking whether it exists, not after -- an
    /// end-to-end assertion on `worktree_files`'s returned file list can't
    /// tell the two apart, since a path that escapes to an unrelated real
    /// directory (like `/tmp`) is *also* filtered out by an unrelated,
    /// incidental `strip_prefix(root)` check further downstream, regardless
    /// of whether this containment check exists at all.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2587: Uses a permissive existence spy to prove parent-segment candidates are rejected before filesystem lookup"
    )]
    fn resolve_import_target_rejects_a_candidate_with_an_embedded_parent_dir_segment() {
        // A permissive spy: everything "exists", so the only reason a
        // `..`-carrying candidate would ever be absent from `calls` is
        // `resolve_candidate` rejecting it up front, not a lucky `exists`
        // miss. A short, safe suffix (`"tmp"` alone) is expected to resolve
        // once the loop reaches it -- that is correct behavior, not the bug.
        let target = ImportTarget::Absolute(
            ["a", "..", "..", "..", "..", "..", "..", "tmp"]
                .into_iter()
                .map(String::from)
                .collect(),
        );
        let mut calls = Vec::new();
        resolve_import_target(Path::new(""), &target, |candidate| {
            calls.push(candidate.to_path_buf());
            Some(true)
        });

        for candidate in &calls {
            assert!(
                candidate
                    .components()
                    .all(|component| matches!(component, std::path::Component::Normal(_))),
                "resolve_candidate must never call `exists` with a path carrying a `..` \
                 segment, but it was called with {candidate:?}"
            );
        }
    }

    /// Same shape as the Go fixture, for Rust: `use crate_b::make_thing` names
    /// an item at the end of its path, with the crate directory as a *prefix*
    /// -- the opposite shape from Go's module-prefixed package path -- so this
    /// specifically exercises `resolve_import_target`'s prefix search, not
    /// just its suffix search.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2587: Checks Rust import expansion resolves a newly called function from a separate untouched workspace crate"
    )]
    fn dependency_symbols_includes_a_newly_called_function_in_an_untouched_crate() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(
            dir.path().join("Cargo.toml"),
            "[workspace]\nmembers = [\"crate_a\", \"crate_b\"]\n",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("crate_a/src")).unwrap();
        fs::write(
            dir.path().join("crate_a/Cargo.toml"),
            "[package]\nname = \"crate_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\ncrate_b = { path = \"../crate_b\" }\n",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("crate_b/src")).unwrap();
        fs::write(
            dir.path().join("crate_b/Cargo.toml"),
            "[package]\nname = \"crate_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("crate_b/src/lib.rs"),
            "pub fn make_thing(x: i32) -> i32 { x }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("crate_a/src/lib.rs"),
            "fn helper() -> i32 { 1 }\npub fn caller() -> i32 { helper() }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "commit 1");

        fs::write(
            dir.path().join("crate_a/src/lib.rs"),
            "use crate_b::make_thing;\n\nfn helper() -> i32 { 1 }\n\
             pub fn caller() -> i32 { helper() + make_thing(2) }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "commit 2");
        drop(repo);

        let result = analyze_diff_at_root(
            dir.path(),
            AnalyzeDiffParams {
                call_edges: crate::diff_analysis::DiffCallEdges::ChangedFiles,
                base: Some("HEAD~1".to_string()),
                target: Some("HEAD".to_string()),
                include_tests: true,
            },
            &DiffAnalysisOptions::default(),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .expect("analyze_diff failed");

        assert!(
            result
                .dependency_symbols
                .iter()
                .any(|symbol| symbol.fqn.contains("make_thing")),
            "a newly-called function in an untouched crate must appear in \
             dependency_symbols, got {:?}",
            result.dependency_symbols
        );
    }

    /// Same shape again, for Python: `from pkgb.b import make_thing` has no
    /// leading dots (an absolute import), so this exercises the plain
    /// structured-segments path rather than the relative-import handling.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2587: Checks a Python absolute import expands to an untouched package and returns its newly called definition"
    )]
    fn dependency_symbols_includes_a_newly_called_function_in_an_untouched_python_package() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(
            dir.path().join("pyproject.toml"),
            "[project]\nname = \"repro\"\n",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("pkga")).unwrap();
        fs::create_dir_all(dir.path().join("pkgb")).unwrap();
        fs::write(dir.path().join("pkga/__init__.py"), "").unwrap();
        fs::write(dir.path().join("pkgb/__init__.py"), "").unwrap();
        fs::write(
            dir.path().join("pkgb/b.py"),
            "def make_thing(x):\n    return x\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("pkga/a.py"),
            "def helper():\n    return 1\n\n\ndef caller():\n    return helper()\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "commit 1");

        fs::write(
            dir.path().join("pkga/a.py"),
            "from pkgb.b import make_thing\n\n\ndef helper():\n    return 1\n\n\n\
             def caller():\n    return helper() + make_thing(2)\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "commit 2");
        drop(repo);

        let result = analyze_diff_at_root(
            dir.path(),
            AnalyzeDiffParams {
                call_edges: crate::diff_analysis::DiffCallEdges::ChangedFiles,
                base: Some("HEAD~1".to_string()),
                target: Some("HEAD".to_string()),
                include_tests: true,
            },
            &DiffAnalysisOptions::default(),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .expect("analyze_diff failed");

        assert!(
            result
                .dependency_symbols
                .iter()
                .any(|symbol| symbol.fqn.contains("make_thing")),
            "a newly-called function in an untouched Python package must appear \
             in dependency_symbols, got {:?}",
            result.dependency_symbols
        );
    }

    /// Same shape again, for TypeScript: the parser records the AST-derived
    /// module specifier as a structured import path, which expansion resolves
    /// without reparsing the raw import declaration.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2587: Checks a TypeScript import specifier expands to an untouched module and returns its newly called definition"
    )]
    fn dependency_symbols_includes_a_newly_called_function_in_an_untouched_ts_module() {
        let result = ts_untouched_module_diff();
        assert!(
            result
                .dependency_symbols
                .iter()
                .any(|symbol| symbol.fqn.contains("makeThing")),
            "a newly-called function in an untouched TS module must appear in \
             dependency_symbols, got {:?}",
            result.dependency_symbols
        );
    }

    fn unresolved_js_import_expansion(
        specifier: &str,
        target: &str,
        competing_target: Option<&str>,
        package: bool,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let repo = test_repo::init_repo(root);
        fs::create_dir_all(root.join("client")).unwrap();
        fs::create_dir_all(root.join(Path::new(target).parent().unwrap())).unwrap();
        fs::write(
            root.join("client/main.js"),
            format!("const value = require('{specifier}');\nexport {{ value }};\n"),
        )
        .unwrap();
        fs::write(root.join(target), "export const value = 1;\n").unwrap();
        if let Some(competing_target) = competing_target {
            fs::create_dir_all(root.join(Path::new(competing_target).parent().unwrap())).unwrap();
            fs::write(root.join(competing_target), "export const other = 1;\n").unwrap();
        }
        if package {
            fs::write(root.join("pkg/package.json"), "{\"main\":\"entry.cjs\"}\n").unwrap();
        }
        let commit = test_repo::commit_all(&repo, "fixture");
        let paths = ["client/main.js".to_string()];
        let image = RevisionImage::materialize(
            &repo,
            Snapshot::Commit(commit),
            Some(&paths),
            &[],
            None,
            Some(&brokk_bifrost_core::retention_budget::RetentionBudget::for_tests()),
            &CancellationToken::default(),
        )
        .unwrap();
        let committed: BTreeSet<_> = image.files().iter().cloned().collect();
        let project = brokk_bifrost_core::analyzer::project::FilesystemProject::new(root).unwrap();
        let working: BTreeSet<_> = worktree_files(
            &repo,
            &project,
            &paths,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
        .into_iter()
        .collect();
        for files in [&committed, &working] {
            assert!(files.contains(Path::new("client/main.js")), "{files:?}");
            assert!(files.contains(Path::new(target)), "{files:?}");
            if let Some(competing_target) = competing_target {
                assert!(
                    files.contains(Path::new(competing_target)),
                    "missing competing target {competing_target}: {files:?}"
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18752: 30a38dbd7ee dropped the directory index that master's package selection kept"
    )]
    fn unresolved_commonjs_package_expands_on_both_endpoints() {
        unresolved_js_import_expansion("../pkg", "pkg/entry.cjs", Some("pkg/index.js"), true);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18752: 30a38dbd7ee dropped the literal uppercase file that master's selection kept"
    )]
    fn unresolved_uppercase_extension_expands_on_both_endpoints() {
        unresolved_js_import_expansion(
            "../lib/worker.TS",
            "lib/worker.TS",
            Some("lib/worker.TS.ts"),
            false,
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18752: c3a16e9f68e missed a TypeScript target imported from JavaScript"
    )]
    fn javascript_import_expands_typescript_on_both_endpoints() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let repo = test_repo::init_repo(root);
        fs::create_dir_all(root.join("client")).unwrap();
        fs::create_dir_all(root.join("lib")).unwrap();
        fs::write(
            root.join("client/main.js"),
            "import { run } from '../lib/worker.ts';\nexport const x = run();\n",
        )
        .unwrap();
        fs::write(
            root.join("lib/worker.ts"),
            "export function run() { return 1; }\n",
        )
        .unwrap();
        let commit = test_repo::commit_all(&repo, "fixture");
        let paths = ["client/main.js".to_string()];
        let image = RevisionImage::materialize(
            &repo,
            Snapshot::Commit(commit),
            Some(&paths),
            &[],
            None,
            Some(&brokk_bifrost_core::retention_budget::RetentionBudget::for_tests()),
            &CancellationToken::default(),
        )
        .unwrap();
        let committed: BTreeSet<_> = image.files().iter().cloned().collect();
        let project = brokk_bifrost_core::analyzer::project::FilesystemProject::new(root).unwrap();
        let working: BTreeSet<_> = worktree_files(
            &repo,
            &project,
            &paths,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
        .into_iter()
        .collect();
        for files in [&committed, &working] {
            assert!(files.contains(Path::new("client/main.js")), "{files:?}");
            assert!(files.contains(Path::new("lib/worker.ts")), "{files:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn typescript_import_expansion_uses_resolver_groups_on_both_endpoints() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let repo = test_repo::init_repo(root);
        fs::create_dir_all(root.join("pkg")).unwrap();
        fs::create_dir_all(root.join("outer/sub")).unwrap();
        fs::create_dir_all(root.join("worker.js")).unwrap();
        for path in [
            "index.ts",
            "outer/index.ts",
            "outer/sub/index.ts",
            "a.mts",
            "a.ts",
            "w.cts",
            "w.mts",
            "w.ts",
            "worker.ts",
            "worker.js/extra.ts",
            "pkg/index.ts",
            "pkg/extra.ts",
            "types.d.mts",
            "escape.ts",
        ] {
            fs::write(root.join(path), "export const value = 1;\n").unwrap();
        }
        symlink("a.ts", root.join("linked.ts")).unwrap();
        fs::write(root.join("main.ts"), "import '.'; import './a.mjs'; import './w.cjs'; import './worker.ts'; import './pkg'; import './types.d.mts'; import '../escape.ts'; import './linked.ts';\n").unwrap();
        fs::write(root.join("outer/sub/main.ts"), "import '..'; import '.';\n").unwrap();
        let commit = test_repo::commit_all(&repo, "fixture");
        let paths = ["main.ts".to_string(), "outer/sub/main.ts".to_string()];
        let image = RevisionImage::materialize(
            &repo,
            Snapshot::Commit(commit),
            Some(&paths),
            &[],
            None,
            Some(&brokk_bifrost_core::retention_budget::RetentionBudget::for_tests()),
            &CancellationToken::default(),
        )
        .unwrap();
        let committed: BTreeSet<_> = image.files().iter().cloned().collect();
        let project = brokk_bifrost_core::analyzer::project::FilesystemProject::new(root).unwrap();
        let working: BTreeSet<_> = worktree_files(
            &repo,
            &project,
            &paths,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
        .into_iter()
        .collect();
        for files in [&committed, &working] {
            for path in [
                "main.ts",
                "outer/sub/main.ts",
                "index.ts",
                "outer/index.ts",
                "outer/sub/index.ts",
                "a.mts",
                "a.ts",
                "w.cts",
                "w.ts",
                "worker.ts",
                "pkg/index.ts",
                "pkg/extra.ts",
                "types.d.mts",
            ] {
                assert!(files.contains(Path::new(path)), "missing {path}: {files:?}");
            }
            for path in ["w.mts", "worker.js/extra.ts", "escape.ts"] {
                assert!(
                    !files.contains(Path::new(path)),
                    "unexpected {path}: {files:?}"
                );
            }
        }
        assert!(!committed.contains(Path::new("linked.ts")), "{committed:?}");
    }

    /// A committed endpoint is a path-restricted image, so its listing keeps the
    /// one `Unknown` omission and its source inventory is incomplete. The index
    /// still resolves what the image holds, so the call edges and the dependency
    /// symbol stand; the result is typed incomplete instead of the complete
    /// answer an unflagged empty index used to give.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12280: an incomplete source inventory made the rooted JS/TS call-edge pass combine an empty index into an unflagged complete graph"
    )]
    fn path_restricted_endpoint_call_edges_are_typed_incomplete() {
        let result = ts_untouched_module_diff();
        assert!(
            matches!(
                result.call_analysis.status,
                crate::diff_analysis::DiffCallStatus::Incomplete
            ),
            "{:?}",
            result.call_analysis
        );
        for endpoint in [&result.call_analysis.base, &result.call_analysis.target] {
            let endpoint = endpoint.as_ref().unwrap();
            assert!(!endpoint.complete);
            assert!(
                endpoint
                    .incomplete_reasons
                    .iter()
                    .any(|reason| reason.code == "source_inventory_incomplete"),
                "{endpoint:?}"
            );
        }
        assert!(
            result
                .dependency_symbols
                .iter()
                .any(|symbol| symbol.fqn.contains("makeThing")),
            "{:?}",
            result.dependency_symbols
        );
    }

    /// A before-graph that was never built holds no edge, so the edges of the
    /// after-graph must not read as added against it.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12280: a refused before-graph classified every after edge as added"
    )]
    fn a_missing_before_graph_classifies_no_edge_and_is_typed_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        fs::write(
            root.join("a.ts"),
            "function helper(): number { return 1; }\n\
             export function caller(): number { return helper(); }\n",
        )
        .unwrap();
        let analyzer = build_analyzer(
            &root,
            &[PathBuf::from("a.ts")],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let params = || crate::searchtools::UsageGraphParams {
            include_same_owner: false,
            include_tests: true,
            paths: Some(vec!["a.ts".to_string()]),
            depth: 1,
        };
        let after = crate::searchtools::usage_graph_with_cancellation(
            analyzer.analyzer(),
            params(),
            CancellationToken::default(),
        );
        assert!(!after.edges.is_empty(), "{after:?}");
        let cancelled = CancellationToken::default();
        cancelled.cancel();
        let before = crate::searchtools::usage_graph_with_cancellation(
            analyzer.analyzer(),
            params(),
            cancelled,
        );
        assert!(super::GraphAbsence::of(&before).whole && !super::GraphAbsence::of(&after).whole);
        for scope in [
            crate::diff_analysis::DiffCallEdges::ChangedFiles,
            crate::diff_analysis::DiffCallEdges::ChangedLines,
        ] {
            let diff = super::diff_call_edges(
                &before,
                &after,
                &Default::default(),
                &Default::default(),
                scope,
            );
            assert!(diff.deltas.is_empty(), "{scope:?}: {:?}", diff.deltas.len());
            assert!(matches!(
                crate::diff_analysis::DiffCallAnalysis::from_graphs(scope, &before, &after).status,
                crate::diff_analysis::DiffCallStatus::Incomplete
            ));
        }
        // score_diff sums nothing from the absent side and must not read
        // that zero as a complete answer.
        assert_scored_call_gap(&before, &after);
    }

    /// The gap `score_diff` reports for its changed-file call analysis over
    /// these graphs, naming each endpoint's reason codes (#17723).
    fn assert_scored_call_gap(
        before: &crate::searchtools::UsageGraphResult,
        after: &crate::searchtools::UsageGraphResult,
    ) {
        fn codes(graph: &crate::searchtools::UsageGraphResult) -> Vec<&str> {
            graph
                .incomplete_reasons
                .iter()
                .map(|reason| reason.code.as_str())
                .collect()
        }
        let gap = crate::diff_scoring::call_analysis_incomplete(
            &crate::diff_analysis::DiffCallAnalysis::from_graphs(
                crate::diff_analysis::DiffCallEdges::ChangedFiles,
                before,
                after,
            ),
        )
        .expect("an incomplete call graph is a scored gap");
        assert_eq!(
            gap.reason,
            crate::result_incomplete::ToolResultIncompleteReason::SemanticEvidenceIncomplete
        );
        let detail = gap.detail.expect("call-graph gap detail");
        assert!(
            detail.contains(&format!(
                "(base reasons: {:?}; target reasons: {:?})",
                codes(before),
                codes(after)
            )),
            "{detail}"
        );
    }

    /// One refused pass hid the call deltas of every language: the whole graph
    /// read as absent. The refusal names its ecosystem, so only that pass's edges
    /// are withheld and the other passes still classify.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13232: one refused language pass dropped every language's call deltas"
    )]
    fn a_refused_pass_withholds_only_its_own_languages_call_deltas() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::languages::{
            EdgePassEntry, EdgePassId, LanguageEdgeFailure, LanguageGraphBackend,
            NativeWorkspaceGraphProvider,
        };
        use brokk_bifrost_analysis::analyzer::usages::workspace_graph::UsageEcosystem;
        use brokk_bifrost_analysis::analyzer::usages::workspace_graph::canonical_workspace_graph::SelectedWorkspaceUsageGraphProjectionOutcome;
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_core::analyzer::model::ProjectFile;

        struct RefusedRust;
        impl NativeWorkspaceGraphProvider for RefusedRust {
            // This fake refuses the whole pass through input_failure; it models no source-admission refusal.
            fn excluded_sources(
                &self,
                _analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
            ) -> brokk_bifrost_store::analyzer::store::Result<
                Vec<(brokk_bifrost_core::analyzer::model::ProjectFile, String)>,
            > {
                Ok(Vec::new())
            }
            fn id(&self) -> EdgePassId {
                EdgePassId::Rust
            }
            fn input_failure(
                &self,
                _analyzer: &dyn IAnalyzer,
                request_files: &[ProjectFile],
            ) -> Option<LanguageEdgeFailure> {
                Some(LanguageEdgeFailure {
                    reason: "canonical Rust facts are unavailable for live files",
                    files: request_files.to_vec(),
                })
            }
            fn project(
                &self,
                _analyzer: &dyn IAnalyzer,
                _admitted_callers: &[ProjectFile],
                _cancellation: &CancellationToken,
            ) -> brokk_bifrost_store::analyzer::store::Result<
                SelectedWorkspaceUsageGraphProjectionOutcome,
            > {
                unreachable!("a reported input failure must stop the projection")
            }
        }
        static REFUSED_RUST: RefusedRust = RefusedRust;

        let dir = tempfile::tempdir().unwrap();
        let _repo = test_repo::init_repo(dir.path());
        let root = dir.path().canonicalize().unwrap();
        let files = [
            PathBuf::from("Cargo.toml"),
            PathBuf::from("src/lib.rs"),
            PathBuf::from("a.ts"),
        ];
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"mixed\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        let write = |rust_callee: &str, ts_callee: &str| {
            fs::write(
                root.join("src/lib.rs"),
                format!(
                    "fn old() -> usize {{ 1 }}\nfn new() -> usize {{ 2 }}\npub fn rust_caller() -> usize {{ {rust_callee}() }}\n"
                ),
            )
            .unwrap();
            fs::write(
                root.join("a.ts"),
                format!(
                    "function helper(): number {{ return 1; }}\nfunction helper2(): number {{ return 2; }}\nexport function ts_caller(): number {{ return {ts_callee}(); }}\n"
                ),
            )
            .unwrap();
        };
        let params = || crate::searchtools::UsageGraphParams {
            include_same_owner: false,
            include_tests: true,
            paths: None,
            depth: 1,
        };
        let graph = |passes: &[EdgePassEntry]| {
            let analyzer = build_analyzer(
                &root,
                &files,
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            crate::searchtools::usage_graph_with_passes(
                analyzer.analyzer(),
                params(),
                passes,
                &brokk_bifrost_core::cancellation::CancellationToken::default(),
            )
        };
        write("old", "helper");
        let before = graph(&brokk_bifrost_analysis::analyzer::languages::edge_passes());
        // The Rust pass is refused on the target side only, so the Rust edge
        // that the base has is missing there without having been removed.
        write("new", "helper2");
        let mut passes = brokk_bifrost_analysis::analyzer::languages::edge_passes();
        passes.retain(|entry| entry.id != EdgePassId::Rust);
        passes.push(EdgePassEntry {
            id: EdgePassId::Rust,
            ecosystem: UsageEcosystem::Rust,
            languages: vec![Language::Rust],
            backend: LanguageGraphBackend::Native(&REFUSED_RUST),
        });
        let after = graph(&passes);

        assert!(
            before.edges.iter().any(|edge| edge.language == "rust"),
            "the base holds a Rust edge: {:?}",
            before.edges
        );
        assert!(
            after.incomplete_reasons.iter().any(|reason| {
                reason.code == "unavailable_canonical_facts"
                    && reason.refused_ecosystem.as_deref() == Some("rust")
            }),
            "{:?}",
            after.incomplete_reasons
        );
        assert!(after.edges.iter().all(|edge| edge.language != "rust"));
        // Only the full-file scope: a line-scoped delta also needs each graph
        // complete apart from refusals, and this unrooted graph over a bare
        // directory carries an unrelated incomplete inventory.
        {
            let scope = crate::diff_analysis::DiffCallEdges::ChangedFiles;
            let diff = super::diff_call_edges(
                &before,
                &after,
                &Default::default(),
                &Default::default(),
                scope,
            );
            let deltas: Vec<_> = diff
                .deltas
                .iter()
                .map(|((from, language), delta)| {
                    (
                        language.as_str(),
                        from.as_str(),
                        delta
                            .added
                            .iter()
                            .map(|c| c.to.as_str())
                            .collect::<Vec<_>>(),
                        delta
                            .removed
                            .iter()
                            .map(|c| c.to.as_str())
                            .collect::<Vec<_>>(),
                    )
                })
                .collect();
            assert!(
                deltas.iter().all(|(language, ..)| *language != "rust"),
                "{scope:?}: a refused pass classifies nothing: {deltas:?}"
            );
            assert!(
                deltas
                    .iter()
                    .any(|(language, _, added, removed)| *language == "js_ts"
                        && added.iter().any(|to| to.ends_with("helper2"))
                        && removed.iter().any(|to| to.ends_with("helper"))),
                "{scope:?}: the surviving pass keeps its deltas: {deltas:?}"
            );
            assert!(matches!(
                crate::diff_analysis::DiffCallAnalysis::from_graphs(scope, &before, &after).status,
                crate::diff_analysis::DiffCallStatus::Incomplete
            ));
            // The surviving pass's deltas still score, and the score names
            // the target's refusal.
            assert_scored_call_gap(&before, &after);
        }
    }

    fn ts_untouched_module_diff() -> DiffAnalysisResult {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(dir.path().join("package.json"), "{\"name\": \"repro\"}\n").unwrap();
        fs::create_dir_all(dir.path().join("pkgb")).unwrap();
        fs::write(
            dir.path().join("pkgb/other.ts"),
            "export function makeThing(x: number): number { return x; }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("a.ts"),
            "function helper(): number { return 1; }\n\
             export function caller(): number { return helper(); }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "commit 1");

        fs::write(
            dir.path().join("a.ts"),
            "import { makeThing } from './pkgb/other';\n\n\
             function helper(): number { return 1; }\n\
             export function caller(): number { return helper() + makeThing(2); }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "commit 2");
        drop(repo);

        analyze_diff_at_root(
            dir.path(),
            AnalyzeDiffParams {
                call_edges: crate::diff_analysis::DiffCallEdges::ChangedFiles,
                base: Some("HEAD~1".to_string()),
                target: Some("HEAD".to_string()),
                include_tests: true,
            },
            &DiffAnalysisOptions::default(),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .expect("analyze_diff failed")
    }

    /// Tokenize with the production normalizer, then score -- the path a real
    /// symbol body takes. The df pool is just the two bodies, the smallest
    /// diff-local pool a scored pair can occur in.
    fn similarity(a_name: &str, a_src: &str, b_name: &str, b_src: &str) -> f64 {
        let a = body_token_signature_for_bytes(a_src, a_name, 0, a_src.len())
            .unwrap()
            .unwrap();
        let b = body_token_signature_for_bytes(b_src, b_name, 0, b_src.len())
            .unwrap()
            .unwrap();
        let idf = diff_local_idf([a.as_slice(), b.as_slice()].into_iter());
        body_similarity(&a, &b, &idf)
    }

    /// The weighted-Jaccard arithmetic against a value computed by hand.
    ///
    /// Pool of N = 3 bodies: A = [a, a, b, x], B = [a, b, y], C = [b].
    /// df: a -> 2, b -> 3, x -> 1, y -> 1. Weights w(t) = ln((N+1)/(df+0.5)):
    ///   w(a) = ln(4/2.5) = ln 1.6,  w(b) = ln(4/3.5) = ln(8/7),
    ///   w(x) = w(y) = ln(4/1.5) = ln(8/3).
    /// Score(A, B) = [w(a)*min(2,1) + w(b)*min(1,1)]
    ///             / [w(a)*max(2,1) + w(b)*max(1,1) + w(x)*1 + w(y)*1]
    ///   = (0.4700036 + 0.1335314)
    ///   / (0.9400073 + 0.1335314 + 0.9808293 + 0.9808293)
    ///   = 0.6035350 / 3.0351972 = 0.1988454...
    #[test]
    fn body_similarity_matches_hand_computed_idf_weighted_score() {
        let bag =
            |tokens: &[&str]| -> Vec<String> { tokens.iter().map(|t| t.to_string()).collect() };
        let a = bag(&["a", "a", "b", "x"]);
        let b = bag(&["a", "b", "y"]);
        let c = bag(&["b"]);
        let idf = diff_local_idf([a.as_slice(), b.as_slice(), c.as_slice()].into_iter());

        let w_a = (4.0f64 / 2.5).ln();
        let w_b = (4.0f64 / 3.5).ln();
        let w_xy = (4.0f64 / 1.5).ln();
        assert_eq!(idf.get("a").copied(), Some(w_a));
        assert_eq!(idf.get("b").copied(), Some(w_b));
        assert_eq!(idf.get("x").copied(), Some(w_xy));
        assert_eq!(idf.get("y").copied(), Some(w_xy));

        let score = body_similarity(&a, &b, &idf);
        assert!(
            (score - 0.198_845_409_580_926_95).abs() < 1e-12,
            "hand-computed weighted Jaccard mismatch: got {score}"
        );
    }

    fn snapshot(
        fqn: &str,
        name: &str,
        path: &str,
        token_sig: Option<Vec<String>>,
    ) -> SymbolSnapshot {
        SymbolSnapshot {
            key: SymbolKey {
                fqn: fqn.to_string(),
                kind: "function".to_string(),
                language: "rust".to_string(),
            },
            token_sig,
            symbol: CommitSymbol {
                fqn: fqn.to_string(),
                name: name.to_string(),
                kind: "function".to_string(),
                signature: format!("fn {name}()"),
                path: path.to_string(),
                start_line: 1,
                end_line: 4,
                language: "rust".to_string(),
                is_test: Some(false),
            },
        }
    }

    // A realistic reduce-over-a-slice body, parameterized by function and
    // accumulator name so tests can rename either.
    fn accumulate_body(fn_name: &str, acc: &str) -> String {
        format!(
            "pub fn {fn_name}(items: &[i32]) -> i32 {{\n    \
             let mut {acc} = 0;\n    \
             for it in items {{\n        \
             {acc} += *it;\n    \
             }}\n    \
             {acc}\n}}\n"
        )
    }

    #[test]
    fn body_similarity_tolerates_rename_and_indentation_but_not_unrelated_code() {
        let foo = accumulate_body("compute_total", "sum");

        // Pure rename: only the function name changed. Blanking the symbol's own
        // name must make the two bodies score identically.
        let renamed = accumulate_body("sum_all", "sum");
        assert_eq!(similarity("compute_total", &foo, "sum_all", &renamed), 1.0);

        // Reindented into a deeper scope with a blank line: whitespace is
        // dropped, so the score is unaffected.
        let reindented = format!(
            "\n        {}",
            accumulate_body("sum_all", "sum").replace('\n', "\n        ")
        );
        assert_eq!(
            similarity("compute_total", &foo, "sum_all", &reindented),
            1.0
        );

        // Move + rename + an internal variable rename (sum -> total): still
        // above the pairing threshold on the IDF-weighted scale (~0.58 with
        // this two-body pool: the differing accumulator names are the rarest
        // tokens, so they weigh heaviest).
        let edited = accumulate_body("sum_all", "total");
        let score = similarity("compute_total", &foo, "sum_all", &edited);
        assert!(
            score >= BODY_MOVE_SIMILARITY_THRESHOLD,
            "renamed move with an internal rename scored {score}, below threshold"
        );

        // Unrelated function: must fall well below the threshold (~0.10 here;
        // the bodies agree mostly on low-weight punctuation and keywords).
        let unrelated = "pub fn greet(name: &str) -> String {\n    let mut out = String::new();\n    out.push_str(name);\n    out.push('!');\n    out\n}\n";
        let score = similarity("compute_total", &foo, "greet", unrelated);
        assert!(
            score < BODY_MOVE_SIMILARITY_THRESHOLD,
            "unrelated bodies scored {score}, at/above threshold"
        );
    }

    fn snap_src(fqn: &str, name: &str, path: &str, src: &str) -> SymbolSnapshot {
        snapshot(
            fqn,
            name,
            path,
            body_token_signature_for_bytes(src, name, 0, src.len()).unwrap(),
        )
    }

    /// The third pairing rule (RM-style move detection): a symbol relocated to a
    /// file Git did not flag as a rename -- renamed and lightly edited in the
    /// process -- keeps no identity key and no rename bucket, yet body
    /// similarity pairs it. An unrelated leftover must NOT be dragged in.
    #[test]
    fn fuzzy_pairing_matches_a_renamed_move_and_resists_false_positives() {
        // compute_total moved a.rs -> b.rs, renamed sum_all, accumulator renamed.
        let before = BTreeMap::from([
            {
                let s = snap_src(
                    "a::compute_total",
                    "compute_total",
                    "src/a.rs",
                    &accumulate_body("compute_total", "sum"),
                );
                (s.key.clone(), s)
            },
            {
                // An unrelated deleted function that must stay unpaired.
                let src = "pub fn greet(name: &str) -> String {\n    let mut out = String::new();\n    out.push_str(name);\n    out\n}\n";
                let s = snap_src("a::greet", "greet", "src/a.rs", src);
                (s.key.clone(), s)
            },
        ]);
        let after = BTreeMap::from([{
            let s = snap_src(
                "b::sum_all",
                "sum_all",
                "src/b.rs",
                &accumulate_body("sum_all", "total"),
            );
            (s.key.clone(), s)
        }]);

        let pairing = pair_endpoints(&before, &after, &[] as &[FileChange]);
        assert_eq!(pairing.pairs.len(), 1, "the renamed move should pair");
        assert_eq!(pairing.pairs[0].0.symbol.fqn, "a::compute_total");
        assert_eq!(pairing.pairs[0].1.symbol.fqn, "b::sum_all");
        let score = pairing
            .fallback_paired
            .get(&pairing.pairs[0].0.key)
            .copied()
            .expect("fuzzy pair records its similarity score");
        assert!(
            score >= BODY_MOVE_SIMILARITY_THRESHOLD,
            "recorded score {score} must clear the threshold"
        );
        assert_eq!(
            pairing
                .fallback_paired
                .get(&pairing.pairs[0].1.key)
                .copied(),
            Some(score),
            "both endpoints map to the pair's score"
        );
        // greet stayed unpaired -- not a false-positive move.
        assert_eq!(pairing.preimage_only.len(), 1);
        assert_eq!(pairing.preimage_only[0].symbol.fqn, "a::greet");
        assert!(pairing.postimage_only.is_empty());

        // Greedy one-to-one: two candidate moves, each must claim its true twin
        // rather than cross-pair. Give b a clearly-better match than a.
        let before = BTreeMap::from([
            {
                let s = snap_src(
                    "a::compute_total",
                    "compute_total",
                    "src/a.rs",
                    &accumulate_body("compute_total", "sum"),
                );
                (s.key.clone(), s)
            },
            {
                let src = "pub fn render(node: &Node) -> String {\n    let mut buf = String::new();\n    buf.push_str(node.label());\n    buf.push('\\n');\n    buf\n}\n";
                let s = snap_src("a::render", "render", "src/a.rs", src);
                (s.key.clone(), s)
            },
        ]);
        let after = BTreeMap::from([
            {
                let s = snap_src(
                    "b::sum_all",
                    "sum_all",
                    "src/b.rs",
                    &accumulate_body("sum_all", "total"),
                );
                (s.key.clone(), s)
            },
            {
                let src = "pub fn draw(node: &Node) -> String {\n    let mut buf = String::new();\n    buf.push_str(node.label());\n    buf.push('\\n');\n    buf\n}\n";
                let s = snap_src("b::draw", "draw", "src/b.rs", src);
                (s.key.clone(), s)
            },
        ]);
        let pairing = pair_endpoints(&before, &after, &[] as &[FileChange]);
        let mut got: Vec<(&str, &str)> = pairing
            .pairs
            .iter()
            .map(|(p, q)| (p.symbol.fqn.as_str(), q.symbol.fqn.as_str()))
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![("a::compute_total", "b::sum_all"), ("a::render", "b::draw")],
            "each move claimed its own twin"
        );
    }

    /// The flat-fqn identity guard: an unqualified fqn (fqn == bare name, as
    /// flat-namespace languages produce) may identity-pair only within one
    /// path. Unrelated same-name functions in different files must not pair;
    /// a genuine cross-file move is recovered by the body-similarity rule.
    #[test]
    #[hardwon(
        "e683f5db2080: same-named unqualified symbols in different files must not identity-pair"
    )]
    fn unqualified_identity_requires_a_matching_path() {
        // Two unrelated same-name `updateConfig` functions, a.js deleted,
        // b.js added, dissimilar bodies: refuse the identity pair AND the
        // fuzzy pair -- report delete+introduce.
        let before = BTreeMap::from([{
            let src = "pub fn updateConfig(c: &mut Config) {\n    c.retries = 3;\n    c.verbose = true;\n    c.apply();\n}\n";
            let s = snap_src("updateConfig", "updateConfig", "src/a.js", src);
            (s.key.clone(), s)
        }]);
        let after = BTreeMap::from([{
            let src = "pub fn updateConfig(db: &Db) -> Row {\n    let row = db.fetch(\"config\");\n    db.write(&row);\n    row\n}\n";
            let s = snap_src("updateConfig", "updateConfig", "src/b.js", src);
            (s.key.clone(), s)
        }]);
        let pairing = pair_endpoints(&before, &after, &[] as &[FileChange]);
        assert!(
            pairing.pairs.is_empty(),
            "unrelated same-name flat symbols must not pair"
        );
        assert_eq!(pairing.preimage_only.len(), 1);
        assert_eq!(pairing.postimage_only.len(), 1);
        assert!(pairing.fallback_paired.is_empty());

        // A true cross-file move of an unqualified symbol with an identical
        // body: rule 1 refuses it, but body similarity pairs it and records
        // the score a MovedSymbol will surface.
        let src = "pub fn updateConfig(c: &mut Config) {\n    c.retries = 3;\n    c.verbose = true;\n    c.apply();\n}\n";
        let before = BTreeMap::from([{
            let s = snap_src("updateConfig", "updateConfig", "src/a.js", src);
            (s.key.clone(), s)
        }]);
        let after = BTreeMap::from([{
            let s = snap_src("updateConfig", "updateConfig", "src/b.js", src);
            (s.key.clone(), s)
        }]);
        let pairing = pair_endpoints(&before, &after, &[] as &[FileChange]);
        assert_eq!(
            pairing.pairs.len(),
            1,
            "an identical body pairs the true move"
        );
        let score = pairing
            .fallback_paired
            .get(&pairing.pairs[0].0.key)
            .copied()
            .expect("the recovered move is a fuzzy pair and carries a score");
        assert!(score >= BODY_MOVE_SIMILARITY_THRESHOLD);

        // A qualified fqn (fqn != bare name) still identity-pairs across a
        // path change exactly as before the guard.
        let before = BTreeMap::from([{
            let s = snap_src("a.Foo.bar", "bar", "src/Foo.java", src);
            (s.key.clone(), s)
        }]);
        let after = BTreeMap::from([{
            let s = snap_src("a.Foo.bar", "bar", "src/other/Foo.java", src);
            (s.key.clone(), s)
        }]);
        let pairing = pair_endpoints(&before, &after, &[] as &[FileChange]);
        assert_eq!(
            pairing.pairs.len(),
            1,
            "qualified fqns keep identity pairing"
        );
        assert!(
            pairing.fallback_paired.is_empty(),
            "an identity pair is not a fuzzy pair"
        );
    }

    /// The size-ratio prefilter: candidate enumeration must skip pairs whose
    /// total bag weights differ by more than the limit -- they provably cannot
    /// reach the threshold -- and keep everything at or under it.
    #[test]
    fn fuzzy_prefilter_skips_pairs_beyond_the_weight_ratio_limit() {
        assert!(within_fuzzy_weight_ratio(1.0, 1.0));
        assert!(within_fuzzy_weight_ratio(1.0, 2.0));
        assert!(
            within_fuzzy_weight_ratio(1.0, 3.0),
            "the boundary is inclusive"
        );
        assert!(!within_fuzzy_weight_ratio(1.0, 3.01));
        assert!(
            !within_fuzzy_weight_ratio(4.0, 1.0),
            "symmetric in its arguments"
        );

        // Behavior level: a body that is an identical prefix of a ~4x-larger
        // one never pairs -- the weight mismatch alone rules the pair out.
        let small = "pub fn part(a: u32) -> u32 {\n    let alpha = a + 1;\n    alpha * 2\n}\n";
        let large = "pub fn whole(a: u32) -> u32 {\n    let alpha = a + 1;\n    let beta = alpha * 2;\n    let gamma = beta ^ 0x5f;\n    let delta = gamma.rotate_left(7);\n    let epsilon = delta.wrapping_mul(31);\n    let zeta = epsilon | 0b1010;\n    let eta = zeta >> 3;\n    let theta = eta + 0o17;\n    let iota = theta.count_ones();\n    let kappa = iota.pow(2);\n    kappa\n}\n";
        let before = BTreeMap::from([{
            let s = snap_src("a::part", "part", "src/a.rs", small);
            (s.key.clone(), s)
        }]);
        let after = BTreeMap::from([{
            let s = snap_src("b::whole", "whole", "src/b.rs", large);
            (s.key.clone(), s)
        }]);
        let pairing = pair_endpoints(&before, &after, &[] as &[FileChange]);
        assert!(pairing.pairs.is_empty());
        assert!(pairing.fallback_paired.is_empty());
        assert_eq!(pairing.preimage_only.len(), 1);
        assert_eq!(pairing.postimage_only.len(), 1);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2584: Runs two TypeScript revisions and checks the edited caller reports both the new call edge and its dependency symbol"
    )]
    fn dependency_symbols_and_added_calls_include_a_newly_called_ts_function() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(dir.path().join("package.json"), "{\"name\": \"repro\"}\n").unwrap();
        fs::write(
            dir.path().join("a.ts"),
            "function makeThing(x: number): number { return x; }\n\
             function helper(): number { return 1; }\n\
             export function caller(): number { return helper(); }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "commit 1");

        fs::write(
            dir.path().join("a.ts"),
            "function makeThing(x: number): number { return x; }\n\
             function helper(): number { return 1; }\n\
             export function caller(): number { return helper() + makeThing(2); }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "commit 2");
        drop(repo);

        let result = crate::diff_analysis::analyze_diff_at_root(
            dir.path(),
            crate::diff_analysis::AnalyzeDiffParams {
                call_edges: crate::diff_analysis::DiffCallEdges::ChangedFiles,
                base: Some("HEAD~1".to_string()),
                target: Some("HEAD".to_string()),
                include_tests: true,
            },
            &crate::diff_analysis::DiffAnalysisOptions::default(),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .expect("analyze_diff failed");

        let caller = result
            .patch_symbols
            .edited
            .iter()
            .find(|pair| pair.after.name == "caller")
            .expect("caller must be reported as edited");
        assert!(
            caller
                .added_calls
                .iter()
                .any(|call| call.to.contains("makeThing")),
            "the new call to makeThing must be detected, got {:?}",
            caller.added_calls
        );
        assert!(
            result
                .dependency_symbols
                .iter()
                .any(|symbol| symbol.fqn.contains("makeThing")),
            "the newly called function must appear in dependency_symbols, got {:?}",
            result.dependency_symbols
        );
    }

    #[test]
    fn immutable_object_directory_uses_private_permissions() {
        // The only private directory a revision image owns is the isolated
        // bare object database. No revision source is materialized, so there
        // is no source directory or file permission to check.
        let temp = EphemeralOdbDir::new("permissions").unwrap();

        assert_eq!(
            fs::metadata(temp.path()).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn file_dependency_export_keeps_selected_sources_and_identity_inputs_only() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(dir.path().join("src/main.ts"), "export const main = 1;\n").unwrap();
        fs::write(
            dir.path().join("src/shared.js"),
            "export const shared = 1;\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/unrelated.java"),
            "class Unrelated {}\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/app.cs"),
            "namespace Fixture; class App {}\n",
        )
        .unwrap();
        fs::write(dir.path().join("package.json"), "{\"name\":\"fixture\"}\n").unwrap();
        fs::write(dir.path().join("package-lock.json"), "{}\n").unwrap();
        fs::write(dir.path().join("tsconfig.json"), "{}\n").unwrap();
        fs::write(dir.path().join("pom.xml"), "<project/>\n").unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"fixture\"\n",
        )
        .unwrap();
        fs::write(dir.path().join("Directory.Build.props"), "<Project/>\n").unwrap();
        fs::write(dir.path().join("generated.targets"), "<Project/>\n").unwrap();
        fs::write(dir.path().join("fixture.dll"), b"managed fixture").unwrap();
        let commit = test_repo::commit_all(&repo, "scoped graph image");

        let selected = BTreeSet::from([Language::JavaScript, Language::TypeScript]);
        let image = RevisionImage::materialize_file_dependencies(
            &repo,
            Snapshot::Commit(commit),
            &selected,
            &[],
        )
        .unwrap();
        let files = image.files().iter().cloned().collect::<BTreeSet<_>>();

        assert!(files.contains(Path::new("src/main.ts")));
        assert!(files.contains(Path::new("src/shared.js")));
        assert!(files.contains(Path::new("package.json")));
        assert!(files.contains(Path::new("package-lock.json")));
        assert!(files.contains(Path::new("tsconfig.json")));
        assert!(!files.contains(Path::new("src/unrelated.java")));
        assert!(!files.contains(Path::new("pom.xml")));
        assert!(!files.contains(Path::new("Cargo.toml")));
        assert!(!files.contains(Path::new("Directory.Build.props")));
        assert!(!files.contains(Path::new("generated.targets")));
        assert!(!files.contains(Path::new("fixture.dll")));

        let csharp_image = RevisionImage::materialize_file_dependencies(
            &repo,
            Snapshot::Commit(commit),
            &BTreeSet::from([Language::CSharp]),
            &[],
        )
        .unwrap();
        let csharp_files = csharp_image
            .files()
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        assert!(csharp_files.contains(Path::new("src/app.cs")));
        assert!(csharp_files.contains(Path::new("Directory.Build.props")));
        assert!(csharp_files.contains(Path::new("generated.targets")));
        assert!(csharp_files.contains(Path::new("fixture.dll")));
        assert!(!csharp_files.contains(Path::new("src/main.ts")));

        // A mixed-language image retains an identity input owned by just one
        // selected ecosystem.
        fs::write(dir.path().join("go.mod"), "module example.com/fixture\n").unwrap();
        fs::write(dir.path().join("src/main.go"), "package main\n").unwrap();
        fs::write(dir.path().join("src/helper.py"), "def helper(): pass\n").unwrap();
        let mixed_commit = test_repo::commit_all(&repo, "mixed ecosystem");
        let mixed_image = RevisionImage::materialize_file_dependencies(
            &repo,
            Snapshot::Commit(mixed_commit),
            &BTreeSet::from([Language::Go, Language::Python]),
            &[],
        )
        .unwrap();
        assert!(mixed_image.files().contains(&PathBuf::from("src/main.go")));
        assert!(
            mixed_image
                .files()
                .contains(&PathBuf::from("src/helper.py"))
        );
        assert!(mixed_image.files().contains(&PathBuf::from("go.mod")));

        // The complete materializer remains an independent contract for
        // callers that need every regular tree file.
        let complete = RevisionImage::materialize(
            &repo,
            Snapshot::Commit(commit),
            None,
            &[],
            None,
            None,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .unwrap();
        let complete_files = complete.files().iter().cloned().collect::<BTreeSet<_>>();
        assert!(complete_files.contains(Path::new("src/unrelated.java")));
        assert!(complete_files.contains(Path::new("pom.xml")));
        assert!(complete_files.contains(Path::new("Cargo.toml")));
    }

    #[test]
    #[hardwon(
        "#10670: a revision-image diff base published an incomplete Rust listing certificate"
    )]
    fn revision_image_rust_listing_certifies_only_supplied_entries() {
        use crate::diff_analysis::{RevisionAnalyzer, WorkspaceFileOmissionReason};
        use brokk_bifrost_store::analyzer::store::{
            WorkspaceId, rust_source_listing_derivation_identity,
        };

        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"listing\"\nversion = \"0.1.0\"\n[lib]\npath = \"lib.rs\"\n",
        )
        .unwrap();
        fs::write(dir.path().join("lib.rs"), "pub fn entry() {}\n").unwrap();
        fs::write(dir.path().join("README.md"), "not Rust\n").unwrap();
        let commit = test_repo::commit_all(&repo, "Rust revision");
        let tree = repo.find_commit(commit).unwrap().tree().unwrap();
        let mut builder = repo.treebuilder(Some(&tree)).unwrap();
        let link = repo.blob(b"lib.rs").unwrap();
        // Build the Git entry directly so this also runs on Windows without
        // filesystem symlink privileges.
        builder.insert("omitted.rs", link, 0o120000).unwrap();
        let omitted_tree = builder.write().unwrap();
        // A pinned gitlink is opaque: the pinned provider never supplies its
        // subtree, so whether the live checkout initialized it has no say, and
        // what an image omits below it is unknown (#14869).
        let mut builder = repo.treebuilder(Some(&tree)).unwrap();
        builder.insert("vendored", commit, 0o160000).unwrap();
        let gitlink_tree = builder.write().unwrap();
        fs::create_dir_all(dir.path().join("vendored")).unwrap();
        fs::write(
            dir.path().join("vendored/.git"),
            "gitdir: ../.git/modules/vendored\n",
        )
        .unwrap();
        let mut builder = repo.treebuilder(Some(&tree)).unwrap();
        builder.insert("uninitialized", commit, 0o160000).unwrap();
        let uninitialized_tree = builder.write().unwrap();
        let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
        // A file-dependency image leaves out regular files outside its
        // ecosystem; only a Rust source or manifest among them would make the
        // Rust listing incomplete (#10670 review: an unrelated README failed
        // every bounded image). A path-restricted image names a few files and
        // records one BoundedTree omission (the tree and what it holds)
        // without walking the whole tree; it stays incomplete.
        let rust = BTreeSet::from([Language::Rust]);
        let manifest_only = ["Cargo.toml".to_owned()];
        let listing_complete = |image: &RevisionImage| {
            let analyzer = RevisionAnalyzer::build_with_budget(
                image,
                None,
                None,
                &budget,
                &brokk_bifrost_core::cancellation::CancellationToken::default(),
            )
            .unwrap();
            let store = analyzer.workspace.store().unwrap();
            let snapshots = store
                .workspace_snapshots_for_current_languages(
                    &WorkspaceId::for_root(image.root()),
                    &["rust".to_owned()],
                )
                .unwrap();
            let snapshot = snapshots.get("rust").expect("published Rust revision");
            store
                .rust_source_listing_complete(snapshot, rust_source_listing_derivation_identity())
                .unwrap()
        };
        for (image, complete, omitted) in [
            (
                RevisionImage::materialize(
                    &repo,
                    Snapshot::Commit(commit),
                    None,
                    &[],
                    None,
                    None,
                    &brokk_bifrost_core::cancellation::CancellationToken::default(),
                ),
                true,
                None,
            ),
            (
                RevisionImage::materialize(
                    &repo,
                    Snapshot::Tree(omitted_tree),
                    None,
                    &[],
                    None,
                    None,
                    &brokk_bifrost_core::cancellation::CancellationToken::default(),
                ),
                false,
                Some(("omitted.rs", WorkspaceFileOmissionReason::Symlink)),
            ),
            (
                RevisionImage::materialize(
                    &repo,
                    Snapshot::Tree(gitlink_tree),
                    None,
                    &[],
                    None,
                    None,
                    &brokk_bifrost_core::cancellation::CancellationToken::default(),
                ),
                false,
                Some(("vendored", WorkspaceFileOmissionReason::Unknown)),
            ),
            (
                RevisionImage::materialize(
                    &repo,
                    Snapshot::Tree(uninitialized_tree),
                    None,
                    &[],
                    None,
                    None,
                    &brokk_bifrost_core::cancellation::CancellationToken::default(),
                ),
                false,
                Some(("uninitialized", WorkspaceFileOmissionReason::Unknown)),
            ),
            (
                RevisionImage::materialize_file_dependencies(
                    &repo,
                    Snapshot::Commit(commit),
                    &rust,
                    &[],
                ),
                true,
                Some(("README.md", WorkspaceFileOmissionReason::NotSupplied)),
            ),
            (
                RevisionImage::materialize(
                    &repo,
                    Snapshot::Commit(commit),
                    Some(&manifest_only[..]),
                    &[],
                    None,
                    Some(&budget),
                    &brokk_bifrost_core::cancellation::CancellationToken::default(),
                ),
                false,
                Some(("", WorkspaceFileOmissionReason::BoundedTree)),
            ),
        ] {
            let image = image.unwrap();
            let (project, _) = image.project();
            let omissions = project
                .all_files_with_omissions()
                .unwrap()
                .omissions()
                .clone();
            match omitted {
                None => assert!(omissions.is_empty(), "{omissions:?}"),
                Some((path, reason)) => assert!(
                    omissions
                        .iter()
                        .any(|omission| omission.path == Path::new(path)
                            && omission.reason == reason),
                    "{omissions:?}"
                ),
            }
            assert_eq!(listing_complete(&image), complete);
        }

        // The other two bounded recording sites record the same typed row, and
        // its resolver sees what the image left out: README.md is in the tree
        // and not in either image.
        let omitted_by = |image: &RevisionImage| {
            let (project, _) = image.project();
            let omissions = project
                .all_files_with_omissions()
                .unwrap()
                .omissions()
                .clone();
            assert_eq!(omissions.len(), 1, "{omissions:?}");
            assert_eq!(
                omissions[0].reason,
                WorkspaceFileOmissionReason::BoundedTree
            );
            let resolver = image.bounded_listing_resolver().expect("a resolver");
            resolver
                .omitted_files(&["Cargo.toml", "README.md"])
                .unwrap()
        };
        let symbols = RevisionImage::materialize_symbols(
            &repo,
            Snapshot::Commit(commit),
            &manifest_only,
            &[],
        )
        .unwrap();
        assert_eq!(omitted_by(&symbols), ["README.md"]);
        let whole = RevisionImage::materialize(
            &repo,
            Snapshot::Commit(commit),
            None,
            &[],
            None,
            None,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .unwrap();
        let cargo = repo
            .find_commit(commit)
            .unwrap()
            .tree()
            .unwrap()
            .get_name("Cargo.toml")
            .unwrap()
            .id();
        let scoped = RevisionImage::bounded_subset_from_whole(
            &whole,
            &tree,
            RevisionImageProject::synthetic_revision_root("diff-target-scope", tree.id().into()),
            vec![(PathBuf::from("Cargo.toml"), cargo)],
        )
        .unwrap();
        assert_eq!(omitted_by(&scoped), ["README.md"]);
        assert!(
            !scoped.root().exists(),
            "a scoped image names a synthetic root and writes no source"
        );

        // A pinned gitlink is opaque whatever the live checkout holds at its
        // path: replacing it with a regular file changes nothing.
        fs::write(dir.path().join("uninitialized"), "not a submodule\n").unwrap();
        let unknown_gitlink = |image: &RevisionImage| {
            let (project, _) = image.project();
            let omissions = project
                .all_files_with_omissions()
                .unwrap()
                .omissions()
                .clone();
            assert!(
                omissions
                    .iter()
                    .any(|omission| omission.path == Path::new("uninitialized")
                        && omission.reason == WorkspaceFileOmissionReason::Unknown),
                "{omissions:?}"
            );
            assert!(!listing_complete(image));
        };
        let replaced = RevisionImage::materialize(
            &repo,
            Snapshot::Tree(uninitialized_tree),
            None,
            &[],
            None,
            None,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .unwrap();
        unknown_gitlink(&replaced);
        fs::remove_file(dir.path().join("uninitialized")).unwrap();

        // A diff base with a pinned gitlink is unknown even where the live
        // working-tree listing skips the uninitialized submodule (#3772): the
        // image never consults the checkout.
        fs::remove_dir_all(dir.path().join("vendored")).unwrap();
        fs::create_dir_all(dir.path().join("uninitialized")).unwrap();
        let tree = repo.find_tree(uninitialized_tree).unwrap();
        let mut index = repo.index().unwrap();
        index.read_tree(&tree).unwrap();
        index.write().unwrap();
        let signature = git2::Signature::now("test", "test@example.invalid").unwrap();
        let parent = repo.find_commit(commit).unwrap();
        let with_gitlink = repo
            .commit(
                Some("HEAD"),
                &signature,
                &signature,
                "uninitialized submodule",
                &tree,
                &[&parent],
            )
            .unwrap();
        let target_image = |target: String| {
            let prepared = PreparedDiff::at_root_without_cache(
                dir.path(),
                DiffEndpointParams {
                    base: Some("HEAD~1".into()),
                    target: Some(target),
                },
                &DiffAnalysisOptions::default(),
                &brokk_bifrost_core::cancellation::CancellationToken::default(),
                &budget,
            )
            .unwrap();
            assert!(prepared.repository_for(prepared.target).repo.is_bare());
            prepared.whole_target_analysis().unwrap().image
        };
        let base = target_image(with_gitlink.to_string());
        let (project, _) = base.project();
        let base_omissions = project
            .all_files_with_omissions()
            .unwrap()
            .omissions()
            .clone();
        use brokk_bifrost_core::analyzer::project::{FilesystemProject, Project};
        let head = FilesystemProject::new(dir.path()).unwrap();
        let head_omissions = head.all_files_with_omissions().unwrap().omissions().clone();
        assert!(
            base_omissions
                .iter()
                .any(|omission| omission.path == Path::new("uninitialized")
                    && omission.reason == WorkspaceFileOmissionReason::Unknown),
            "{base_omissions:?}"
        );
        assert!(head_omissions.is_empty(), "{head_omissions:?}");
        assert!(!listing_complete(&base));
        // Initializing the submodule in the live checkout changes nothing for
        // the pinned image, and a tree endpoint (`HEAD:packages/app`, a raw
        // tree id) answers the same.
        fs::write(
            dir.path().join("uninitialized/.git"),
            "gitdir: ../.git/modules/uninitialized\n",
        )
        .unwrap();
        unknown_gitlink(&target_image(with_gitlink.to_string()));
        fs::remove_file(dir.path().join("uninitialized/.git")).unwrap();
        unknown_gitlink(&target_image(format!("{with_gitlink}^{{tree}}")));
    }

    #[test]
    fn a_revision_image_applies_the_revisions_own_bifrostignore() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::create_dir_all(dir.path().join("generated")).unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(dir.path().join(".bifrostignore"), "generated/\n").unwrap();
        fs::write(
            dir.path().join("generated/x.ts"),
            "export const generated = 1;\n",
        )
        .unwrap();
        fs::write(dir.path().join("src/y.ts"), "export const source = 2;\n").unwrap();
        let commit = test_repo::commit_all(&repo, "ignored generated tree");

        let image = RevisionImage::materialize(
            &repo,
            Snapshot::Commit(commit),
            None,
            &[],
            None,
            None,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .unwrap();
        // The rules must come from the revision's blobs, not from a copy on
        // disk: an immutable image has no on-disk copy, so the object database
        // is the only source that can answer.
        assert!(!image.root().exists(), "{}", image.root().display());
        let (project, _) = image.project();

        let generated = PathBuf::from("generated/x.ts");
        let source = PathBuf::from("src/y.ts");
        let rel_paths = |files: BTreeSet<brokk_bifrost_core::analyzer::model::ProjectFile>| {
            files
                .into_iter()
                .map(|file| file.rel_path().to_path_buf())
                .collect::<BTreeSet<_>>()
        };

        assert_eq!(
            rel_paths(project.analyzable_files(Language::TypeScript).unwrap()),
            BTreeSet::from([source.clone()]),
        );
        let all_files = project.all_files().unwrap();
        assert!(
            rel_paths(all_files.clone()).contains(&generated),
            "an ignored path stays in the file view"
        );
        assert_eq!(
            rel_paths(
                project
                    .analyzable_files_from(&all_files, Language::TypeScript)
                    .unwrap()
            ),
            BTreeSet::from([source.clone()]),
        );
        assert!(project.is_bifrostignored(&generated).unwrap());
        assert!(!project.is_bifrostignored(&source).unwrap());
    }

    #[test]
    fn rust_symbol_diff_prepares_distinct_endpoints_inside_outer_retry() {
        use brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome;
        use brokk_bifrost_analysis::analyzer::i_analyzer::run_with_rust_placement_retry;
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname='diff_owner'\nversion='0.1.0'\nedition='2021'\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn changed() -> u32 { 1 }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "base");
        fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn changed() -> u32 { 2 }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "target");
        let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
        let token = CancellationToken::new();
        let prepared = PreparedDiff::at_root_without_cache(
            dir.path(),
            DiffEndpointParams {
                base: Some("HEAD~1".into()),
                target: Some("HEAD".into()),
            },
            &DiffAnalysisOptions::default(),
            &token,
            &budget,
        )
        .unwrap();
        let live = build_analyzer(
            dir.path(),
            &[PathBuf::from("src/lib.rs"), PathBuf::from("Cargo.toml")],
            &budget,
        )
        .unwrap();
        let standalone = analyze_prepared_symbol_changes(&prepared, true).unwrap();
        let result = run_with_rust_placement_retry(
            live.analyzer(),
            None,
            || analyze_prepared_symbol_changes(&prepared, true).unwrap(),
            || -> Result<ResolutionEnsureOutcome, String> {
                panic!("endpoint work must not prepare the live workspace")
            },
            |_, _| panic!("live workspace should not refuse"),
        );
        assert_eq!(
            result.incomplete(),
            standalone.incomplete(),
            "outer retry must preserve the standalone endpoint completeness"
        );
        assert!(
            result.incomplete().iter().all(|entry| !entry
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("rust_placement_unpublished"))),
            "{:?}",
            result.incomplete()
        );
        assert!(
            result
                .symbol_changes()
                .edited
                .iter()
                .any(|pair| pair.after.name == "changed")
        );
        let (base, target) = result.endpoint_analyzers();
        assert_ne!(
            base.rust_placement_retry_owner(),
            target.rust_placement_retry_owner()
        );
        assert_ne!(
            base.rust_placement_retry_owner(),
            live.analyzer().rust_placement_retry_owner()
        );
    }

    #[test]
    fn cancelled_rust_symbol_diff_stops_without_waiting_for_preparation() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname='diff_cancel'\nversion='0.1.0'\nedition='2021'\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn changed() -> u32 { 1 }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "base");
        fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn changed() -> u32 { 2 }\n",
        )
        .unwrap();
        let token = CancellationToken::new();
        let prepared = PreparedDiff::at_root_without_cache(
            dir.path(),
            DiffEndpointParams {
                base: Some("HEAD".into()),
                target: None,
            },
            &DiffAnalysisOptions::default(),
            &token,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        token.cancel();
        let started = std::time::Instant::now();
        match analyze_prepared_symbol_changes(&prepared, true) {
            Ok(result) => assert!(
                !result.incomplete().is_empty(),
                "cancelled result must report incompleteness"
            ),
            Err(error) => assert!(error.to_lowercase().contains("cancel"), "{error}"),
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn full_diff_composes_exact_calls_after_standalone_symbol_pairing() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(dir.path().join("go.mod"), "module repro\n\ngo 1.21\n").unwrap();
        fs::create_dir_all(dir.path().join("sample")).unwrap();
        fs::write(
            dir.path().join("sample/calls.go"),
            "package sample\n\nfunc Left() int { return 1 }\nfunc Right() int { return 2 }\nfunc Caller() int { return Left() }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "base");
        fs::write(
            dir.path().join("sample/calls.go"),
            "package sample\n\nfunc Left() int { return 1 }\nfunc Right() int { return 2 }\nfunc Caller() int { return Right() }\n",
        )
        .unwrap();

        let prepared = PreparedDiff::at_root(
            dir.path(),
            DiffEndpointParams {
                base: Some("HEAD".to_string()),
                target: None,
            },
            &DiffAnalysisOptions::default(),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let paired_only = analyze_prepared_symbol_changes(&prepared, true).unwrap();
        let full = analyze_prepared_diff(&prepared, true).unwrap();

        assert_eq!(1, paired_only.symbol_changes.edited.len());
        assert_eq!("Caller", paired_only.symbol_changes.edited[0].after.name);
        let caller = full
            .patch_symbols
            .edited
            .iter()
            .find(|pair| pair.after.name == "Caller")
            .expect("full diff must retain the paired callable");
        assert_eq!(
            vec!["repro/sample.Right"],
            caller
                .added_calls
                .iter()
                .map(|call| call.to.as_str())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            vec!["repro/sample.Left"],
            caller
                .removed_calls
                .iter()
                .map(|call| call.to.as_str())
                .collect::<Vec<_>>()
        );
    }

    /// Issue #13703. libgit2 reads untracked content for a work-tree diff, and
    /// closing a descriptor on a live store's `-shm` drops this process's
    /// SQLite locks. A store at an arbitrary path in the work tree is not
    /// ignored by git, so the diff must be told about it. The parent opens the
    /// store and diffs, a child writer then writes and exits, the parent writes
    /// again, and a fresh connection must find an intact store.
    #[test]
    #[hardwon("#13703: libgit2 untracked-content reads opened a live non-ignored store")]
    fn a_worktree_diff_leaves_a_live_unignored_store_alone() {
        const CHILD_DB: &str = "BIFROST_13703_DIFF_CHILD_DB";
        let insert_blob = |conn: &rusqlite::Connection, oid: &str| {
            conn.execute(
                "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'go', 1)",
                [oid],
            )
            .unwrap();
        };
        if let Some(db_path) = std::env::var_os(CHILD_DB) {
            let conn =
                brokk_bifrost_core::cache_db::open_unified_connection(Path::new(&db_path)).unwrap();
            insert_blob(&conn, "3333333333333333333333333333333333333333");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let repo = test_repo::init_repo(&root);
        fs::write(root.join("a.txt"), "base\n").unwrap();
        test_repo::commit_all(&repo, "base");
        let head = repo.head().unwrap().peel_to_commit().unwrap().id();
        fs::write(root.join("notes.txt"), "untracked\n").unwrap();

        let db_path = root.join("arbitrary-store.db");
        let parent = brokk_bifrost_core::cache_db::open_unified_connection(&db_path).unwrap();
        insert_blob(&parent, "1111111111111111111111111111111111111111");
        let super::DiffMetadata {
            file_changes: changes,
            ..
        } = crate::diff_analysis::diff_metadata(
            &repo,
            crate::diff_analysis::Snapshot::Commit(head),
            crate::diff_analysis::Snapshot::Worktree,
        )
        .unwrap();
        let paths = changes
            .iter()
            .filter_map(|change| change.path.clone())
            .collect::<Vec<_>>();
        assert_eq!(
            paths,
            vec!["notes.txt".to_string()],
            "the live store and its sidecars are not untracked content"
        );

        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "diff_analysis::tests::a_worktree_diff_leaves_a_live_unignored_store_alone",
                "--nocapture",
            ])
            .env(CHILD_DB, &db_path)
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "child writer failed: {output:?}"
        );
        insert_blob(&parent, "4444444444444444444444444444444444444444");
        let fresh = rusqlite::Connection::open(&db_path).unwrap();
        let report: Vec<String> = fresh
            .prepare("PRAGMA integrity_check")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(report, vec!["ok".to_string()]);
        let blobs: i64 = fresh
            .query_row(
                "SELECT count(*) FROM blobs WHERE blob_oid IN (?1, ?2)",
                [
                    "3333333333333333333333333333333333333333",
                    "4444444444444444444444444444444444444444",
                ],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            blobs, 2,
            "the child's and the parent's later writes survive"
        );
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#13089: refuse worktree diff when a skip-worktree entry is absent instead of emitting fake deletions"
    )]
    #[test]
    fn worktree_diff_rejects_absent_skip_worktree_and_allows_present() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let repo = test_repo::init_repo(&root);
        fs::create_dir_all(root.join("docs")).unwrap();
        fs::write(root.join("a.txt"), "base\n").unwrap();
        fs::write(root.join("docs/lock.json"), "{}\n").unwrap();
        test_repo::commit_all(&repo, "base");
        let head = repo.head().unwrap().peel_to_commit().unwrap().id();
        assert!(
            std::process::Command::new("git")
                .arg("-C")
                .arg(&root)
                .args(["update-index", "--skip-worktree", "docs/lock.json"])
                .status()
                .unwrap()
                .success()
        );
        fs::write(root.join("notes.txt"), "untracked\n").unwrap();
        let super::DiffMetadata {
            file_changes: present_changes,
            ..
        } = crate::diff_analysis::diff_metadata(
            &repo,
            crate::diff_analysis::Snapshot::Commit(head),
            crate::diff_analysis::Snapshot::Worktree,
        )
        .unwrap();
        assert_eq!(
            present_changes
                .iter()
                .filter_map(|change| change.path.as_deref())
                .collect::<Vec<_>>(),
            vec!["notes.txt"]
        );
        fs::remove_file(root.join("docs/lock.json")).unwrap();
        let err = crate::diff_analysis::diff_metadata(
            &repo,
            crate::diff_analysis::Snapshot::Commit(head),
            crate::diff_analysis::Snapshot::Worktree,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("absent skip-worktree entry `docs/lock.json`"),
            "{err}"
        );
        let super::DiffMetadata {
            file_changes: commit_changes,
            ..
        } = crate::diff_analysis::diff_metadata(
            &repo,
            crate::diff_analysis::Snapshot::Commit(head),
            crate::diff_analysis::Snapshot::Commit(head),
        )
        .unwrap();
        assert!(commit_changes.is_empty());

        // Removing a materialized skip-worktree file between preflight capture
        // and diff generation must still be rejected, even if restored right after.
        fs::write(root.join("docs/lock.json"), "{}\n").unwrap();
        let base_tree = repo.find_commit(head).unwrap().tree().unwrap();
        let guard = brokk_bifrost_core::gitblob::SkipWorktreeDiffGuard::capture(&repo).unwrap();
        fs::remove_file(root.join("docs/lock.json")).unwrap();
        let mut opts = git2::DiffOptions::new();
        let raced_diff = brokk_bifrost_core::gitblob::diff_tree_to_workdir_with_index(
            &repo,
            Some(&base_tree),
            Some(&mut opts),
        )
        .unwrap();
        fs::write(root.join("docs/lock.json"), "{}\n").unwrap();
        let race_err = guard.verify(&repo, &raced_diff).unwrap_err();
        assert!(
            race_err.contains("absent skip-worktree entry `docs/lock.json`"),
            "{race_err}"
        );

        #[cfg(target_os = "linux")]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            let raw_name = OsStr::from_bytes(b"docs/raw-\xff.bin");
            let raw_path = root.join(raw_name);
            fs::write(&raw_path, b"raw").unwrap();
            let mut index = repo.index().unwrap();
            index.add_path(Path::new(raw_name)).unwrap();
            index.write().unwrap();
            test_repo::commit_all(&repo, "add raw path");
            let raw_head = repo.head().unwrap().peel_to_commit().unwrap().id();
            assert!(
                std::process::Command::new("git")
                    .arg("-C")
                    .arg(&root)
                    .arg("update-index")
                    .arg("--skip-worktree")
                    .arg(raw_name)
                    .status()
                    .unwrap()
                    .success()
            );
            fs::write(root.join("utf8.txt"), "ok\n").unwrap();
            let super::DiffMetadata {
                file_changes: raw_changes,
                ..
            } = crate::diff_analysis::diff_metadata(
                &repo,
                crate::diff_analysis::Snapshot::Commit(raw_head),
                crate::diff_analysis::Snapshot::Worktree,
            )
            .unwrap();
            assert_eq!(
                raw_changes
                    .iter()
                    .filter_map(|change| change.path.as_deref())
                    .collect::<Vec<_>>(),
                vec!["utf8.txt"]
            );
            fs::remove_file(&raw_path).unwrap();
            let raw_err = crate::diff_analysis::diff_metadata(
                &repo,
                crate::diff_analysis::Snapshot::Commit(raw_head),
                crate::diff_analysis::Snapshot::Worktree,
            )
            .unwrap_err()
            .to_string();
            assert!(
                raw_err.contains("absent skip-worktree entry `docs/raw-"),
                "{raw_err}"
            );
        }
    }

    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    fn snapshot_import_expansion_without_a_cache_selects_the_same_image() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let head = go_import_expansion_repo(root);
        let repo = Repository::open(root).unwrap();

        let fallback = expanded_image_files(&repo, head, None);
        let cache = SharedAnalyzerCache::open_shared(
            root,
            &brokk_bifrost_core::retention_budget::RetentionBudget::new(
                brokk_bifrost_analysis::analyzer::AnalyzerConfig::default()
                    .retention_budget_bytes(),
            ),
        )
        .expect("the fixture is a git repository");
        let shared = expanded_image_files(&repo, head, Some(&cache));
        drop(cache);

        assert_eq!(fallback, shared);
        assert!(
            cache_row_count(root, "blobs") > 0,
            "the shared run must have used the cache"
        );
    }

    #[test]
    #[hardwon(
        "#17869: bounded diff omitted tracked Cargo configuration and failed both endpoint analyses"
    )]
    fn rust_diff_tracked_cargo_configuration() {
        for (manifest_dir, config_name, ignored, changed) in [
            ("", None, false, false),
            ("", Some(".cargo/config.toml"), false, false),
            ("nested", Some(".cargo/config"), false, false),
            ("nested", Some(".cargo/config.toml"), true, false),
            ("", Some(".cargo/config.toml"), false, true),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            let repo = test_repo::init_repo(root);
            let package = root.join(manifest_dir);
            fs::create_dir_all(package.join("src")).unwrap();
            fs::write(
                package.join("Cargo.toml"),
                "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .unwrap();
            if let Some(name) = config_name {
                let config_path = root.join(name);
                fs::create_dir_all(config_path.parent().unwrap()).unwrap();
                fs::write(&config_path, "[build]\nrustflags = []\n").unwrap();
                if ignored {
                    fs::write(root.join(".gitignore"), ".cargo/\n").unwrap();
                    let mut index = repo.index().unwrap();
                    index.add_path(Path::new(name)).unwrap();
                    index.write().unwrap();
                }
            }
            fs::write(package.join("src/lib.rs"), "pub fn value() -> u32 { 1 }\n").unwrap();
            test_repo::commit_all(&repo, "base");
            fs::write(package.join("src/lib.rs"), "pub fn value() -> u32 { 2 }\n").unwrap();
            if changed {
                fs::write(
                    root.join(config_name.unwrap()),
                    "[build]\nrustflags = [\"--cfg=target_revision\"]\n",
                )
                .unwrap();
            }
            test_repo::commit_all(&repo, "target");
            if changed {
                fs::write(
                    root.join(config_name.unwrap()),
                    "invalid live checkout config",
                )
                .unwrap();
            }
            if changed {
                let target = repo.head().unwrap().peel_to_commit().unwrap();
                let base = target.parent(0).unwrap();
                for (commit, expected) in [
                    (base.id(), b"[build]\nrustflags = []\n".as_slice()),
                    (
                        target.id(),
                        b"[build]\nrustflags = [\"--cfg=target_revision\"]\n".as_slice(),
                    ),
                ] {
                    let image = RevisionImage::materialize_symbols(
                        &repo,
                        Snapshot::Commit(commit),
                        &["src/lib.rs".into()],
                        &[],
                    )
                    .unwrap();
                    let RevisionImage::Snapshot { project, .. } = image else {
                        unreachable!()
                    };
                    let path = Path::new(config_name.unwrap());
                    let (file, kind) = project.lookup_literal(path);
                    assert_eq!(
                        kind,
                        brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::File
                    );
                    assert_eq!(
                        project.read_file_snapshot(&file.unwrap()).unwrap().bytes(),
                        expected
                    );
                }
            }
            let mut cold_rows = 0;
            for run in 0..2 {
                let result = analyze_diff_at_root(
                    root,
                    AnalyzeDiffParams {
                        base: Some("HEAD~1".into()),
                        target: Some("HEAD".into()),
                        include_tests: true,
                        ..Default::default()
                    },
                    &DiffAnalysisOptions::default(),
                    &CancellationToken::new(),
                    &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
                )
                .unwrap();
                assert!(
                    result
                        .patch_symbols
                        .edited
                        .iter()
                        .any(|pair| pair.after.name == "value"),
                    "{manifest_dir:?} {config_name:?}: {result:#?}"
                );
                assert!(
                    !format!("{result:?}").contains("query_failed"),
                    "{result:#?}"
                );
                let rows = cache_row_count(root, "blobs");
                if run == 0 {
                    assert!(rows > 0, "cold run populated shared cache");
                    cold_rows = rows;
                } else {
                    assert_eq!(rows, cold_rows, "warm run reuses cached blobs");
                }
            }
        }
    }

    #[test]
    #[hardwon(
        "#19869: bounded diff images left Cargo implicit target main.rs unadmitted and failed both endpoint analyses"
    )]
    fn bounded_implicit_target_main_metadata() {
        for (package_dir, layout, variant) in [
            ("", "tests", "regular"),
            ("", "examples", "regular"),
            ("", "benches", "regular"),
            ("", "src/bin", "regular"),
            ("", "tests", "fixture"),
            ("crates/a", "tests", "regular"),
            ("", "tests", "absent"),
            ("", "tests", "directory"),
            ("", "tests", "overlay_modified"),
            ("", "tests", "overlay_deleted"),
            #[cfg(unix)]
            ("", "tests", "symlink"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            let repo = test_repo::init_repo(root);
            let package = root.join(package_dir);
            let target_dir = package.join(layout).join("foo");
            fs::create_dir_all(package.join("src")).unwrap();
            fs::create_dir_all(&target_dir).unwrap();
            fs::write(
                package.join("Cargo.toml"),
                "[package]\nname='fixture'\nversion='0.1.0'\nedition='2021'\n",
            )
            .unwrap();
            fs::write(package.join("src/lib.rs"), "pub fn value() -> u32 { 1 }\n").unwrap();
            let main = target_dir.join("main.rs");
            match variant {
                "absent" => (),
                "directory" => {
                    fs::create_dir_all(&main).unwrap();
                    fs::write(main.join("file"), "x").unwrap();
                }
                #[cfg(unix)]
                "symlink" => std::os::unix::fs::symlink("support.rs", &main).unwrap(),
                _ => fs::write(
                    &main,
                    "mod support;\nfn main_only() {}\nfn main() { support::helper(); }\n",
                )
                .unwrap(),
            }
            fs::write(
                target_dir.join("support.rs"),
                "pub fn helper() -> u32 { 1 }\n",
            )
            .unwrap();
            fs::write(target_dir.join("fixture.txt"), "before\n").unwrap();
            test_repo::commit_all(&repo, "base");
            if variant == "fixture" {
                fs::write(target_dir.join("fixture.txt"), "after\n").unwrap();
            } else {
                fs::write(
                    target_dir.join("support.rs"),
                    "pub fn helper() -> u32 { 2 }\n",
                )
                .unwrap();
            }
            let overlay = variant.starts_with("overlay_");
            if !overlay {
                test_repo::commit_all(&repo, "target");
            }
            if variant == "overlay_modified" {
                fs::write(&main, "fn modified_main() {}\n").unwrap();
            }
            if variant == "overlay_deleted" {
                fs::remove_file(&main).unwrap();
            }
            if variant == "regular" || variant == "symlink" {
                let selected = brokk_bifrost_core::path_utils::workspace_relative_slash_path(
                    target_dir.join("support.rs").strip_prefix(root).unwrap(),
                );
                let main_rel = main.strip_prefix(root).unwrap();
                let image = RevisionImage::materialize_symbols(
                    &repo,
                    Snapshot::Commit(repo.head().unwrap().target().unwrap()),
                    &[selected],
                    &[],
                )
                .unwrap();
                assert!(!image.files().contains(&main_rel.to_path_buf()));
                let RevisionImage::Snapshot { project, .. } = image else {
                    unreachable!()
                };
                let (file, kind) = project.lookup_literal(main_rel);
                if variant == "symlink" {
                    assert_eq!(
                        kind,
                        brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::Refused
                    );
                } else {
                    assert_eq!(
                        kind,
                        brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::File
                    );
                    assert_eq!(
                        project.read_file_snapshot(&file.unwrap()).unwrap().bytes(),
                        b"mod support;\nfn main_only() {}\nfn main() { support::helper(); }\n"
                    );
                    if package_dir.is_empty() && layout == "tests" {
                        let adapter = brokk_bifrost_rust_analysis::analyzer::rust::adapter::RustAdapter::for_tests();
                        let inputs = brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer::<brokk_bifrost_rust_analysis::analyzer::rust::adapter::RustAdapter>::workspace_configuration_inputs(&*project, &adapter, None).unwrap().inputs;
                        let main_input = inputs
                            .iter()
                            .find(|input| input.relative_path() == "tests/foo/main.rs")
                            .expect("target root captured");
                        assert_eq!(
                            main_input.source_bytes(),
                            b"mod support;\nfn main_only() {}\nfn main() { support::helper(); }\n"
                        );
                        let digest = |include_main: bool| {
                            brokk_bifrost_store::analyzer::store::configuration_digest(
                                inputs
                                    .iter()
                                    .filter(|input| {
                                        include_main || input.relative_path() != "tests/foo/main.rs"
                                    })
                                    .map(|input| {
                                        (
                                            input.relative_path(),
                                            input.content_oid(),
                                            Some(input.file_present),
                                        )
                                    }),
                            )
                        };
                        assert_ne!(
                            digest(true),
                            digest(false),
                            "target root participates in configuration fingerprint"
                        );
                    }
                }
            }
            let result = analyze_diff_at_root(
                root,
                AnalyzeDiffParams {
                    base: Some(if overlay { "HEAD" } else { "HEAD~1" }.into()),
                    target: if overlay { None } else { Some("HEAD".into()) },
                    include_tests: true,
                    ..Default::default()
                },
                &DiffAnalysisOptions::default(),
                &CancellationToken::new(),
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            );
            let rendered = format!("{result:#?}");
            if variant == "symlink" {
                assert!(
                    result.is_err()
                        || rendered.contains("refus")
                        || rendered.contains("nonregular"),
                    "{rendered}"
                );
            } else {
                let result = result
                    .unwrap_or_else(|error| panic!("{package_dir} {layout} {variant}: {error:#?}"));
                assert!(
                    !rendered.contains("unavailable metadata path"),
                    "{rendered}"
                );
                if variant != "fixture" {
                    assert!(
                        result
                            .patch_symbols
                            .edited
                            .iter()
                            .any(|pair| pair.after.name == "helper"),
                        "{package_dir} {layout} {variant}: {result:#?}"
                    );
                }
                if overlay {
                    let symbols = format!("{:?}", result.patch_symbols);
                    assert!(symbols.contains("main_only"), "{variant}: {symbols}");
                    if variant == "overlay_modified" {
                        assert!(symbols.contains("modified_main"), "{symbols}");
                    } else {
                        assert!(!symbols.contains("modified_main"), "{symbols}");
                    }
                } else {
                    assert!(!format!("{:?}", result.patch_symbols).contains("main_only"));
                }
            }
        }
    }

    #[test]
    #[hardwon(
        "#19869: bounded diff images left Cargo implicit target main.rs unadmitted and failed both endpoint analyses"
    )]
    fn bounded_implicit_target_main_metadata_frozen_overlay() {
        use brokk_bifrost_analysis::revision_input::image::{
            RevisionObjectDatabase,
            bounded_listing::{BoundedSets, GitTreeResolver},
        };
        use brokk_bifrost_core::analyzer::ProjectFile;
        use brokk_bifrost_core::analyzer::project::{
            BoundedTreeOmission, WorkspaceFileOmission, WorkspaceFileOmissionReason,
        };
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        use brokk_bifrost_core::analyzer::tree_identity::HostExternalContext;
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let repo = test_repo::init_repo(root);
        fs::create_dir_all(root.join("tests/foo")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='fixture'\nversion='0.1.0'\n",
        )
        .unwrap();
        let main = Path::new("tests/foo/main.rs");
        let historical = b"mod support;\nfn main() {}\n";
        fs::write(root.join(main), historical).unwrap();
        fs::write(root.join("tests/foo/support.rs"), "pub fn helper() {}\n").unwrap();
        let commit = test_repo::commit_all(&repo, "base");
        let tree = repo.find_commit(commit).unwrap().tree().unwrap();
        let selected = ["Cargo.toml", "tests/foo/support.rs"];
        let entries: Vec<_> = selected
            .iter()
            .map(|path| {
                (
                    PathBuf::from(path),
                    tree.get_path(Path::new(path)).unwrap().id(),
                )
            })
            .collect();
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));

        for (present, absent, expected) in [
            (false, false, WorkspacePathKind::File),
            (true, false, WorkspacePathKind::File),
            (false, true, WorkspacePathKind::Absent),
        ] {
            let record = BoundedTreeOmission::with_overlay(
                tree.id(),
                selected.iter().map(|path| (*path).to_owned()),
                present.then(|| "tests/foo/main.rs".to_owned()),
                absent.then(|| "tests/foo/main.rs".to_owned()),
            );
            let resolver = GitTreeResolver::open(
                Arc::clone(&objects),
                BoundedSets {
                    tree: tree.id(),
                    materialized: Arc::clone(record.materialized()),
                    overlay_present: Arc::clone(record.overlay_present()),
                    overlay_absent: Arc::clone(record.overlay_absent()),
                    digest: record.digest(),
                },
            )
            .unwrap();
            let omission = WorkspaceFileOmission {
                directory_entries: None,
                link_target: None,
                path: PathBuf::new(),
                reason: WorkspaceFileOmissionReason::BoundedTree,
                bounded: Some(Arc::new(record.with_resolver(Arc::new(resolver)))),
            };
            let image = RevisionImageProject::from_bounded_tree(
                Arc::clone(&objects),
                tree.id().into(),
                root.to_path_buf(),
                entries.clone(),
                vec![omission],
                HostExternalContext::default(),
                None,
            )
            .unwrap();
            let (file, kind) = image.lookup_literal(main);
            assert_eq!(kind, expected, "present={present}, absent={absent}");
            let file =
                file.unwrap_or_else(|| ProjectFile::new(root.to_path_buf(), main.to_path_buf()));
            let read = image.read_file_snapshot(&file);
            if present {
                let error = read.unwrap_err();
                assert!(
                    brokk_bifrost_core::contained_read::refusal(&error).is_some(),
                    "{error:?}"
                );
            } else if absent {
                assert_eq!(read.unwrap_err().kind(), std::io::ErrorKind::NotFound);
            } else {
                assert_eq!(read.unwrap().bytes(), historical);
            }
        }
    }

    #[test]
    #[hardwon(
        "#19871: bounded diff images left Go go.sum, go.work.sum and vendor/modules.txt unadmitted and failed analyze_diff"
    )]
    fn bounded_go_metadata() {
        for (metadata, variant) in [
            ("go.sum", "regular"),
            ("go.work.sum", "regular"),
            ("vendor/modules.txt", "regular"),
            ("sub/go.sum", "regular"),
            ("sub/vendor/modules.txt", "regular"),
            ("go.sum", "absent"),
            ("go.sum", "directory"),
            ("go.sum", "overlay_modified"),
            ("go.sum", "overlay_deleted"),
            ("vendor/modules.txt", "overlay_deleted"),
            #[cfg(unix)]
            ("go.sum", "symlink"),
            #[cfg(unix)]
            ("vendor/modules.txt", "symlink"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            let repo = test_repo::init_repo(root);
            let module = if metadata.starts_with("sub/") {
                "sub"
            } else {
                ""
            };
            fs::create_dir_all(root.join("sub")).unwrap();
            fs::write(root.join("go.mod"), "module example.com/m\n\ngo 1.21\n").unwrap();
            fs::write(
                root.join("sub/go.mod"),
                "module example.com/m/sub\n\ngo 1.21\n",
            )
            .unwrap();
            let source = Path::new(module).join("a.go");
            fs::write(
                root.join(&source),
                "package a\n\nfunc Helper() int { return 1 }\n",
            )
            .unwrap();
            let path = root.join(metadata);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            match variant {
                "absent" => (),
                "directory" => {
                    fs::create_dir_all(&path).unwrap();
                    fs::write(path.join("file"), "x").unwrap();
                }
                #[cfg(unix)]
                "symlink" => std::os::unix::fs::symlink("go.mod", &path).unwrap(),
                _ => fs::write(&path, "example.com/dep v1.0.0 h1:abc=\n").unwrap(),
            }
            test_repo::commit_all(&repo, "base");
            fs::write(
                root.join(&source),
                "package a\n\nfunc Helper() int { return 2 }\n",
            )
            .unwrap();
            let overlay = variant.starts_with("overlay_");
            if !overlay {
                test_repo::commit_all(&repo, "target");
            }
            if variant == "overlay_modified" {
                fs::write(&path, "example.com/dep v2.0.0 h1:def=\n").unwrap();
            }
            if variant == "overlay_deleted" {
                fs::remove_file(&path).unwrap();
            }
            let result = analyze_diff_at_root(
                root,
                AnalyzeDiffParams {
                    base: Some(if overlay { "HEAD" } else { "HEAD~1" }.into()),
                    target: if overlay { None } else { Some("HEAD".into()) },
                    include_tests: true,
                    ..Default::default()
                },
                &DiffAnalysisOptions::default(),
                &CancellationToken::new(),
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            );
            let rendered = format!("{result:#?}");
            if matches!(variant, "symlink" | "directory") {
                // A non-regular metadata entry stays unknown: fail closed.
                let result =
                    result.unwrap_or_else(|error| panic!("{metadata} {variant}: {error:#?}"));
                assert!(
                    !result.incomplete.is_empty()
                        && matches!(
                            result.call_analysis.status,
                            crate::diff_analysis::DiffCallStatus::Incomplete
                        ),
                    "{metadata} {variant}: {rendered}"
                );
            } else {
                let result =
                    result.unwrap_or_else(|error| panic!("{metadata} {variant}: {error:#?}"));
                assert!(
                    !rendered.contains("unavailable metadata path"),
                    "{rendered}"
                );
                assert!(
                    result
                        .patch_symbols
                        .edited
                        .iter()
                        .any(|pair| pair.after.name == "Helper"),
                    "{metadata} {variant}: {result:#?}"
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "#19871: bounded diff images left Go go.sum, go.work.sum and vendor/modules.txt unadmitted and failed analyze_diff"
    )]
    fn bounded_go_metadata_frozen_overlay_and_pin_set() {
        use brokk_bifrost_analysis::revision_input::image::{
            RevisionObjectDatabase,
            bounded_listing::{BoundedSets, GitTreeResolver},
        };
        use brokk_bifrost_core::analyzer::project::Project;
        use brokk_bifrost_core::analyzer::project::{
            BoundedTreeOmission, WorkspaceFileOmission, WorkspaceFileOmissionReason,
        };
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        use brokk_bifrost_core::analyzer::tree_identity::HostExternalContext;
        use brokk_bifrost_core::analyzer::{Language, ProjectFile};
        use brokk_bifrost_store::analyzer::store::workspace_inputs::WorkspaceConfigurationInput;
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let repo = test_repo::init_repo(root);
        let names = [
            "go.mod",
            "go.sum",
            "go.work",
            "go.work.sum",
            "vendor/modules.txt",
        ];
        // `other` has no module or workspace manifest, so the probe never asks
        // for its metadata; a Rust-only tree has no Go probe at all.
        for directory in ["", "sub", "other"] {
            for name in names {
                if directory == "other" && name == "go.mod" {
                    continue;
                }
                let path = Path::new(directory).join(name);
                fs::create_dir_all(root.join(&path).parent().unwrap()).unwrap();
                fs::write(root.join(&path), format!("{}\n", path.display())).unwrap();
            }
            fs::write(
                root.join(directory).join("a.go"),
                "package a\n\nfunc Helper() {}\n",
            )
            .unwrap();
        }
        fs::write(root.join("Cargo.toml"), "[package]\nname='f'\n").unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn f() {}\n").unwrap();
        let commit = test_repo::commit_all(&repo, "base");
        let tree = repo.find_commit(commit).unwrap().tree().unwrap();
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        let image = |selected: &[&str], present: Option<&str>, absent: Option<&str>| {
            let entries: Vec<_> = selected
                .iter()
                .map(|path| {
                    (
                        PathBuf::from(path),
                        tree.get_path(Path::new(path)).unwrap().id(),
                    )
                })
                .collect();
            let record = BoundedTreeOmission::with_overlay(
                tree.id(),
                selected.iter().map(|path| (*path).to_owned()),
                present.map(str::to_owned),
                absent.map(str::to_owned),
            );
            let resolver = GitTreeResolver::open(
                Arc::clone(&objects),
                BoundedSets {
                    tree: tree.id(),
                    materialized: Arc::clone(record.materialized()),
                    overlay_present: Arc::clone(record.overlay_present()),
                    overlay_absent: Arc::clone(record.overlay_absent()),
                    digest: record.digest(),
                },
            )
            .unwrap();
            RevisionImageProject::from_bounded_tree(
                Arc::clone(&objects),
                tree.id().into(),
                root.to_path_buf(),
                entries,
                vec![WorkspaceFileOmission {
                    directory_entries: None,
                    link_target: None,
                    path: PathBuf::new(),
                    reason: WorkspaceFileOmissionReason::BoundedTree,
                    bounded: Some(Arc::new(record.with_resolver(Arc::new(resolver)))),
                }],
                HostExternalContext::default(),
                None,
            )
            .unwrap()
        };

        // The pin set is exactly the probe set: the real Go probe succeeds on
        // the image and admits every metadata file the tree holds beside a
        // selected manifest, and the tree's other metadata stays unknown.
        let selected = [
            "go.mod",
            "go.work",
            "a.go",
            "sub/go.mod",
            "sub/a.go",
            "other/a.go",
        ];
        let go = image(&selected, None, None);
        let files = go.all_files().unwrap();
        let mut inputs: std::collections::BTreeSet<_> = files
            .iter()
            .filter(|file| {
                WorkspaceConfigurationInput::is_native_input(Language::Go, file.rel_path())
            })
            .cloned()
            .collect();
        WorkspaceConfigurationInput::include_native_metadata_paths(
            &go,
            &files,
            Language::Go,
            &mut inputs,
        )
        .unwrap();
        let admitted: Vec<_> = inputs
            .iter()
            .map(|file| file.rel_path().to_str().unwrap())
            .collect();
        assert_eq!(
            admitted,
            [
                "go.mod",
                "go.sum",
                "go.work",
                "go.work.sum",
                "sub/go.mod",
                "sub/go.sum",
                "sub/go.work",
                "sub/go.work.sum",
                "sub/vendor/modules.txt",
                "vendor/modules.txt",
            ]
        );
        assert_eq!(
            go.lookup_literal(Path::new("other/go.sum")).1,
            WorkspacePathKind::Indeterminate
        );

        // No Go file or manifest selected: no Go probe, no extra pins.
        let rust = image(&["Cargo.toml", "src/lib.rs"], None, None);
        assert_eq!(
            rust.lookup_literal(Path::new("go.sum")).1,
            WorkspacePathKind::Indeterminate
        );

        // A frozen overlay shadows the historical blob.
        let selected = ["go.mod", "a.go"];
        for (present, absent, expected) in [
            (None, None, WorkspacePathKind::File),
            (Some("go.sum"), None, WorkspacePathKind::File),
            (None, Some("go.sum"), WorkspacePathKind::Absent),
        ] {
            let go = image(&selected, present, absent);
            let (file, kind) = go.lookup_literal(Path::new("go.sum"));
            assert_eq!(kind, expected, "present={present:?}, absent={absent:?}");
            let file = file
                .unwrap_or_else(|| ProjectFile::new(root.to_path_buf(), PathBuf::from("go.sum")));
            let read = go.read_file_snapshot(&file);
            if present.is_some() {
                let error = read.unwrap_err();
                assert!(
                    brokk_bifrost_core::contained_read::refusal(&error).is_some(),
                    "{error:?}"
                );
            } else if absent.is_some() {
                assert_eq!(read.unwrap_err().kind(), std::io::ErrorKind::NotFound);
            } else {
                assert_eq!(read.unwrap().bytes(), b"go.sum\n");
            }
        }
    }

    #[test]
    #[hardwon(
        "#17869: bounded diff omitted tracked Cargo configuration and failed both endpoint analyses"
    )]
    fn rust_diff_import_expansion_admits_nested_manifest_config() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        go_import_expansion_repo(root);
        let repo = Repository::open(root).unwrap();
        fs::create_dir_all(root.join("pkgb/.cargo")).unwrap();
        fs::create_dir_all(root.join("pkgb/src")).unwrap();
        fs::write(
            root.join("pkgb/src/b.go"),
            "package src\nfunc MakeThing() int { return 1 }\n",
        )
        .unwrap();
        fs::write(root.join("pkga/a.go"), "package pkga\nimport \"repro/pkgb/src\"\nfunc Caller() int { return src.MakeThing() }\n").unwrap();
        fs::write(
            root.join("pkgb/Cargo.toml"),
            "[package]\nname='nested'\nversion='0.1.0'\nedition='2021'\n",
        )
        .unwrap();
        fs::write(root.join("pkgb/.cargo/config"), "[build]\nrustflags=[]\n").unwrap();
        let head = test_repo::commit_all(&repo, "nested manifest");
        let image = RevisionImage::materialize(
            &repo,
            Snapshot::Commit(head),
            Some(&["pkga/a.go".to_string()]),
            &[],
            None,
            Some(&brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests()),
            &CancellationToken::new(),
        )
        .unwrap();
        assert!(
            image.files().contains(&PathBuf::from("pkgb/Cargo.toml")),
            "expanded image: {:?}",
            image.files()
        );
        assert!(
            !image.files().contains(&PathBuf::from("pkgb/.cargo/config")),
            "config is metadata only"
        );
        let RevisionImage::Snapshot { project, .. } = image else {
            unreachable!()
        };
        let path = Path::new("pkgb/.cargo/config");
        let (file, _) = project.lookup_literal(path);
        assert_eq!(
            project
                .read_file_snapshot(&file.expect("expanded manifest config"))
                .unwrap()
                .bytes(),
            b"[build]\nrustflags=[]\n"
        );
    }

    #[test]
    fn rust_diff_analysis_uses_complete_selected_rooted_edge_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let repo = test_repo::init_repo(dir.path());
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn left() -> usize { 1 }\npub fn right() -> usize { 2 }\npub fn caller() -> usize { left() }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "commit 1");

        fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn left() -> usize { 1 }\npub fn right() -> usize { 2 }\npub fn caller() -> usize { right() }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "commit 2");
        drop(repo);

        // Direct Rust shadow tests cover the selected comparison paths; this
        // concurrent diff test covers the public rooted edge result.
        let result = analyze_diff_at_root(
            dir.path(),
            AnalyzeDiffParams {
                call_edges: crate::diff_analysis::DiffCallEdges::ChangedFiles,
                base: Some("HEAD~1".to_string()),
                target: Some("HEAD".to_string()),
                include_tests: true,
            },
            &DiffAnalysisOptions::default(),
            &CancellationToken::new(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .expect("Rust analyze_diff");

        let caller = result
            .patch_symbols
            .edited
            .iter()
            .find(|pair| pair.after.name == "caller")
            .expect("edited Rust caller");
        assert_eq!(caller.added_calls.len(), 1, "edited caller: {caller:#?}");
        assert_eq!(caller.removed_calls.len(), 1, "edited caller: {caller:#?}");
        assert_eq!(caller.added_calls[0].weight, 1);
        assert_eq!(caller.removed_calls[0].weight, 1);
        assert!(caller.added_calls[0].to.ends_with(".right"));
        assert!(caller.removed_calls[0].to.ends_with(".left"));
    }

    #[test]
    #[hardwon("b99dda4ed257: fuzzy pairing scored beyond its quadratic candidate cap")]
    fn fuzzy_pairing_is_skipped_past_the_candidate_cap() {
        // 501 x 500 = 250_500 > 250_000. All bodies identical and substantial;
        // the symbol names do not occur in the body, so every token signature
        // is identical and every pair would score 1.0 if scored.
        let body = accumulate_body("worker", "sum");
        let mut before = BTreeMap::new();
        for i in 0..501 {
            let s = snap_src(&format!("a::sym{i}"), &format!("sym{i}"), "src/a.rs", &body);
            before.insert(s.key.clone(), s);
        }
        let mut after = BTreeMap::new();
        for i in 0..500 {
            let s = snap_src(&format!("b::sym{i}"), &format!("sym{i}"), "src/b.rs", &body);
            after.insert(s.key.clone(), s);
        }
        let pairing = pair_endpoints(&before, &after, &[] as &[FileChange]);
        assert!(pairing.pairs.is_empty(), "past the cap nothing may pair");
        assert!(pairing.fallback_paired.is_empty());
        assert_eq!(pairing.preimage_only.len(), 501);
        assert_eq!(pairing.postimage_only.len(), 500);
    }

    #[test]
    #[hardwon("#2766: scoped diff scoring lost the target dependency closure")]
    fn scoped_target_image_matches_closure_and_keeps_whole_target_alive() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        fs::create_dir(&root).unwrap();
        let repo = test_repo::init_repo(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("package.json"), "{\"name\":\"reuse\"}\n").unwrap();
        fs::write(root.join(".bifrostignore"), "ignored.ts\n").unwrap();
        fs::write(root.join("ignored.ts"), "export const ignored = 1;\n").unwrap();
        fs::write(
            root.join("src/dep.ts"),
            "export function dep(): number { return 2; }\n",
        )
        .unwrap();
        fs::write(
            root.join("src/main.ts"),
            "export function caller(): number { return 1; }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "base");
        fs::write(
            root.join("src/main.ts"),
            "import { dep } from './dep';\n\nexport function caller(): number { return dep(); }\n",
        )
        .unwrap();
        test_repo::commit_all(&repo, "target");
        drop(repo);

        let prepared = PreparedDiff::at_root(
            &root,
            DiffEndpointParams {
                base: Some("HEAD~1".to_string()),
                target: Some("HEAD".to_string()),
            },
            &DiffAnalysisOptions::default(),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let whole_target = prepared.whole_target_analysis().unwrap();
        let expected_analysis = analyze_prepared_diff_with_endpoints(&prepared, false).unwrap();
        let expected_target_files = expected_analysis
            .target
            .image
            .files()
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        let expected = expected_analysis.result;
        let scoped =
            analyze_prepared_diff_with_target_image(&prepared, false, &whole_target).unwrap();

        assert_eq!(
            serde_json::to_string(&expected).unwrap(),
            serde_json::to_string(&scoped.result).unwrap(),
            "whole-image scoped analysis must preserve the closure result"
        );

        let full_files = whole_target
            .image
            .files()
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        let scoped_files = scoped
            .target
            .image
            .files()
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        assert!(full_files.contains(Path::new(".bifrostignore")));
        assert!(!scoped_files.contains(Path::new(".bifrostignore")));
        assert!(scoped_files.contains(Path::new("src/dep.ts")));
        assert_eq!(expected_target_files, scoped_files);

        // Both images serve the same committed bytes from the object
        // database; neither writes a source copy to disk.
        let full_project = whole_target.analyzer().project();
        let full_imported = full_project
            .file_by_rel_path(Path::new("src/dep.ts"))
            .expect("whole target names the imported file");
        let scoped_project = scoped.target.analyzer().project();
        let scoped_imported = scoped_project
            .file_by_rel_path(Path::new("src/dep.ts"))
            .expect("scoped target names the imported file");
        assert_eq!(
            full_project.read_source(&full_imported).unwrap(),
            scoped_project.read_source(&scoped_imported).unwrap()
        );
        assert!(
            !whole_target.root().exists(),
            "the whole target image writes no source: {}",
            whole_target.root().display()
        );
        assert!(
            !scoped.target.root().exists(),
            "the scoped target image writes no source: {}",
            scoped.target.root().display()
        );

        drop(scoped);
        drop(prepared);
        let full_project = whole_target.analyzer().project();
        let imported = full_project
            .file_by_rel_path(Path::new("src/dep.ts"))
            .expect("whole target keeps the imported file in its project");
        assert_eq!(
            full_project.read_source(&imported).unwrap(),
            "export function dep(): number { return 2; }\n",
            "the whole target's repository owner must outlive PreparedDiff"
        );
    }

    #[test]
    fn analyze_diff_reports_similarity_only_for_fuzzy_moved_pairs() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = Repository::init(root).unwrap();
        let signature = git2::Signature::now("Tester", "tester@example.com").unwrap();
        let accumulate = |name: &str, acc: &str| {
            format!(
                "func {name}(xs []int) int {{\n\t{acc} := 0\n\tfor _, x := range xs {{\n\t\t{acc} += x\n\t\tif x > 10 {{\n\t\t\t{acc} += 2\n\t\t}}\n\t}}\n\treturn {acc}\n}}\n"
            )
        };
        let keep = "func Keep() int {\n\tv := 3\n\tv *= 7\n\treturn v\n}\n";
        let commit = |parent: Option<Oid>, message: &str, files: &[&str]| {
            let mut index = repo.index().unwrap();
            index.clear().unwrap();
            for file in files {
                index.add_path(Path::new(file)).unwrap();
            }
            index.write().unwrap();
            let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
            let parents: Vec<git2::Commit> = parent
                .into_iter()
                .map(|oid| repo.find_commit(oid).unwrap())
                .collect();
            repo.commit(
                Some("HEAD"),
                &signature,
                &signature,
                message,
                &tree,
                &parents.iter().collect::<Vec<_>>(),
            )
            .unwrap()
        };

        // Base: ComputeTotal lives in lib.go, Keep in keep.go.
        fs::write(
            root.join("lib.go"),
            format!("package sample\n\n{}", accumulate("ComputeTotal", "sum")),
        )
        .unwrap();
        fs::write(root.join("keep.go"), format!("package sample\n\n{keep}")).unwrap();
        let base = commit(None, "base", &["lib.go", "keep.go"]);

        // Target: ComputeTotal moves to other.go as SumAll with a renamed
        // accumulator -- only the fuzzy third rule can pair it -- while keep.go
        // is renamed wholesale with Keep untouched, which pairs by identity or
        // the Git-rename bucket.
        fs::write(root.join("lib.go"), "package sample\n").unwrap();
        fs::write(
            root.join("other.go"),
            format!("package sample\n\n{}", accumulate("SumAll", "total")),
        )
        .unwrap();
        fs::remove_file(root.join("keep.go")).unwrap();
        fs::write(root.join("kept.go"), format!("package sample\n\n{keep}")).unwrap();
        let head = commit(Some(base), "move", &["lib.go", "other.go", "kept.go"]);

        let analyzer = build_analyzer(
            root,
            &[
                PathBuf::from("lib.go"),
                PathBuf::from("other.go"),
                PathBuf::from("kept.go"),
            ],
            &brokk_bifrost_core::retention_budget::RetentionBudget::new(1024 * 1024 * 1024),
        )
        .unwrap();
        let result = analyze_diff(
            analyzer.analyzer(),
            AnalyzeDiffParams {
                call_edges: crate::diff_analysis::DiffCallEdges::ChangedFiles,
                base: Some(base.to_string()),
                target: Some(head.to_string()),
                include_tests: true,
            },
            &DiffAnalysisOptions::default(),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();

        let moved = &result.patch_symbols.moved;
        let fuzzy = moved
            .iter()
            .find(|entry| entry.after.name == "SumAll")
            .expect("the renamed move should be reported as moved");
        assert_eq!(fuzzy.before.name, "ComputeTotal");
        let score = fuzzy
            .similarity
            .expect("a fuzzy-paired move carries its similarity score");
        assert!(
            score >= BODY_MOVE_SIMILARITY_THRESHOLD,
            "reported similarity {score} must clear the threshold"
        );
        let exact = moved
            .iter()
            .find(|entry| entry.after.name == "Keep")
            .expect("the renamed-file move should be reported as moved");
        assert_eq!(
            exact.similarity, None,
            "a move paired by identity or Git rename must not report a score"
        );
    }
}

#[cfg(test)]
mod entry_point_tests {

    use std::fs;

    use crate::diff_analysis::*;

    /// A two-commit repository whose second commit edits `lib.go`, built with
    /// `git2` so the lib tests do not need a `git` binary on PATH.
    fn two_commit_repo(root: &Path) -> Oid {
        let repo = Repository::init(root).unwrap();
        let signature = git2::Signature::now("Tester", "tester@example.com").unwrap();
        let mut head: Option<Oid> = None;
        for body in ["\treturn 1\n", "\treturn 2\n"] {
            fs::write(
                root.join("lib.go"),
                format!("package sample\n\nfunc Existing() int {{\n{body}}}\n"),
            )
            .unwrap();
            let mut index = repo.index().unwrap();
            index.add_path(Path::new("lib.go")).unwrap();
            index.write().unwrap();
            let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
            let parents: Vec<git2::Commit> = head
                .into_iter()
                .map(|oid| repo.find_commit(oid).unwrap())
                .collect();
            head = Some(
                repo.commit(
                    Some("HEAD"),
                    &signature,
                    &signature,
                    "commit",
                    &tree,
                    &parents.iter().collect::<Vec<_>>(),
                )
                .unwrap(),
            );
        }
        head.unwrap()
    }

    /// Keep the tree-base/worktree path observable through source loading,
    /// retained-revision GC, and deleted-line attribution. Forced collection
    /// makes the former Windows scheduling race deterministic on every host.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "a4a6495a44d7: Crosses alternate Git trees, shared-cache retention/GC, base source loading, and deleted-line attribution"
    )]
    fn tree_base_worktree_keeps_base_bytes_lines_and_deleted_symbol() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        fs::create_dir(&root).unwrap();
        two_commit_repo(&root);
        fs::write(root.join("lib.go"), "package sample\nfunc LiveNow() {}\n").unwrap();

        // Build the tree and blob in a sibling bare repository so this is the
        // same host-trusted alternate shape as the integration regression.
        let snapshot_root = temp.path().join("snapshot.git");
        let snapshot = Repository::init_bare(&snapshot_root).unwrap();
        let blob = snapshot
            .blob(b"package sample\nfunc SnapshotBase() {}\n")
            .unwrap();
        let mut tree_builder = snapshot.treebuilder(None).unwrap();
        tree_builder.insert("lib.go", blob, 0o100644).unwrap();
        let base_tree = tree_builder.write().unwrap();
        let options = DiffAnalysisOptions {
            snapshot_object_dir: Some(snapshot_root.join("objects")),
            ..Default::default()
        };
        let prepared = PreparedDiff::at_root(
            &root,
            DiffEndpointParams {
                base: Some(base_tree.to_string()),
                target: None,
            },
            &options,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert_eq!(prepared.base, Snapshot::Tree(base_tree));
        assert_eq!(prepared.target, Snapshot::Worktree);

        let base_paths = vec!["lib.go".to_string()];
        let base_repository = prepared.repository_for(prepared.base);
        let base_image = RevisionImage::materialize(
            &base_repository.repo,
            prepared.base,
            Some(&base_paths),
            &base_repository.alternate_object_dirs,
            prepared.shared_cache(),
            Some(&prepared.retention_budget),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .unwrap();
        let (base_project, _) = base_image.project();
        let base_file = base_project
            .file_by_rel_path(Path::new("lib.go"))
            .expect("base image must contain the changed path");
        assert_eq!(
            base_project.read_source(&base_file).unwrap(),
            "package sample\nfunc SnapshotBase() {}\n"
        );

        // The service opens this shared cache for every immutable endpoint;
        // keep the diagnostic on that exact path rather than validating only
        // the ephemeral-store variant.
        let base_analyzer = build_revision_analyzer_with_budget(
            &base_image,
            prepared.shared_cache(),
            &prepared.retention_budget,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .unwrap();
        // Startup GC can overlap a diff request. The sibling snapshot blob is
        // unreachable from Git refs, but this retained revision still owns its
        // facts. Force that ordering so the regression does not depend on how
        // quickly the host schedules the background collector.
        let db_path = brokk_bifrost_store::analyzer::store::analyzer_db_path(&root);
        let repo = Repository::open(&root).unwrap();
        let retained_gc = brokk_bifrost_core::cache_gc::force_gc(&db_path, &repo, &root).unwrap();
        assert!(retained_gc.ran);
        assert_eq!(retained_gc.analyzer_dropped, 0);
        let base_symbols = symbol_snapshot_map(base_analyzer.analyzer(), true);
        let base_symbol = base_symbols
            .values()
            .find(|snapshot| snapshot.symbol.name == "SnapshotBase")
            .expect("base analyzer must contain SnapshotBase");
        assert!(
            symbol_snapshot_map(base_analyzer.analyzer(), false)
                .values()
                .any(|snapshot| snapshot.symbol.name == "SnapshotBase"),
            "production-symbol filtering must retain SnapshotBase"
        );
        assert_eq!(
            old_overlap(&base_symbol.symbol, &prepared.changed_lines),
            vec![2],
            "the base symbol must overlap the deleted old line: {:?}",
            prepared.changed_lines
        );

        drop(base_analyzer);
        let released_gc = brokk_bifrost_core::cache_gc::force_gc(&db_path, &repo, &root).unwrap();
        assert!(released_gc.ran);
        // The blob goes, and with it the released revision's own rows: collection
        // now reclaims a retired revision, which it counts as dropped (#13570).
        assert!(released_gc.analyzer_dropped >= 1, "{released_gc:?}");

        let analyzed = analyze_prepared_diff_with_endpoints(&prepared, false).unwrap();
        let deleted = analyzed
            .result
            .patch_symbols
            .deleted
            .iter()
            .find(|symbol| symbol.before.name == "SnapshotBase")
            .expect("full symbol classification must retain SnapshotBase deletion");
        assert_eq!(deleted.touched_old_lines, vec![2]);
    }

    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#1518: Runs the public analyzer entry point against its own Git repository and checks the edited symbol from two commits"
    )]
    fn analyze_diff_diffs_the_analyzers_own_project_root() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let head = two_commit_repo(root);
        let analyzer = build_analyzer(
            root,
            &[PathBuf::from("lib.go")],
            &brokk_bifrost_core::retention_budget::RetentionBudget::new(1024 * 1024 * 1024),
        )
        .unwrap();

        let result = analyze_diff(
            analyzer.analyzer(),
            AnalyzeDiffParams {
                call_edges: crate::diff_analysis::DiffCallEdges::ChangedFiles,
                base: None,
                target: Some(head.to_string()),
                include_tests: true,
            },
            &DiffAnalysisOptions::default(),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();

        assert_eq!(result.endpoints.target, head.to_string());
        assert_eq!(
            result
                .patch_symbols
                .edited
                .iter()
                .map(|pair| pair.after.name.as_str())
                .collect::<Vec<_>>(),
            vec!["Existing"],
            "the analyzer's project root is the repository that gets diffed"
        );
    }

    #[test]
    fn analyze_diff_entry_respects_explicit_test_symbols() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = Repository::init(root).unwrap();
        let signature = git2::Signature::now("Tester", "tester@example.com").unwrap();
        let mut parent = None;
        for value in [1, 2] {
            fs::write(
                root.join("sample_test.go"),
                format!("package sample\nfunc TestChanged() int {{ return {value} }}\n"),
            )
            .unwrap();
            let mut index = repo.index().unwrap();
            index.add_path(Path::new("sample_test.go")).unwrap();
            index.write().unwrap();
            let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
            let parents = parent
                .into_iter()
                .map(|oid| repo.find_commit(oid).unwrap())
                .collect::<Vec<_>>();
            parent = Some(
                repo.commit(
                    Some("HEAD"),
                    &signature,
                    &signature,
                    "commit",
                    &tree,
                    &parents.iter().collect::<Vec<_>>(),
                )
                .unwrap(),
            );
        }
        let analyzer = build_analyzer(
            root,
            &[PathBuf::from("sample_test.go")],
            &brokk_bifrost_core::retention_budget::RetentionBudget::new(1024 * 1024 * 1024),
        )
        .unwrap();
        let result = analyze_diff(
            analyzer.analyzer(),
            AnalyzeDiffParams {
                base: Some("HEAD~1".into()),
                target: Some("HEAD".into()),
                include_tests: true,
                ..Default::default()
            },
            &DiffAnalysisOptions::default(),
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert!(
            result
                .patch_symbols
                .edited
                .iter()
                .any(|pair| pair.after.name == "TestChanged"),
            "{result:?}"
        );
    }

    /// Snapshot trees can come from a host-supplied object directory, so the
    /// export refuses any entry name that would escape the revision root.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#1518: Pins rejection of empty, absolute, and parent-escaping names from a host-supplied Git tree"
    )]
    fn safe_tree_entry_path_rejects_names_that_escape_the_root() {
        assert_eq!(
            safe_tree_entry_path("pkg/inner/lib.go").unwrap(),
            PathBuf::from("pkg/inner/lib.go")
        );
        for name in ["", "../escape.go", "/absolute.go", "pkg/../../escape.go"] {
            assert!(
                safe_tree_entry_path(name).is_err(),
                "`{name}` must be rejected"
            );
        }
    }

    /// A read taken over an export is replayed without recomputation only while
    /// the export is a function of its tree. A pinned gitlink is an unknown
    /// listing omission whether or not the live checkout initialized it, so a
    /// tree holding one never answers from the tree alone.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11607: a gitlink's listing omission is pinned with its tree, independent of the live checkout"
    )]
    fn an_export_holding_a_gitlink_is_not_a_function_of_its_tree() {
        let temp = tempfile::tempdir().expect("temporary repository");
        let root = temp.path();
        let head = two_commit_repo(root);
        assert!(
            export_revision(root, "HEAD")
                .expect("export a plain tree")
                .is_function_of_tree()
        );
        let repo = Repository::open(root).unwrap();
        let mut index = repo.index().unwrap();
        index
            .add(&git2::IndexEntry {
                ctime: git2::IndexTime::new(0, 0),
                mtime: git2::IndexTime::new(0, 0),
                dev: 0,
                ino: 0,
                mode: 0o160000,
                uid: 0,
                gid: 0,
                file_size: 0,
                id: head,
                flags: 0,
                flags_extended: 0,
                path: b"vendored".to_vec(),
            })
            .unwrap();
        index.write().unwrap();
        let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
        let signature = git2::Signature::now("Tester", "tester@example.com").unwrap();
        let parent = repo.find_commit(head).unwrap();
        repo.commit(
            Some("HEAD"),
            &signature,
            &signature,
            "gitlink",
            &tree,
            &[&parent],
        )
        .unwrap();
        assert!(
            !export_revision(root, "HEAD")
                .expect("export a tree holding a gitlink")
                .is_function_of_tree()
        );
    }

    /// A whole-revision export analyzes through the primary repository's shared
    /// content-addressed cache, and the rows naming its self-deleting export
    /// directory are gone once the workspace drops. The parsed blob facts the
    /// same build published are keyed by content and stay: those are the asset
    /// the next request reuses.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2769: Builds a revision workspace through the shared cache, answers from it, and verifies ephemeral projection rows are released"
    )]
    fn a_revision_export_workspace_answers_and_then_drops_its_projection() {
        let temp = tempfile::tempdir().expect("temporary repository");
        let root = temp.path();
        two_commit_repo(root);

        let export = export_revision(root, "HEAD").expect("export HEAD");
        // Resolved while the export directory still exists: the identity
        // canonicalizes its root, exactly as the claim did.
        let export_identity = brokk_bifrost_core::gitblob::workspace_cache_identity(export.root());
        let workspace = export
            .build_workspace(
                root,
                AnalyzerConfig::default(),
                &brokk_bifrost_core::cancellation::CancellationToken::default(),
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .expect("revision workspace");

        let names = {
            let analyzer = workspace.workspace().analyzer();
            let _scope = AnalyzerQueryScope::new(analyzer);
            analyzer
                .all_declarations()
                .map(|unit| unit.fq_name())
                .collect::<BTreeSet<_>>()
        };
        assert!(
            names.iter().any(|name| name.ends_with("Existing")),
            "the export's analyzer must answer over the exported files: {names:?}"
        );

        drop(workspace);
        drop(export);

        let connection = rusqlite::Connection::open(
            brokk_bifrost_store::analyzer::store::analyzer_db_path(root),
        )
        .expect("open the shared analyzer cache");
        let workspaces: BTreeSet<String> = {
            let mut statement = connection
                .prepare("SELECT DISTINCT workspace_id FROM workspace_heads")
                .expect("prepare workspace listing");
            let rows = statement
                .query_map([], |row| row.get::<_, String>(0))
                .expect("query workspace listing");
            rows.map(|row| row.expect("read workspace id")).collect()
        };
        assert!(
            !workspaces.contains(&export_identity),
            "the export's workspace rows must not outlive it: {workspaces:?}"
        );
        let blobs: i64 = connection
            .query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get(0))
            .expect("count cached blobs");
        assert!(
            blobs > 0,
            "the export must have published its parsed blob facts to the shared cache"
        );
    }
}

#[cfg(test)]
mod revision_correspondence_tests {

    use brokk_bifrost_analysis::analyzer::correspondence::CorrespondenceLimits;

    use crate::diff_analysis::correspond_revisions;

    use brokk_bifrost_core::gitblob::test_repo;

    use brokk_bifrost_analysis::test_support::cache_row_count;
    use std::fs;
    use std::path::Path;

    /// A two-commit Go module whose second commit edits one function body and
    /// leaves the other file untouched, so the two revisions share a blob and
    /// differ in one.
    fn two_revision_repo(root: &Path) -> (String, String) {
        let repo = test_repo::init_repo(root);
        fs::write(root.join("go.mod"), "module repro\n\ngo 1.21\n").unwrap();
        fs::write(
            root.join("kept.go"),
            "package repro\n\nfunc Kept() int { return 1 }\n",
        )
        .unwrap();
        fs::write(
            root.join("edited.go"),
            "package repro\n\nfunc Edited() int { return 1 }\n",
        )
        .unwrap();
        let base = test_repo::commit_all(&repo, "base");
        fs::write(
            root.join("edited.go"),
            "package repro\n\nfunc Edited() int { return 2 }\n",
        )
        .unwrap();
        let head = test_repo::commit_all(&repo, "target");
        (base.to_string(), head.to_string())
    }

    #[test]
    fn go_revision_diff_base_prepares_resolution_and_preserves_graph() {
        use crate::diff_analysis::{RevisionAnalyzer, RevisionImage, Snapshot};
        use brokk_bifrost_analysis::CancellationToken;
        use brokk_bifrost_analysis::analyzer::Language;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionEnsureOutcome;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let repo = test_repo::init_repo(root);
        fs::write(
            root.join("go.mod"),
            "module example.test/revision\n\ngo 1.22\n",
        )
        .unwrap();
        fs::write(root.join("a.go"), "package revision\nfunc Target() int { return 1 }\nfunc Caller() int { return Target() }\n").unwrap();
        let base = test_repo::commit_all(&repo, "base");
        fs::write(root.join("a.go"), "package revision\nfunc Target() int { return 2 }\nfunc Caller() int { return Target() }\n").unwrap();
        let head = test_repo::commit_all(&repo, "head");
        let token = CancellationToken::new();
        let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
        let graph = |commit| {
            let image = RevisionImage::materialize(
                &repo,
                Snapshot::Commit(commit),
                None,
                &[],
                None,
                None,
                &token,
            )
            .unwrap();
            let revision =
                RevisionAnalyzer::build_with_budget(&image, None, None, &budget, &token).unwrap();
            let before = revision.workspace.pin_current_view(&token).unwrap();
            assert!(matches!(
                before
                    .analyzer()
                    .ensure_resolution_for_languages(&[Language::Go], &token, &token)
                    .unwrap(),
                ResolutionEnsureOutcome::NotPrepared { .. }
            ));
            assert!(matches!(
                revision
                    .workspace
                    .ensure_resolution_for_languages(&[Language::Go], &token, &token)
                    .unwrap(),
                ResolutionEnsureOutcome::Ready(_)
            ));
            let graph = crate::searchtools::usage_graph_with_cancellation(
                revision.analyzer(),
                crate::searchtools::UsageGraphParams {
                    include_same_owner: true,
                    include_tests: true,
                    paths: Some(vec!["a.go".to_string()]),
                    depth: 1,
                },
                token.clone(),
            );
            assert!(!graph.edges.is_empty(), "{graph:?}");
            serde_json::to_value(graph.edges).unwrap()
        };
        assert_eq!(graph(base), graph(head));
    }

    /// Both revision exports read and write the repository's shared cache, so a
    /// repeated comparison of the same pair parses nothing, and neither export
    /// directory leaves a workspace projection row behind.
    #[test]
    fn repeated_correspondence_parses_nothing_the_second_time() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let (base, head) = two_revision_repo(root);

        let cold = correspond_revisions(
            root,
            &base,
            &head,
            CorrespondenceLimits::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .expect("cold correspondence");
        let after_cold = cache_row_count(root, "blobs");
        let warm = correspond_revisions(
            root,
            &base,
            &head,
            CorrespondenceLimits::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .expect("warm correspondence");
        let after_warm = cache_row_count(root, "blobs");

        assert_eq!(
            cold.digest(),
            warm.digest(),
            "a warm comparison must answer exactly like the cold one"
        );
        assert!(
            after_cold > 0,
            "a cold comparison publishes both revisions' parsed blobs"
        );
        assert_eq!(
            after_cold, after_warm,
            "a warm comparison must publish no new blobs"
        );
        // Every workspace identity this comparison could have published names an
        // export directory that no longer exists.
        assert_eq!(0, cache_row_count(root, "workspace_heads"));
        assert_eq!(0, cache_row_count(root, "workspace_revisions"));
        assert_eq!(0, cache_row_count(root, "workspace_file_versions"));
    }

    use brokk_bifrost_test_macros::hardwon;
    /// A comparison that cannot open the repository's shared cache is a hard
    /// error, not a silently slower ephemeral rebuild of both revisions. This
    /// is the same contract `an_immutable_request_fails_when_the_shared_cache_cannot_be_opened`
    /// pins for `blast_radius`; the equality this test used to assert is
    /// covered by `repeated_correspondence_parses_nothing_the_second_time`.
    #[test]
    #[hardwon(
        "2b220df3e1ac: A cache-open failure must reach the caller and a later retry must recover"
    )]
    fn a_comparison_fails_when_the_shared_cache_cannot_be_opened() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let (base, head) = two_revision_repo(root);

        // Occupying the cache file's path with a directory is the portable way
        // to make the store refuse to open, which is what a read-only cache
        // location does in production.
        let db_path = brokk_bifrost_analysis::test_support::block_shared_analyzer_cache(root);

        let error = correspond_revisions(
            root,
            &base,
            &head,
            CorrespondenceLimits::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .expect_err("a blocked shared cache must fail the comparison, not downgrade it");
        brokk_bifrost_analysis::test_support::assert_shared_analyzer_cache_error(&error, &db_path);

        fs::remove_dir(&db_path).expect("unblock the cache path");
        correspond_revisions(
            root,
            &base,
            &head,
            CorrespondenceLimits::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .expect("persisted correspondence");
        assert!(
            cache_row_count(root, "blobs") > 0,
            "the unblocked run must have used the shared cache"
        );
    }

    #[test]
    fn revision_image_probe_exact_path_absence_handles_bounded_and_ignored_targets() {
        use crate::diff_analysis::{RevisionImage, Snapshot};
        use brokk_bifrost_core::analyzer::project::ProjectPathAbsence;
        use std::collections::BTreeSet;
        use std::path::Path;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let repo = git2::Repository::init(root).unwrap();
        let mut config = repo.config().unwrap();
        config.set_str("user.name", "Test").unwrap();
        config.set_str("user.email", "test@example.com").unwrap();

        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"rev_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "#[path = \"unproven.inc\"]\nmod inc;\npub fn f() {}\n",
        )
        .unwrap();
        let mut index = repo.index().unwrap();
        index
            .add_all(["*"], git2::IndexAddOption::DEFAULT, None)
            .unwrap();
        index.write().unwrap();
        let sig = repo.signature().unwrap();
        let tree_absent = repo.find_tree(index.write_tree().unwrap()).unwrap();
        let commit_absent = repo
            .commit(Some("HEAD"), &sig, &sig, "absent", &tree_absent, &[])
            .unwrap();

        // Second commit: add src/unproven.inc
        fs::write(root.join("src/unproven.inc"), "pub fn g() {}\n").unwrap();
        let mut index = repo.index().unwrap();
        index
            .add_all(["*"], git2::IndexAddOption::DEFAULT, None)
            .unwrap();
        index.write().unwrap();
        let tree_present = repo.find_tree(index.write_tree().unwrap()).unwrap();
        let parent_absent = repo.find_commit(commit_absent).unwrap();
        let commit_present = repo
            .commit(
                Some("HEAD"),
                &sig,
                &sig,
                "present",
                &tree_present,
                &[&parent_absent],
            )
            .unwrap();

        // Third commit: remove src/unproven.inc and ignore *.inc in .bifrostignore
        fs::remove_file(root.join("src/unproven.inc")).unwrap();
        fs::write(root.join(".bifrostignore"), "*.inc\n").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new(".bifrostignore")).unwrap();
        index.remove_path(Path::new("src/unproven.inc")).unwrap();
        index.write().unwrap();
        let tree_ignored = repo.find_tree(index.write_tree().unwrap()).unwrap();
        let parent_present = repo.find_commit(commit_present).unwrap();
        let commit_ignored = repo
            .commit(
                Some("HEAD"),
                &sig,
                &sig,
                "ignored",
                &tree_ignored,
                &[&parent_present],
            )
            .unwrap();

        let rust_langs = BTreeSet::from([brokk_bifrost_core::analyzer::Language::Rust]);
        let image_absent = RevisionImage::materialize_file_dependencies(
            &repo,
            Snapshot::Commit(commit_absent),
            &rust_langs,
            &[],
        )
        .unwrap();
        assert_eq!(
            image_absent
                .project()
                .0
                .probe_exact_path_absence(Path::new("src/unproven.inc")),
            ProjectPathAbsence::ProvenAbsent
        );

        let image_present = RevisionImage::materialize_file_dependencies(
            &repo,
            Snapshot::Commit(commit_present),
            &rust_langs,
            &[],
        )
        .unwrap();
        assert_eq!(
            image_present
                .project()
                .0
                .probe_exact_path_absence(Path::new("src/unproven.inc")),
            ProjectPathAbsence::PresentOrUnproven
        );

        let image_ignored = RevisionImage::materialize(
            &repo,
            Snapshot::Commit(commit_ignored),
            None,
            &[],
            None,
            None,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .unwrap();
        assert_eq!(
            image_ignored
                .project()
                .0
                .probe_exact_path_absence(Path::new("src/unproven.inc")),
            ProjectPathAbsence::PresentOrUnproven
        );
    }
}

#[cfg(test)]
mod selected_source_signature_tests {
    use super::{
        BodyRangeUnavailable, SymbolSnapshot, body_token_signature_for_bytes, symbol_snapshot_map,
    };
    use crate::result_incomplete::{ToolResultIncompleteReason, query_read_incomplete};
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer;
    use brokk_bifrost_analysis::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::Language;
    use brokk_bifrost_jvm_analysis::analyzer::java::adapter::JavaAdapter;
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::Arc;

    const DISK: &str = "class A {\n    int value() {\n        int total = 1;\n        return total + 99;\n    }\n}\n";
    const OVERLAY: &str = "class A {\n    int value() {\n        int total = 2;\n        return total + 41;\n    }\n}\n";

    /// An immutable tree-backed project over `root` holding exactly `files`,
    /// so selected bytes can differ from the physical checkout.
    fn image_project_at(
        root: &std::path::Path,
        files: &[(&str, &str)],
    ) -> Arc<dyn brokk_bifrost_core::analyzer::project::Project> {
        use brokk_bifrost_analysis::analyzer::tree_identity::HostExternalContext;
        use brokk_bifrost_analysis::analyzer::tree_identity::TreeScope;
        use brokk_bifrost_analysis::revision_input::image::RevisionImageProject;
        use brokk_bifrost_analysis::revision_input::image::RevisionObjectDatabase;
        use brokk_bifrost_analysis::revision_input::tree_builder::SyntheticTreeBuilder;
        use brokk_bifrost_analysis::revision_input::tree_builder::TreeChange;

        let objects = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).expect("object store"));
        let changes = files
            .iter()
            .map(|(path, source)| TreeChange::UpsertBytes {
                rel_path: std::path::PathBuf::from(path),
                bytes: source.as_bytes().to_vec(),
                mode: 0o100644,
            })
            .collect::<Vec<_>>();
        let tree = SyntheticTreeBuilder::build(&objects, None, &changes).expect("synthetic tree");
        Arc::new(
            RevisionImageProject::from_tree(
                objects,
                tree,
                root.to_path_buf(),
                TreeScope::Whole,
                HostExternalContext::default(),
                Vec::new(),
                None,
            )
            .expect("immutable project"),
        )
    }

    fn value_snapshot(
        symbols: &std::collections::BTreeMap<super::SymbolKey, SymbolSnapshot>,
    ) -> &SymbolSnapshot {
        symbols
            .values()
            .find(|snapshot| snapshot.symbol.name == "value")
            .expect("the fixture declares A.value")
    }

    #[test]
    #[hardwon(
        "#14869: a bad declaration byte range was indistinguishable from a trivial body, so absent signature coverage went unreported"
    )]
    fn bad_body_range_is_an_error_and_a_trivial_body_is_not() {
        let source = "fn f() {}\n\u{e9}\n";
        // A valid but trivial or empty body has no fuzzy signature, without error.
        assert!(matches!(
            body_token_signature_for_bytes(source, "f", 0, 9),
            Ok(None)
        ));
        assert!(matches!(
            body_token_signature_for_bytes(source, "f", 3, 3),
            Ok(None)
        ));
        // A range the source cannot address is an error, never a trivial body.
        let inside_utf8 = source.len() - 2;
        for (start, end) in [
            (0, source.len() + 1),
            (source.len() + 1, source.len() + 2),
            (5, 2),
            (inside_utf8, source.len()),
        ] {
            assert!(
                matches!(
                    body_token_signature_for_bytes(source, "f", start, end),
                    Err(BodyRangeUnavailable)
                ),
                "range {start}..{end}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#14869: diff signatures were read from the physical checkout instead of the endpoint's selected bytes"
    )]
    fn signature_uses_the_selected_bytes_not_the_physical_file() {
        let fixture = InlineTestProject::with_language(Language::Java)
            .file("src/A.java", DISK)
            .build();
        let selected = image_project_at(fixture.root(), &[("src/A.java", OVERLAY)]);
        let analyzer = TreeSitterAnalyzer::new(selected, JavaAdapter);

        let query = AnalyzerQueryScope::new(&analyzer);
        let symbols = symbol_snapshot_map(&analyzer, true);
        let signature = value_snapshot(&symbols)
            .token_sig
            .as_deref()
            .expect("the admitted selected body has a signature");
        assert!(signature.iter().any(|token| token == "41"), "{signature:?}");
        assert!(
            !signature.iter().any(|token| token == "99"),
            "{signature:?}"
        );
        assert!(query_read_incomplete(&query).is_empty());
    }

    #[test]
    #[hardwon(
        "#14869: a diff endpoint whose selected bytes no longer match its index reported a signature from other bytes"
    )]
    fn selected_bytes_that_differ_from_the_index_report_unavailable_signature_coverage() {
        let fixture = InlineTestProject::with_language(Language::Java)
            .file("src/A.java", DISK)
            .build();
        let file = fixture.file("src/A.java");
        let analyzer = TreeSitterAnalyzer::new(fixture.project_dyn(), JavaAdapter);
        // The checkout now serves bytes the generation did not index.
        file.write(OVERLAY).expect("save changed Java source");

        let query = AnalyzerQueryScope::new(&analyzer);
        let symbols = symbol_snapshot_map(&analyzer, true);
        assert!(value_snapshot(&symbols).token_sig.is_none());
        let incomplete = query_read_incomplete(&query);
        assert!(
            incomplete
                .iter()
                .any(|entry| entry.reason == ToolResultIncompleteReason::StructureUnavailable),
            "{incomplete:?}"
        );
    }
}

/// Recover a serialized symbol using its FQN and line span, then its signature
/// when the narrowest line span is shared by several declarations.
pub(crate) fn declaration_by_fqn_and_lines(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    fqn: &str,
    signature: &str,
    start_line: usize,
    end_line: usize,
) -> Option<CodeUnit> {
    let mut best_span = None;
    let mut candidates = Vec::new();
    for unit in analyzer
        .declarations(file)
        .into_iter()
        .filter(|unit| unit.fq_name() == fqn)
    {
        let Some(range) = analyzer
            .ranges(&unit)
            .into_iter()
            .find(|range| range.start_line <= start_line && range.end_line >= end_line)
        else {
            continue;
        };
        let span = range.end_line - range.start_line;
        if best_span.is_none_or(|best| span < best) {
            best_span = Some(span);
            candidates.clear();
        }
        if best_span == Some(span) {
            candidates.push(unit);
        }
    }
    if candidates.len() == 1 {
        return candidates.pop();
    }
    let mut matches = candidates.into_iter().filter(|unit| {
        analyzer
            .signatures(unit)
            .first()
            .cloned()
            .or_else(|| unit.signature().map(str::to_owned))
            .unwrap_or_default()
            == signature
    });
    let unit = matches.next()?;
    if matches.next().is_none() {
        Some(unit)
    } else {
        None
    }
}

#[cfg(test)]
mod line_identity_tests {
    use super::declaration_by_fqn_and_lines;
    use brokk_bifrost_analysis::{Language, test_support::no_host_jdk_config};
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#12545: same-line siblings need identity filtering and overloads need signature filtering"
    )]
    fn serialized_identity_and_signature_disambiguate_siblings_and_overloads() {
        let project = crate::inline_project::InlineTestProject::with_language(Language::Java)
            .file("Sample.java", "class Sample { void first() {} void second() {} void overloaded() {} void overloaded(int x) {} }\n")
            .build();
        let file = project.file("Sample.java");
        let workspace = project.workspace_analyzer(no_host_jdk_config());
        let analyzer = workspace.analyzer();
        let units = analyzer.declarations(&file);
        let first = units
            .iter()
            .find(|unit| unit.identifier() == "first")
            .unwrap();
        let second = units
            .iter()
            .find(|unit| unit.identifier() == "second")
            .unwrap();
        assert_eq!(
            declaration_by_fqn_and_lines(analyzer, &file, &first.fq_name(), "", 1, 1),
            Some(first.clone())
        );
        assert_eq!(
            declaration_by_fqn_and_lines(analyzer, &file, &second.fq_name(), "", 1, 1),
            Some(second.clone())
        );
        let overloads: Vec<_> = units
            .iter()
            .filter(|unit| unit.identifier() == "overloaded")
            .collect();
        assert_eq!(overloads.len(), 2);
        assert_eq!(overloads[0].fq_name(), overloads[1].fq_name());
        for unit in &overloads {
            let signature = analyzer
                .signatures(unit)
                .first()
                .cloned()
                .or_else(|| unit.signature().map(str::to_owned))
                .unwrap_or_default();
            assert!(!signature.is_empty());
            assert_eq!(
                declaration_by_fqn_and_lines(analyzer, &file, &unit.fq_name(), &signature, 1, 1),
                Some((*unit).clone())
            );
        }
        assert_eq!(
            declaration_by_fqn_and_lines(analyzer, &file, &overloads[0].fq_name(), "absent", 1, 1),
            None
        );
    }
}

#[cfg(all(test, unix))]
mod directory_link_walk_tests {
    use super::project_dir_file_paths;
    use brokk_bifrost_core::analyzer::project::FilesystemProject;
    use std::path::PathBuf;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22544: a directory link back to an ancestor looped the import-expansion walk"
    )]
    fn import_expansion_walk_ignores_links() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("pkg/sub")).unwrap();
        std::fs::write(root.join("pkg/a.go"), "package pkg\n").unwrap();
        std::fs::write(root.join("pkg/sub/b.go"), "package sub\n").unwrap();
        std::os::unix::fs::symlink("..", root.join("pkg/loop")).unwrap();
        std::os::unix::fs::symlink("a.go", root.join("pkg/alias.go")).unwrap();
        let project = FilesystemProject::new(&root).unwrap();

        let mut found = project_dir_file_paths(&project, std::path::Path::new("pkg"));
        found.sort();

        assert_eq!(
            found,
            [PathBuf::from("pkg/a.go"), PathBuf::from("pkg/sub/b.go")]
        );
    }
}

#[cfg(test)]
mod changed_lines_proof_tests {
    use super::{
        CallEdgeDiff, DiffCallEdges, build_analyzer, diff_call_edges,
        ensure_unambiguous_diff_attribution,
    };
    use crate::searchtools::UsageGraphResult;
    use crate::searchtools::scan_usages::usage_graph_at_lines;
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_core::cancellation::CancellationToken;
    use brokk_bifrost_test_macros::hardwon;
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    #[test]
    #[hardwon("#20583: a partial declaration read left edges attributed as unique")]
    fn read_gap_during_attribution_removes_edges() {
        let (_dir, workspace, mut graph, _) = proven_call();
        let analyzer = workspace.analyzer();
        let declarations = analyzer.all_declarations().inspect(|_| {
            analyzer.record_query_incomplete(super::QueryReadIncomplete::SemanticEvidenceGap(
                "missing declaration".into(),
            ));
        });
        super::ensure_unambiguous_attribution_among(analyzer, declarations, &mut graph);
        assert!(!graph.complete, "{graph:?}");
        assert!(
            graph
                .incomplete_reasons
                .iter()
                .any(|r| r.code == "read_incomplete")
        );
        assert!(graph.edges.is_empty());
    }

    #[test]
    #[hardwon("#20583: selected lines reported complete despite a Rust placement gap")]
    fn read_gap_in_selected_lines_reaches_call_analysis() {
        let project =
            crate::inline_project::InlineTestProject::with_language(super::Language::Rust)
                .file(
                    "Cargo.toml",
                    "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                )
                .file("src/lib.rs", "pub mod harness;\n")
                .file("src/harness.rs", "pub struct Marker;\n")
                .file("src/harness/mod.rs", "pub struct Marker;\n")
                .build();
        let files = [
            "Cargo.toml",
            "src/lib.rs",
            "src/harness.rs",
            "src/harness/mod.rs",
        ];
        let workspace = build_analyzer(
            project.root(),
            &files.map(PathBuf::from),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let graph = |file: &str| {
            usage_graph_at_lines(
                workspace.analyzer(),
                &BTreeMap::from([(file.to_string(), BTreeSet::from([1]))]),
                &CancellationToken::default(),
            )
        };
        let placed = graph("src/lib.rs");
        assert!(placed.complete, "{placed:?}");
        let gap = graph("src/harness.rs");
        assert!(!gap.complete, "{gap:?}");
        assert!(
            gap.incomplete_reasons
                .iter()
                .any(|r| r.code == "read_incomplete"),
            "{gap:?}"
        );
        let analysis =
            super::DiffCallAnalysis::from_graphs(DiffCallEdges::ChangedLines, &placed, &gap);
        assert!(matches!(analysis.status, super::DiffCallStatus::Incomplete));
        assert!(!analysis.target.unwrap().complete);
    }

    /// A workspace whose third line holds one proven call, with the graph of
    /// that line and the empty, complete graph of no lines at all.
    fn proven_call() -> (
        tempfile::TempDir,
        WorkspaceAnalyzer,
        UsageGraphResult,
        UsageGraphResult,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            "pub fn callee() -> i32 { 1 }\npub fn caller() -> i32 {\n    callee()\n}\n",
        )
        .unwrap();
        let workspace = build_analyzer(
            &root,
            &[PathBuf::from("Cargo.toml"), PathBuf::from("src/lib.rs")],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let graph = |lines: BTreeSet<usize>| {
            usage_graph_at_lines(
                workspace.analyzer(),
                &BTreeMap::from([("src/lib.rs".to_string(), lines)]),
                &CancellationToken::default(),
            )
        };
        let called = graph(BTreeSet::from([3]));
        assert_eq!(called.edges.len(), 1, "{called:?}");
        assert!(called.complete && called.edges[0].proven, "{called:?}");
        let empty = graph(BTreeSet::new());
        assert!(empty.complete && empty.edges.is_empty(), "{empty:?}");
        (dir, workspace, called, empty)
    }

    fn diff(
        before: &UsageGraphResult,
        after: &UsageGraphResult,
        scope: DiffCallEdges,
    ) -> CallEdgeDiff {
        diff_call_edges(
            before,
            after,
            &Default::default(),
            &Default::default(),
            scope,
        )
    }

    /// The line scope requires the edge's own proof, whatever the graphs say of
    /// their completeness; the full-file scope stays best effort.
    #[test]
    #[hardwon("#22653: line-scoped edge diffing never read an edge's proof")]
    fn only_a_proven_edge_makes_a_line_scoped_delta() {
        let (_dir, _workspace, mut called, empty) = proven_call();
        let deltas = |called: &UsageGraphResult, scope| {
            [
                diff(&empty, called, scope).deltas.len(),
                diff(called, &empty, scope).deltas.len(),
            ]
        };
        assert_eq!(deltas(&called, DiffCallEdges::ChangedLines), [1, 1]);
        called.edges[0].proven = false;
        assert_eq!(deltas(&called, DiffCallEdges::ChangedLines), [0, 0]);
        assert_eq!(deltas(&called, DiffCallEdges::ChangedFiles), [1, 1]);
    }

    #[test]
    #[hardwon("#22653: edges kept a patch-symbol attribution whose uniqueness check had failed")]
    fn a_failed_attribution_check_attributes_no_edge() {
        let (_dir, workspace, mut called, empty) = proven_call();
        ensure_unambiguous_diff_attribution(workspace.analyzer(), &mut called);
        assert!(called.complete && called.edges.len() == 1, "{called:?}");

        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        )
        .inject_declaration_read_failure_for_test("src/lib.rs");
        ensure_unambiguous_diff_attribution(workspace.analyzer(), &mut called);
        assert!(!called.complete);
        assert!(
            called.incomplete_reasons.iter().any(|reason| {
                reason.code == "query_failed"
                    && reason.message.contains("injected declaration read failure")
            }),
            "{called:?}"
        );
        assert!(called.edges.is_empty(), "{called:?}");
        for (before, after) in [(&empty, &called), (&called, &empty)] {
            let diff = diff(before, after, DiffCallEdges::ChangedLines);
            assert!(diff.deltas.is_empty() && diff.dependency_symbols.is_empty());
        }
    }

    /// The dependency symbols come from reads made after the graph is resolved.
    #[test]
    fn a_failed_symbol_read_leaves_the_line_graph_incomplete() {
        let (_dir, workspace, ..) = proven_call();
        for fails in [false, true] {
            let (graph, ()) = super::go_line_graph(
                &workspace,
                &BTreeMap::new(),
                &CancellationToken::default(),
                |analyzer, _, _| {
                    if fails {
                        analyzer.record_query_incomplete(super::QueryReadIncomplete::Cancelled);
                    }
                },
            );
            let codes = graph.incomplete_reasons.iter().map(|reason| &reason.code);
            assert!(codes.eq(fails.then_some("read_incomplete")), "{graph:?}");
            assert_eq!(graph.complete, !fails, "{graph:?}");
        }
    }

    #[test]
    #[hardwon("#22851: a lone CR shifted the analyzer lines a changed Git line selected")]
    fn a_git_line_selects_every_analyzer_line_it_overlaps() {
        let selected = |source: &str, lines: &[usize]| {
            super::analyzer_lines_of(source, lines.iter().copied().collect())
                .into_iter()
                .collect::<Vec<_>>()
        };
        for (source, git, analyzer) in [
            ("a\nb\nc\n", &[2, 3][..], &[2, 3][..]),
            ("a\r\nb\r\nc", &[1, 3], &[1, 3]),
            // One Git line, two analyzer lines, and every later line moves.
            ("fn a() { \r b() }\nc\n", &[1], &[1, 2]),
            ("fn a() { \r b() }\nc\n", &[2], &[3]),
            ("func A() { \r lib.B() }\nc", &[2], &[3]),
            // The CR that ends a Git line without its LF is a line of its own.
            ("a\r\r\nb\n", &[1], &[1, 2]),
            ("a\r\r\nb\n", &[2], &[3]),
        ] {
            assert_eq!(selected(source, git), analyzer, "{source:?} {git:?}");
        }
    }
}
