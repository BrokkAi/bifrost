//! The execution adapter between the query engine and the project-topology
//! model (#2448 slice 2: the row surface of the vocabulary slice 1 froze).
//!
//! Three row families live here, and all three are statements a build file
//! makes:
//!
//! * `build_target` -- one artifact the build declares, reached from a file
//!   through `target_of`.
//! * `source_set` -- one compilation input set, reached from a file through
//!   `source_set_of`.
//! * `topology_edge` -- one declared dependency between two targets of this
//!   workspace, reached from a target through `topology_edges_of`.
//!
//! Nothing here reads a path. `crate::analyzer::topology` is the single source
//! of truth for what the build declares, and the ownership relation this module
//! projects is the one its providers derived from build files. The path
//! heuristics in `brokk_bifrost_core::analyzer::test_paths` stay what they are
//! -- ranking inputs -- and are deliberately not a fallback here.
//!
//! Three honesty properties the rows are built to keep:
//!
//! * An empty answer is never silently a complete one. A workspace whose build
//!   model no provider could read reports
//!   [`CodeQueryDiagnosticCode::TopologyDerivationIncomplete`], so the response
//!   is incomplete and a policy cannot read "no declared dependency" off a
//!   build nobody could see.
//! * A file two declared source sets both claim produces no owner row and an
//!   explicit ambiguity diagnostic, rather than the first source set the walk
//!   reached.
//! * A file no build file claims, in a workspace whose build model *was* read
//!   in full, produces no row and no diagnostic. That is a proven absence and
//!   the only case in which one is publishable.
//!
//! Deliberately not stored: like the flow-state, rewrite-path and
//! control-relation families, these rows are derived on demand from the build
//! files already in the workspace and memoised per request. Nothing enters the
//! semantic IR, so no adapter version moves.

use super::DerivationExecutionCause;
use super::EXECUTION_DEPENDENT;
use super::results::{
    CodeQueryBuildTarget, CodeQueryDiagnostic, CodeQueryDiagnosticCode, CodeQueryDiagnosticImpact,
    CodeQueryFileTargetOwnership, CodeQueryResultRef, CodeQuerySourceSet, CodeQueryTopologyEdge,
    DetailedCodeQueryKey,
};
use crate::analyzer::languages::workspace_topology;
use crate::analyzer::topology::{
    FileOwnership, FileOwnershipState, TopologyAxis, TopologyCompleteness, TopologyEntity,
    TopologyEntityId, TopologyEntityKind, TopologyProvenanceKind, WorkspaceTopology,
};
use crate::analyzer::{IAnalyzer, Language, ProjectFile};
use crate::hash::HashSet;
use crate::path_utils::rel_path_string;
use brokk_bifrost_analysis::analyzer::semantic_model::DependencyEvidence;
use brokk_bifrost_analysis::analyzer::workspace_authority::{CaptureScopedMemo, memo_attribution};
use brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict;
use std::sync::Arc;

/// Per-request memo of the workspace's declared topology plus the diagnostics
/// already reported, so the build files are read once per query and one reason
/// is reported once.
///
/// The topology is a property of the workspace rather than of any one seed, so
/// unlike the per-procedure and per-file caches beside it this holds exactly
/// one derivation.
#[derive(Default)]
pub(super) struct TopologyTraversalCache {
    pub(super) reporting: TopologyReportingState,
    topology: CaptureScopedMemo<Option<TopologyMemo>>,
    /// The workspace's `rust-toolchain` evidence rows, read once per query
    /// for Rust build-configuration rows.
    pub(super) rust_toolchain: Option<Result<Arc<[DependencyEvidence]>, String>>,
    /// The execution dependences marked through this cache; the query joins it
    /// into its reuse verdict.
    pub(super) reuse: ReuseVerdict,
}

struct TopologyMemo {
    topology: Arc<WorkspaceTopology>,
    ownership_index: Option<FileOwnershipIndex>,
}

/// Sorted indices into one request's topology, charged to its query budget.
struct FileOwnershipIndex {
    claims: Vec<usize>,
    entities: Vec<usize>,
    _reservation: super::MemoryReservation,
}

impl FileOwnershipIndex {
    fn new(
        topology: &WorkspaceTopology,
        budget: &Arc<super::ExecutionMemoryBudget>,
        seeds: &mut super::SeedMemo,
    ) -> Result<Self, super::MemoryBudgetExceeded> {
        let count = topology.provider_ownership_claim_count();
        let entity_count = topology.entities().len();
        let bytes = count
            .saturating_mul(std::mem::size_of::<usize>())
            .saturating_add(entity_count.saturating_mul(std::mem::size_of::<usize>()));
        let mut reservation = super::MemoryReservation::new(Arc::clone(budget));
        super::reserve_query_bytes(seeds, &mut reservation, bytes)?;
        let mut claims = Vec::with_capacity(count);
        topology.push_provider_ownership_claim_indices(&mut claims);
        claims.sort_unstable_by(|a, b| {
            let (ap, ar) = topology.provider_ownership_claim(*a).unwrap();
            let (bp, br) = topology.provider_ownership_claim(*b).unwrap();
            ar.file.cmp(&br.file).then(ap.cmp(&bp)).then(a.cmp(b))
        });
        let mut entities: Vec<usize> = (0..entity_count).collect();
        entities.sort_unstable_by(|a, b| {
            topology.entities()[*a]
                .id()
                .cmp(topology.entities()[*b].id())
        });
        Ok(Self {
            claims,
            entities,
            _reservation: reservation,
        })
    }

    fn entity<'a>(
        &self,
        topology: &'a WorkspaceTopology,
        id: &TopologyEntityId,
    ) -> Option<&'a TopologyEntity> {
        let index = self
            .entities
            .binary_search_by(|index| topology.entities()[*index].id().cmp(id))
            .ok()?;
        Some(&topology.entities()[self.entities[index]])
    }
}

#[derive(Debug, Clone)]
pub(super) struct FileTargetOwnershipValue {
    pub(super) file: ProjectFile,
    pub(super) row: CodeQueryFileTargetOwnership,
}

impl FileTargetOwnershipValue {
    pub(super) fn detailed_key(&self) -> DetailedCodeQueryKey {
        DetailedCodeQueryKey::FileTargetOwnership {
            path: self.row.path.clone(),
            target_id: self.row.target_id.clone(),
        }
    }

    pub(super) fn result_ref(&self) -> CodeQueryResultRef {
        CodeQueryResultRef::FileTargetOwnership {
            path: self.row.path.clone(),
            target_id: self.row.target_id.clone(),
        }
    }
}

#[derive(Default)]
pub(super) struct TopologyReportingState {
    reported: HashSet<(String, &'static str)>,
}

impl TopologyTraversalCache {
    /// Read (or replay) the workspace's declared topology.
    pub(super) fn workspace(&mut self, analyzer: &dyn IAnalyzer) -> Arc<WorkspaceTopology> {
        if let Some(cached) = self.topology.read(&memo_attribution(analyzer), |topology| {
            topology.as_ref().map(|cached| {
                if cached.topology.provider_failed() {
                    analyzer.mark_execution_dependent();
                    self.reuse.join_in(EXECUTION_DEPENDENT);
                }
                Arc::clone(&cached.topology)
            })
        }) {
            return cached;
        }
        let derived = Arc::new(workspace_topology(analyzer));
        self.topology
            .read_mut(&memo_attribution(analyzer), |topology| {
                *topology = Some(TopologyMemo {
                    topology: Arc::clone(&derived),
                    ownership_index: None,
                })
            });
        derived
    }

    /// Report the workspace-level incompleteness one topology axis carries.
    ///
    /// Reported before any row is emitted, so a step that returns nothing still
    /// leaves the reason on the response. Two distinct reasons: the providers
    /// could not read the build model in full, and no registered provider
    /// answers this axis at all. Both make an absence claim unpublishable, and
    /// naming them apart is what tells "the build says nothing here" from
    /// "Bifrost has no reader for this build system".
    fn report_axis(
        &mut self,
        analyzer: &dyn IAnalyzer,
        topology: &WorkspaceTopology,
        axis: TopologyAxis,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) {
        if !topology.support().is_supported(axis) {
            self.report(
                "workspace",
                CodeQueryDiagnosticCode::TopologyDerivationIncomplete,
                "no registered build-model provider answers this topology axis",
                brokk_bifrost_core::bounded_prose!(
                    "no build model in this workspace declares the `{}` topology axis ({}), so \
                     the absence of a row is not evidence of an absent declaration",
                    axis.label(),
                    axis.description()
                ),
                diagnostics,
            );
            return;
        }
        if !topology.identity_collisions().is_empty() {
            self.report(
                "workspace",
                CodeQueryDiagnosticCode::TopologyDerivationIncomplete,
                "distinct topology entities share an identity",
                brokk_bifrost_core::bounded_prose!(
                    "conflicting topology identities {:?} and their dependent rows were withheld",
                    topology.identity_collisions()
                ),
                diagnostics,
            );
        }
        if !topology.completeness().is_complete() {
            let start = diagnostics.len();
            self.report(
                "workspace",
                CodeQueryDiagnosticCode::TopologyDerivationIncomplete,
                "the workspace's build model could not be read in full",
                brokk_bifrost_core::bounded_prose!(
                    "the declared project topology is incomplete, so the `{}` rows are not the \
                     whole set the build declares",
                    axis.label()
                ),
                diagnostics,
            );
            for diagnostic in &mut diagnostics[start..] {
                *diagnostic = super::QueryExecutionState::diagnostic(
                    analyzer,
                    diagnostic.clone(),
                    topology
                        .provider_failed()
                        .then_some(DerivationExecutionCause::Provider),
                );
            }
        }
    }

    /// Whether `subject` has not yet been reported for `family`; records it.
    pub(super) fn first_report(&mut self, subject: String, family: &'static str) -> bool {
        self.reporting.reported.insert((subject, family))
    }

    /// Report that the build model does not say which source set compiles one
    /// file.
    fn report_ambiguous_ownership(
        &mut self,
        file: &ProjectFile,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) {
        let path = rel_path_string(file);
        self.report(
            &path,
            CodeQueryDiagnosticCode::TopologyOwnershipAmbiguous,
            "more than one declared source set claims this file",
            brokk_bifrost_core::bounded_prose!(
                "more than one declared source set claims {path}, and the build model does not \
                 say which one compiles it, so no owner row is published for it"
            ),
            diagnostics,
        );
    }

    /// Report that the build model cannot say which build project compiles
    /// one file, or does not answer the requested axis for the build model
    /// that owns it. Either way the file's missing row is not an absence.
    fn report_unresolved_ownership(
        &mut self,
        file: &ProjectFile,
        detail: &'static str,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) {
        let path = rel_path_string(file);
        self.report(
            &path,
            CodeQueryDiagnosticCode::TopologyDerivationIncomplete,
            detail,
            brokk_bifrost_core::bounded_prose!(
                "{detail}: {path}, so no owner row is published for it"
            ),
            diagnostics,
        );
    }

    fn report(
        &mut self,
        subject: &str,
        code: CodeQueryDiagnosticCode,
        detail: &'static str,
        message: brokk_bifrost_core::bounded_output::BoundedProse,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) {
        if !self
            .reporting
            .reported
            .insert((subject.to_string(), detail))
        {
            return;
        }
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: super::DiagnosticOriginPaths::Global,
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
            ),
            related: Vec::new(),
            source: None,
            code,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            // A build file belongs to no analyzed language, and the topology is
            // a property of the workspace rather than of one language's
            // sources.
            language: Language::None.config_label(),
            message,
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        }));
    }
}

/// One topology entity row travelling through the pipeline.
///
/// The whole topology is held by `Arc` rather than the single entity: one query
/// commonly asks for the owner of every file in a module, and every row shares
/// it. `build_file` is the workspace file the entity's own provenance names,
/// resolved once here so the row's evidence anchor and its `build_file` column
/// cannot disagree.
#[derive(Debug, Clone)]
pub(super) struct TopologyEntityValue {
    pub(super) topology: Arc<WorkspaceTopology>,
    pub(super) entity: usize,
    pub(super) build_file: ProjectFile,
}

fn effective_completeness(
    row: TopologyCompleteness,
    topology: &WorkspaceTopology,
) -> TopologyCompleteness {
    row.meet(topology.completeness())
}

impl TopologyEntityValue {
    pub(super) fn row(&self) -> &TopologyEntity {
        &self.topology.entities()[self.entity]
    }

    pub(super) fn file(&self) -> &ProjectFile {
        &self.build_file
    }

    /// The row's own completeness: the entity's, met with the whole
    /// derivation's. A complete entity read out of an incomplete topology is
    /// still evidence about a build nobody saw all of.
    pub(super) fn completeness(&self) -> TopologyCompleteness {
        effective_completeness(self.row().completeness, &self.topology)
    }

    pub(super) fn key(&self) -> TopologyEntityKey {
        TopologyEntityKey {
            id: self.row().id().to_string(),
        }
    }
}

/// One declared dependency row travelling through the pipeline.
#[derive(Debug, Clone)]
pub(super) struct TopologyEdgeValue {
    pub(super) topology: Arc<WorkspaceTopology>,
    pub(super) edge: usize,
    /// The seed target's row identity, so `from_id` is the id of the very row
    /// this edge was expanded from rather than a second lookup that could
    /// disagree with it.
    pub(super) from_id: String,
    pub(super) build_file: ProjectFile,
}

impl TopologyEdgeValue {
    fn row(&self) -> &crate::analyzer::topology::TopologyEdge {
        &self.topology.edges()[self.edge]
    }

    pub(super) fn file(&self) -> &ProjectFile {
        &self.build_file
    }

    pub(super) fn completeness(&self) -> TopologyCompleteness {
        effective_completeness(self.row().completeness, &self.topology)
    }

    pub(super) fn key(&self) -> TopologyEdgeKey {
        TopologyEdgeKey {
            id: self.row().id(),
        }
    }
}

/// Dedup identity of a topology entity row: the entity's own stable id, so the
/// hundred files of one module expand to one target row rather than a hundred.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct TopologyEntityKey {
    pub(super) id: String,
}

/// Dedup identity of a topology edge row: the edge's own stable id, which
/// includes the build file that declares it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct TopologyEdgeKey {
    pub(super) id: String,
}

/// The build file one entity or edge is anchored to: the first build file its
/// own provenance names.
///
/// `None` means the producer recorded no justifying build file at all. That row
/// is not published: the topology module's own contract is that a fact no build
/// file justifies must not be recorded, and a row with no anchor could not be
/// published as a finding location anyway.
fn anchor_file(seed: &ProjectFile, build_file: Option<&std::path::Path>) -> Option<ProjectFile> {
    build_file.map(|path| seed.with_rel_path(path))
}

pub(super) fn file_target_ownership_of(
    cache: &mut TopologyTraversalCache,
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    budget: &Arc<super::ExecutionMemoryBudget>,
    seeds: &mut super::SeedMemo,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Result<Vec<FileTargetOwnershipValue>, super::MemoryBudgetExceeded> {
    let topology = cache.workspace(analyzer);
    let mut memo = std::mem::take(&mut cache.topology);
    let result = memo.read_mut(&memo_attribution(analyzer), |slot| {
        let entry = slot.as_mut().expect("workspace topology was just captured");
        if entry.ownership_index.is_none() {
            entry.ownership_index = Some(FileOwnershipIndex::new(&topology, budget, seeds)?);
        }
        Ok(file_target_ownership_indexed(
            cache,
            &topology,
            entry.ownership_index.as_ref().expect("index was built"),
            file,
            diagnostics,
        ))
    });
    cache.topology = memo;
    result
}

fn file_target_ownership_indexed(
    cache: &mut TopologyTraversalCache,
    topology: &WorkspaceTopology,
    index: &FileOwnershipIndex,
    file: &ProjectFile,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<FileTargetOwnershipValue> {
    let providers = topology.provider_contributions();
    if providers.is_empty() {
        cache.report_unresolved_ownership(file, "no build-model provider applies", diagnostics);
        return Vec::new();
    }
    if !topology.identity_collisions().is_empty() {
        let attributed = providers
            .iter()
            .any(|provider| provider.has_identity_collision);
        for provider in providers
            .iter()
            .filter(|provider| provider.has_identity_collision || !attributed)
        {
            let name = provider.provider.label();
            cache.report(name, CodeQueryDiagnosticCode::TopologyDerivationIncomplete,
                "build-model identity collision",
                brokk_bifrost_core::bounded_prose!("the {name} build model has colliding identities, so ownership absence is incomplete"), diagnostics);
        }
    }
    for provider in providers {
        let complete = provider.completeness.is_complete()
            && !provider.provider_failed
            && [
                TopologyAxis::FileOwnership,
                TopologyAxis::Targets,
                TopologyAxis::BuildProjects,
            ]
            .into_iter()
            .all(|axis| provider.support.is_supported(axis));
        if !complete {
            let name = provider.provider.label();
            cache.report(name, CodeQueryDiagnosticCode::TopologyDerivationIncomplete,
                "build-model provider incomplete",
                brokk_bifrost_core::bounded_prose!("the {name} build-model provider is incomplete or does not support file ownership, targets and build projects"), diagnostics);
        }
    }
    let start = index.claims.partition_point(|i| {
        topology
            .provider_ownership_claim(*i)
            .unwrap()
            .1
            .file
            .as_path()
            < file.rel_path()
    });
    let end = index.claims.partition_point(|i| {
        topology
            .provider_ownership_claim(*i)
            .unwrap()
            .1
            .file
            .as_path()
            <= file.rel_path()
    });
    let claims = &index.claims[start..end];
    let mut owner = None;
    let mut ambiguous = false;
    let mut unresolved = false;
    for &i in claims {
        let (p, claim) = topology.provider_ownership_claim(i).unwrap();
        match claim.state {
            FileOwnershipState::Owned => {
                if owner.is_some_and(|other| other != p) {
                    ambiguous = true;
                }
                owner = Some(p);
            }
            FileOwnershipState::Ambiguous => ambiguous = true,
            FileOwnershipState::Unresolved => unresolved = true,
            FileOwnershipState::Unknown => {}
        }
    }
    if ambiguous {
        cache.report_ambiguous_ownership(file, diagnostics);
        return Vec::new();
    }
    if unresolved {
        cache.report_unresolved_ownership(
            file,
            "the build model cannot establish ownership",
            diagnostics,
        );
        return Vec::new();
    }
    let Some(provider_idx) = owner else {
        return Vec::new();
    };
    let provider = &providers[provider_idx];
    if !provider.completeness.is_complete()
        || provider.provider_failed
        || [
            TopologyAxis::FileOwnership,
            TopologyAxis::Targets,
            TopologyAxis::BuildProjects,
        ]
        .into_iter()
        .any(|axis| !provider.support.is_supported(axis))
    {
        return Vec::new();
    }
    let mut rows = Vec::new();
    let mut invalid = false;
    for &i in claims {
        let (p, claim) = topology.provider_ownership_claim(i).unwrap();
        if p != provider_idx || claim.state != FileOwnershipState::Owned {
            continue;
        }
        let Some(target) = claim
            .target_id
            .as_ref()
            .and_then(|id| index.entity(topology, id))
        else {
            invalid = true;
            continue;
        };
        let Some(project) = target
            .owner_id
            .as_ref()
            .and_then(|id| index.entity(topology, id))
        else {
            invalid = true;
            continue;
        };
        if claim
            .target
            .as_ref()
            .is_some_and(|name| name != &target.name)
        {
            invalid = true;
            continue;
        }
        if let Some(source_set_id) = &claim.source_set_id {
            let Some(source_set) = index.entity(topology, source_set_id) else {
                invalid = true;
                continue;
            };
            if source_set.kind != TopologyEntityKind::SourceSet
                || source_set.owner_id.as_ref() != Some(target.id())
                || claim
                    .source_set
                    .as_ref()
                    .is_some_and(|name| name != &source_set.name)
                || !source_set.completeness.is_complete()
            {
                invalid = true;
                continue;
            }
        } else if claim.source_set.is_some() {
            invalid = true;
            continue;
        }
        let mut files = target
            .provenance
            .iter()
            .filter(|entry| entry.kind == TopologyProvenanceKind::ProjectDeclaration)
            .map(|entry| &entry.build_file);
        let Some(build_file) = files.next() else {
            invalid = true;
            continue;
        };
        if target.kind != TopologyEntityKind::Target
            || project.kind != TopologyEntityKind::BuildProject
            || !target.completeness.is_complete()
            || !project.completeness.is_complete()
            || files.any(|other| other != build_file)
        {
            invalid = true;
            continue;
        }
        let row = CodeQueryFileTargetOwnership {
            path: rel_path_string(file),
            target_id: target.id().to_string(),
            build_project_id: project.id().to_string(),
            build_file: rel_path_string(&file.with_rel_path(build_file)),
        };
        if !rows
            .iter()
            .any(|existing: &FileTargetOwnershipValue| existing.row == row)
        {
            rows.push(FileTargetOwnershipValue {
                file: file.clone(),
                row,
            });
        }
    }
    if invalid {
        cache.report_unresolved_ownership(
            file,
            "the build owner or its provenance is missing or ambiguous",
            diagnostics,
        );
        return Vec::new();
    }
    rows.sort_unstable_by(|a, b| {
        (&a.row.target_id, &a.row.build_project_id, &a.row.build_file).cmp(&(
            &b.row.target_id,
            &b.row.build_project_id,
            &b.row.build_file,
        ))
    });
    rows
}

/// The `build_target` rows of one file: the target the build says compiles it.
///
/// At most one row, because the ownership relation names at most one target. A
/// file the build model does not resolve produces no row and, when the reason
/// is ambiguity or unread build evidence, a diagnostic that says which.
pub(super) fn build_targets_of_file(
    cache: &mut TopologyTraversalCache,
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<TopologyEntityValue> {
    entities_owned_by_file(
        cache,
        analyzer,
        file,
        TopologyAxis::Targets,
        TopologyEntityKind::Target,
        |owner| owner.target_id,
        diagnostics,
    )
}

/// The `source_set` rows of one file: the compilation input set the build says
/// it belongs to.
pub(super) fn source_sets_of_file(
    cache: &mut TopologyTraversalCache,
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<TopologyEntityValue> {
    entities_owned_by_file(
        cache,
        analyzer,
        file,
        TopologyAxis::SourceSets,
        TopologyEntityKind::SourceSet,
        |owner| owner.source_set_id,
        diagnostics,
    )
}

fn entities_owned_by_file(
    cache: &mut TopologyTraversalCache,
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    axis: TopologyAxis,
    kind: TopologyEntityKind,
    select_owner: impl FnOnce(FileOwnership) -> Option<TopologyEntityId>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<TopologyEntityValue> {
    let topology = cache.workspace(analyzer);
    cache.report_axis(analyzer, &topology, axis, diagnostics);
    let ownership = topology.ownership_of(file.rel_path());
    let Some(name) = owner_name(cache, file, &ownership, select_owner, diagnostics) else {
        return Vec::new();
    };
    entity_rows(&topology, kind, name, file)
}

/// The declared name of one file's owner on one axis, or nothing plus the
/// reason.
///
/// `Ambiguous` is the case worth naming: it is a build model that declares two
/// claimants and does not resolve them, which is different in kind from a file
/// nothing claims. `Unresolved`, and an owned file whose build model does not
/// answer this axis, are incomplete answers rather than absences.
fn owner_name(
    cache: &mut TopologyTraversalCache,
    file: &ProjectFile,
    ownership: &FileOwnership,
    axis: impl FnOnce(FileOwnership) -> Option<TopologyEntityId>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Option<TopologyEntityId> {
    match ownership.state {
        FileOwnershipState::Ambiguous => {
            cache.report_ambiguous_ownership(file, diagnostics);
            None
        }
        FileOwnershipState::Unresolved => {
            cache.report_unresolved_ownership(
                file,
                "the build model cannot say which build project compiles this file",
                diagnostics,
            );
            None
        }
        FileOwnershipState::Unknown => None,
        FileOwnershipState::Owned => {
            let owner = axis(ownership.clone());
            if owner.is_none() {
                cache.report_unresolved_ownership(
                    file,
                    "the build model that owns this file does not answer this topology axis",
                    diagnostics,
                );
            }
            owner
        }
    }
}

fn entity_rows(
    topology: &Arc<WorkspaceTopology>,
    kind: TopologyEntityKind,
    id: TopologyEntityId,
    seed: &ProjectFile,
) -> Vec<TopologyEntityValue> {
    topology
        .entities()
        .iter()
        .enumerate()
        .filter(|(_, entity)| entity.kind == kind && entity.id() == &id)
        .filter_map(|(index, entity)| {
            Some(TopologyEntityValue {
                topology: Arc::clone(topology),
                entity: index,
                build_file: anchor_file(
                    seed,
                    entity
                        .provenance
                        .first()
                        .map(|entry| entry.build_file.as_path()),
                )?,
            })
        })
        .collect()
}

/// The `topology_edge` rows one target declares: every dependency whose
/// depending end is this target.
pub(super) fn topology_edges_of_target(
    analyzer: &dyn IAnalyzer,
    cache: &mut TopologyTraversalCache,
    target: &TopologyEntityValue,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<TopologyEdgeValue> {
    cache.report_axis(
        analyzer,
        &target.topology,
        TopologyAxis::TargetDependencies,
        diagnostics,
    );
    if !target
        .topology
        .entity_support(target.entity)
        .is_supported(TopologyAxis::TargetDependencies)
    {
        // The workspace axis is a union; another provider supporting it does
        // not certify the dependency edges of this target's build model.
        if target
            .topology
            .support()
            .is_supported(TopologyAxis::TargetDependencies)
        {
            cache.report(
                target.row().id().as_str(),
                CodeQueryDiagnosticCode::TopologyDerivationIncomplete,
                "the target's build model does not answer this topology axis",
                brokk_bifrost_core::bounded_prose!(
                    "the build model declaring target {} does not answer the `target_dependencies` topology axis, so the absence of an edge is not evidence of an absent declaration",
                    target.row().name
                ),
                diagnostics,
            );
        }
        return Vec::new();
    }
    let from_id = target.row().id();
    target
        .topology
        .edges()
        .iter()
        .enumerate()
        .filter(|(_, edge)| &edge.from_id == from_id)
        .filter_map(|(index, edge)| {
            Some(TopologyEdgeValue {
                topology: Arc::clone(&target.topology),
                edge: index,
                from_id: from_id.to_string(),
                build_file: anchor_file(target.file(), edge.anchor())?,
            })
        })
        .collect()
}

/// The public projection of one `source_set` row.
pub(super) fn public_source_set(value: &TopologyEntityValue) -> CodeQuerySourceSet {
    let entity = value.row();
    debug_assert_eq!(
        entity.kind,
        TopologyEntityKind::SourceSet,
        "a source_set row projects a source-set entity"
    );
    CodeQuerySourceSet {
        id: entity.id().to_string(),
        name: entity.name.clone(),
        target_id: owner_entity_id(&value.topology, TopologyEntityKind::Target, entity),
        build_file: rel_path_string(value.file()),
        completeness: value.completeness().label(),
    }
}

/// The public projection of one `build_target` row.
pub(super) fn public_build_target(value: &TopologyEntityValue) -> CodeQueryBuildTarget {
    let entity = value.row();
    debug_assert_eq!(
        entity.kind,
        TopologyEntityKind::Target,
        "a build_target row projects a target entity"
    );
    CodeQueryBuildTarget {
        id: entity.id().to_string(),
        name: entity.name.clone(),
        build_project_id: owner_entity_id(
            &value.topology,
            TopologyEntityKind::BuildProject,
            entity,
        ),
        build_file: rel_path_string(value.file()),
        completeness: value.completeness().label(),
    }
}

/// The public projection of one `topology_edge` row.
pub(super) fn public_topology_edge(value: &TopologyEdgeValue) -> CodeQueryTopologyEdge {
    let edge = value.row();
    CodeQueryTopologyEdge {
        id: edge.id(),
        from_id: value.from_id.clone(),
        // The depended-on end is resolved through the entity table rather than
        // assumed: a build model may declare a dependency on a coordinate it
        // does not also declare as a target of this workspace, and an id that
        // joins to no row would be worse than an absent one.
        to_id: value
            .topology
            .entity_by_id(&edge.to_id)
            .filter(|entity| entity.kind == TopologyEntityKind::Target)
            .map(|entity| entity.id().to_string()),
        from_name: edge.from.clone(),
        to_name: edge.to.clone(),
        scope: edge.kind.label(),
        build_file: rel_path_string(value.file()),
        completeness: value.completeness().label(),
    }
}

/// The identity of the entity that owns `entity` on one kind axis, where the
/// build model declares one and the topology also carries that entity.
fn owner_entity_id(
    topology: &WorkspaceTopology,
    kind: TopologyEntityKind,
    entity: &TopologyEntity,
) -> Option<String> {
    let owner = entity.owner_id.as_ref()?;
    topology
        .entity_by_id(owner)
        .filter(|entity| entity.kind == kind)
        .map(|entity| entity.id().to_string())
}

pub(super) fn source_set_key(value: &TopologyEntityValue) -> DetailedCodeQueryKey {
    let entity = value.row();
    DetailedCodeQueryKey::SourceSet {
        id: entity.id().to_string(),
        name: entity.name.clone(),
    }
}

pub(super) fn build_target_key(value: &TopologyEntityValue) -> DetailedCodeQueryKey {
    let entity = value.row();
    DetailedCodeQueryKey::BuildTarget {
        id: entity.id().to_string(),
        name: entity.name.clone(),
    }
}

pub(super) fn topology_edge_key(value: &TopologyEdgeValue) -> DetailedCodeQueryKey {
    let edge = value.row();
    DetailedCodeQueryKey::TopologyEdge {
        id: edge.id(),
        from_name: edge.from.clone(),
        to_name: edge.to.clone(),
        scope: edge.kind.label().to_string(),
    }
}

pub(super) fn source_set_ref(value: &TopologyEntityValue) -> CodeQueryResultRef {
    let public = public_source_set(value);
    CodeQueryResultRef::SourceSet {
        id: public.id,
        path: public.build_file,
        name: public.name,
    }
}

pub(super) fn build_target_ref(value: &TopologyEntityValue) -> CodeQueryResultRef {
    let public = public_build_target(value);
    CodeQueryResultRef::BuildTarget {
        id: public.id,
        path: public.build_file,
        name: public.name,
    }
}

pub(super) fn topology_edge_ref(value: &TopologyEdgeValue) -> CodeQueryResultRef {
    let public = public_topology_edge(value);
    CodeQueryResultRef::TopologyEdge {
        id: public.id,
        path: public.build_file,
        from_name: public.from_name,
        to_name: public.to_name,
        scope: public.scope,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::topology::{
        DependencyScope, TargetKindTag, TopologyBuildSystem, TopologyDefiningLocation,
        TopologyEdge, TopologyEntityAttributes, TopologyProvenance, TopologyProvenanceKind,
        TopologySupport,
    };
    use std::path::PathBuf;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21011: definite multiple owners differ from ambiguous ownership"
    )]
    fn file_ownership_keeps_multiple_definite_targets_and_refuses_gaps() {
        use crate::analyzer::topology::TopologyProvider;
        let directory = tempfile::tempdir().unwrap();
        let analyzer = crate::analyzer::JavascriptAnalyzer::from_project(
            crate::analyzer::TestProject::new(directory.path().to_path_buf(), Language::JavaScript),
        );
        let file = seed_file();
        let project = TopologyEntity::project(
            TopologyBuildSystem::Maven,
            None,
            "project",
            TopologyEntityAttributes {
                kind: TopologyEntityKind::BuildProject,
                name: "project".into(),
                owner_id: None,
                root: Some("project".into()),
                provenance: vec![],
                completeness: TopologyCompleteness::Complete,
            },
        )
        .unwrap();
        let make_target = |tag| {
            TopologyEntity::new(
                TopologyBuildSystem::Maven,
                &TopologyDefiningLocation::Target {
                    project_id: project.id().clone(),
                    target_kind: tag,
                },
                "",
                TopologyEntityAttributes {
                    kind: TopologyEntityKind::Target,
                    name: "project".into(),
                    owner_id: Some(project.id().clone()),
                    root: Some("project".into()),
                    provenance: vec![TopologyProvenance::new(
                        "pom.xml",
                        TopologyProvenanceKind::ProjectDeclaration,
                    )],
                    completeness: TopologyCompleteness::Complete,
                },
            )
            .unwrap()
        };
        let first = make_target(TargetKindTag::Default);
        let second = target("other", None, TopologyCompleteness::Complete);
        let other_project = TopologyEntity::project(
            TopologyBuildSystem::Maven,
            None,
            "other",
            TopologyEntityAttributes {
                kind: TopologyEntityKind::BuildProject,
                name: "other".into(),
                owner_id: None,
                root: Some("other".into()),
                provenance: vec![],
                completeness: TopologyCompleteness::Complete,
            },
        )
        .unwrap();
        let claim = |target: &TopologyEntity| FileOwnership {
            file: file.rel_path().to_path_buf(),
            source_set: None,
            target: Some(target.name.clone()),
            source_set_id: None,
            target_id: Some(target.id().clone()),
            state: FileOwnershipState::Owned,
        };
        let support = TopologySupport::NONE
            .supported(TopologyAxis::FileOwnership)
            .supported(TopologyAxis::Targets)
            .supported(TopologyAxis::BuildProjects);
        let make = |ownership, entities| {
            WorkspaceTopology::fold_providers([(
                TopologyProvider::Jvm,
                &support,
                WorkspaceTopology::new(
                    entities,
                    vec![],
                    ownership,
                    support.clone(),
                    TopologyCompleteness::Complete,
                ),
            )])
        };
        let run = |topology, limit| {
            let mut cache = TopologyTraversalCache::default();
            cache
                .topology
                .read_mut(&memo_attribution(&analyzer), |slot| {
                    *slot = Some(TopologyMemo {
                        topology: Arc::new(topology),
                        ownership_index: None,
                    })
                });
            let mut diagnostics = Vec::new();
            let budget = super::super::ExecutionMemoryBudget::new(limit, None);
            let rows = file_target_ownership_of(
                &mut cache,
                &analyzer,
                &file,
                &budget,
                &mut super::super::SeedMemo::default(),
                &mut diagnostics,
            );
            if limit == 0 {
                assert!(matches!(
                    rows,
                    Err(super::super::MemoryBudgetExceeded { .. })
                ));
                (Vec::new(), diagnostics)
            } else {
                (rows.unwrap(), diagnostics)
            }
        };
        let claims = vec![claim(&first), claim(&second)];
        let entities = vec![
            project.clone(),
            first.clone(),
            other_project.clone(),
            second.clone(),
        ];
        let (rows, diagnostics) = run(make(claims.clone(), entities.clone()), usize::MAX);
        assert_eq!(rows.len(), 2, "{diagnostics:?}");
        assert_ne!(rows[0].row.target_id, rows[1].row.target_id);
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        let ordered: Vec<_> = rows.iter().map(|row| row.row.target_id.clone()).collect();
        let (reversed, diagnostics) = run(
            make(claims.iter().cloned().rev().collect(), entities.clone()),
            usize::MAX,
        );
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        assert_eq!(
            ordered,
            reversed
                .iter()
                .map(|row| row.row.target_id.clone())
                .collect::<Vec<_>>()
        );
        let mut conflicting = claims[0].clone();
        conflicting.target = Some("wrong target".into());
        let (rows, diagnostics) = run(
            make(vec![claims[0].clone(), conflicting], entities.clone()),
            usize::MAX,
        );
        assert!(rows.is_empty());
        assert!(
            diagnostics
                .iter()
                .any(|d| d.code == CodeQueryDiagnosticCode::TopologyDerivationIncomplete)
        );
        let cross_provider = WorkspaceTopology::fold_providers([
            (
                TopologyProvider::Jvm,
                &support,
                WorkspaceTopology::new(
                    vec![project.clone(), first.clone()],
                    vec![],
                    vec![claims[0].clone()],
                    support.clone(),
                    TopologyCompleteness::Complete,
                ),
            ),
            (
                TopologyProvider::Composer,
                &support,
                WorkspaceTopology::new(
                    vec![other_project.clone(), second.clone()],
                    vec![],
                    vec![claims[1].clone()],
                    support.clone(),
                    TopologyCompleteness::Complete,
                ),
            ),
        ]);
        let (rows, diagnostics) = run(cross_provider, usize::MAX);
        assert!(rows.is_empty());
        assert!(
            diagnostics
                .iter()
                .any(|d| d.code == CodeQueryDiagnosticCode::TopologyOwnershipAmbiguous)
        );
        let (rows, diagnostics) = run(
            make(
                vec![FileOwnership::unowned(
                    file.rel_path(),
                    FileOwnershipState::Ambiguous,
                )],
                entities.clone(),
            ),
            usize::MAX,
        );
        assert!(rows.is_empty());
        assert!(
            diagnostics
                .iter()
                .any(|d| d.code == CodeQueryDiagnosticCode::TopologyOwnershipAmbiguous)
        );
        let (rows, diagnostics) = run(
            make(claims.clone(), vec![first.clone(), second.clone()]),
            usize::MAX,
        );
        assert!(rows.is_empty());
        assert!(
            diagnostics
                .iter()
                .any(|d| d.code == CodeQueryDiagnosticCode::TopologyDerivationIncomplete)
        );
        let (rows, diagnostics) = run(
            make(vec![claims[0].clone()], vec![project.clone()]),
            usize::MAX,
        );
        assert!(rows.is_empty());
        assert!(
            diagnostics
                .iter()
                .any(|d| d.code == CodeQueryDiagnosticCode::TopologyDerivationIncomplete)
        );
        let mut missing_provenance = first.clone();
        missing_provenance.provenance.clear();
        let (rows, diagnostics) = run(
            make(
                vec![claims[0].clone()],
                vec![project.clone(), missing_provenance],
            ),
            usize::MAX,
        );
        assert!(rows.is_empty());
        assert!(
            diagnostics
                .iter()
                .any(|d| d.code == CodeQueryDiagnosticCode::TopologyDerivationIncomplete)
        );
        let mut collision = first.clone();
        collision.provenance.push(TopologyProvenance::new(
            "other.xml",
            TopologyProvenanceKind::ProjectDeclaration,
        ));
        let (rows, diagnostics) = run(
            make(
                vec![claims[0].clone()],
                vec![project.clone(), first.clone(), collision.clone()],
            ),
            usize::MAX,
        );
        assert!(rows.is_empty());
        assert!(
            diagnostics
                .iter()
                .any(|d| d.code == CodeQueryDiagnosticCode::TopologyDerivationIncomplete)
        );
        let mixed = WorkspaceTopology::fold_providers([
            (
                TopologyProvider::Composer,
                &support,
                WorkspaceTopology::new(
                    vec![other_project.clone(), second.clone()],
                    vec![],
                    vec![claims[1].clone()],
                    support.clone(),
                    TopologyCompleteness::Complete,
                ),
            ),
            (
                TopologyProvider::Jvm,
                &support,
                WorkspaceTopology::new(
                    vec![project.clone(), first.clone(), collision.clone()],
                    vec![],
                    vec![claims[0].clone()],
                    support.clone(),
                    TopologyCompleteness::Complete,
                ),
            ),
        ]);
        let (rows, diagnostics) = run(mixed, usize::MAX);
        assert_eq!(rows.len(), 1, "{diagnostics:?}");
        assert!(
            diagnostics
                .iter()
                .any(|d| d.message.as_str().contains("JVM"))
        );
        assert!(
            !diagnostics
                .iter()
                .any(|d| d.message.as_str().contains("Composer"))
        );
        // #21011: reconciliation must not erase the attributed claims used by the relational query.
        let contribution = |rows: Vec<FileOwnership>, items: Vec<TopologyEntity>| {
            WorkspaceTopology::new(
                items,
                vec![],
                rows,
                support.clone(),
                TopologyCompleteness::Complete,
            )
        };
        let fold = |a, b| {
            WorkspaceTopology::fold_providers([
                (TopologyProvider::Cargo, &support, a),
                (TopologyProvider::Composer, &support, b),
            ])
        };
        let owned_unresolved = fold(
            contribution(vec![claims[0].clone()], entities.clone()),
            contribution(
                vec![FileOwnership::unowned(
                    file.rel_path(),
                    FileOwnershipState::Unresolved,
                )],
                vec![],
            ),
        );
        assert_eq!(
            owned_unresolved.ownership_of(file.rel_path()).state,
            FileOwnershipState::Ambiguous
        );
        let (rows, diagnostics) = run(owned_unresolved, usize::MAX);
        assert!(rows.is_empty());
        assert!(
            diagnostics
                .iter()
                .any(|d| d.code == CodeQueryDiagnosticCode::TopologyDerivationIncomplete)
        );
        assert!(
            !diagnostics
                .iter()
                .any(|d| d.code == CodeQueryDiagnosticCode::TopologyOwnershipAmbiguous)
        );

        let unknowns = fold(
            contribution(vec![FileOwnership::unknown(file.rel_path())], vec![]),
            contribution(vec![FileOwnership::unknown(file.rel_path())], vec![]),
        );
        assert_eq!(
            unknowns.ownership_of(file.rel_path()).state,
            FileOwnershipState::Unknown
        );
        let (rows, diagnostics) = run(unknowns, usize::MAX);
        assert!(rows.is_empty());
        assert!(diagnostics.is_empty(), "{diagnostics:?}");

        let identical = fold(
            contribution(
                vec![claims[0].clone()],
                vec![project.clone(), first.clone()],
            ),
            contribution(vec![claims[0].clone()], vec![]),
        );
        assert_eq!(
            identical.ownership_of(file.rel_path()).state,
            FileOwnershipState::Owned
        );
        let (rows, diagnostics) = run(identical, usize::MAX);
        assert!(rows.is_empty());
        assert!(
            diagnostics
                .iter()
                .any(|d| d.code == CodeQueryDiagnosticCode::TopologyOwnershipAmbiguous)
        );

        let collision_across = WorkspaceTopology::fold_providers([
            (
                TopologyProvider::Cargo,
                &support,
                contribution(
                    vec![claims[0].clone()],
                    vec![project.clone(), first.clone()],
                ),
            ),
            (
                TopologyProvider::Composer,
                &support,
                contribution(
                    vec![claims[1].clone()],
                    vec![other_project.clone(), second.clone()],
                ),
            ),
            (
                TopologyProvider::Jvm,
                &support,
                contribution(vec![], vec![collision]),
            ),
        ]);
        assert_eq!(
            collision_across.ownership_of(file.rel_path()).state,
            FileOwnershipState::Ambiguous
        );
        let (rows, diagnostics) = run(collision_across, usize::MAX);
        assert_eq!(rows.len(), 1, "{diagnostics:?}");
        assert_eq!(rows[0].row.target_id.as_str(), second.id().as_str());
        assert!(diagnostics.iter().any(|d| d.code
            == CodeQueryDiagnosticCode::TopologyDerivationIncomplete
            && d.message.as_str().contains("Cargo")));
        assert!(
            !diagnostics
                .iter()
                .any(|d| d.message.as_str().contains("Composer"))
        );
        let (rows, diagnostics) = run(make(claims, entities), 0);
        assert!(rows.is_empty());
        assert!(diagnostics.is_empty());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21011: an ownership-index budget refusal stops the entire multi-file step"
    )]
    fn file_target_ownership_budget_stops_multi_file_step() {
        use super::super::tests::inline_project::InlineTestProject;
        use super::super::{
            CodeQueryExecutionLimits, execute_code_query_detailed_eager_index_workspace,
        };
        use crate::analyzer::AnalyzerConfig;
        use crate::structural::CodeQuery;
        let mut fixture = InlineTestProject::with_language(Language::Php).file(
            "composer.json",
            r#"{"name":"sample/app","autoload":{"psr-4":{"App\\":"src/"}}}"#,
        );
        for i in 0..3 {
            fixture = fixture.file(
                format!("src/Selected{i}.php"),
                "<?php function selected() { receive(); }
",
            );
        }
        for i in 0..4000 {
            fixture = fixture.file(
                format!("src/Other{i}.php"),
                "<?php
",
            );
        }
        let project = fixture.build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
        let source = "(file-of (language php (call :callee (name \"receive\"))))";
        let selected = CodeQuery::from_sexp(source).unwrap();
        let baseline = execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &flow,
            &selected,
            CodeQueryExecutionLimits::default(),
            None,
        );
        assert_eq!(baseline.result.results.len(), 3, "{:?}", baseline.result);
        let query = CodeQuery::from_sexp(&format!("(file-target-ownership-of {source})")).unwrap();
        let mut witness = None;
        for cap in [4096, 8192, 16384, 32768, 65536, 131072, 262144] {
            let result = execute_code_query_detailed_eager_index_workspace(
                &workspace,
                &flow,
                &query,
                CodeQueryExecutionLimits {
                    max_pipeline_bytes: cap,
                    ..CodeQueryExecutionLimits::default()
                },
                None,
            );
            if result.result.diagnostics.semantic().iter().any(|d| {
                d.exhausted_roots
                    .iter()
                    .any(|root| root.stage.as_deref() == Some("file_target_ownership_of"))
            }) {
                witness = Some(result);
                break;
            }
        }
        let result = witness.expect("budget must reach and refuse the ownership index");
        assert!(result.result.truncated);
        assert!(result.result.results.is_empty());
        assert_eq!(
            result
                .result
                .diagnostics
                .iter()
                .filter(|d| d.code() == CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted)
                .count(),
            1
        );
        assert!(
            !result
                .result
                .diagnostics
                .iter()
                .any(|d| d.code() == CodeQueryDiagnosticCode::TopologyDerivationIncomplete)
        );
        assert!(matches!(
            result.reuse,
            brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(_)
        ));
    }

    fn target(
        name: &str,
        owner: Option<&str>,
        completeness: TopologyCompleteness,
    ) -> TopologyEntity {
        let project = TopologyEntity::project(
            TopologyBuildSystem::Maven,
            None,
            owner.unwrap_or(name),
            TopologyEntityAttributes {
                kind: TopologyEntityKind::BuildProject,
                name: owner.unwrap_or(name).to_owned(),
                owner_id: None,
                root: Some(PathBuf::from(name)),
                provenance: vec![],
                completeness,
            },
        )
        .unwrap();
        let location = TopologyDefiningLocation::Target {
            project_id: project.id().clone(),
            target_kind: TargetKindTag::Default,
        };
        TopologyEntity::new(
            TopologyBuildSystem::Maven,
            &location,
            "",
            TopologyEntityAttributes {
                kind: TopologyEntityKind::Target,
                name: name.to_owned(),
                owner_id: Some(project.id().clone()),
                root: Some(PathBuf::from(name)),
                provenance: vec![TopologyProvenance::new(
                    PathBuf::from(name).join("pom.xml"),
                    TopologyProvenanceKind::ProjectDeclaration,
                )],
                completeness,
            },
        )
        .unwrap()
    }

    fn seed_file() -> ProjectFile {
        let root = if cfg!(windows) {
            PathBuf::from("C:\\workspace")
        } else {
            PathBuf::from("/workspace")
        };
        ProjectFile::new(root, PathBuf::from("domain/src/main/java/Order.java"))
    }

    /// A complete entity read out of an incomplete topology is still evidence
    /// about a build nobody saw all of, so the row says `incomplete`.
    #[test]
    fn a_rows_completeness_meets_the_whole_derivations() {
        let topology = Arc::new(WorkspaceTopology::new(
            vec![target("domain", None, TopologyCompleteness::Complete)],
            Vec::new(),
            Vec::new(),
            TopologySupport::NONE.supported(TopologyAxis::Targets),
            TopologyCompleteness::Incomplete,
        ));
        let value = TopologyEntityValue {
            topology,
            entity: 0,
            build_file: seed_file().with_rel_path("domain/pom.xml"),
        };
        assert_eq!(public_build_target(&value).completeness, "incomplete");
    }

    /// The depended-on end joins to a target row when the workspace declares
    /// one, and is absent -- rather than a dangling id -- when it does not.
    #[test]
    fn an_edge_names_its_depended_on_target_only_when_the_workspace_declares_it() {
        let domain = target("domain", Some("domain"), TopologyCompleteness::Complete);
        let persistence = target(
            "persistence",
            Some("persistence"),
            TopologyCompleteness::Complete,
        );
        let edges = vec![
            TopologyEdge {
                from_id: domain.id().clone(),
                to_id: persistence.id().clone(),
                from: "domain".to_owned(),
                to: "persistence".to_owned(),
                kind: DependencyScope::Compile,
                provenance: vec![TopologyProvenance::new(
                    PathBuf::from("domain").join("pom.xml"),
                    TopologyProvenanceKind::DependencyDeclaration,
                )],
                completeness: TopologyCompleteness::Complete,
            },
            TopologyEdge {
                from_id: domain.id().clone(),
                to_id: target(
                    "not-a-declared-target",
                    None,
                    TopologyCompleteness::Complete,
                )
                .id()
                .clone(),
                from: "domain".to_owned(),
                to: "not-a-declared-target".to_owned(),
                kind: DependencyScope::Test,
                provenance: vec![TopologyProvenance::new(
                    PathBuf::from("domain").join("pom.xml"),
                    TopologyProvenanceKind::DependencyDeclaration,
                )],
                completeness: TopologyCompleteness::Complete,
            },
        ];
        let topology = Arc::new(WorkspaceTopology::new(
            vec![domain.clone(), persistence.clone()],
            edges,
            Vec::new(),
            TopologySupport::NONE.supported(TopologyAxis::TargetDependencies),
            TopologyCompleteness::Complete,
        ));
        let seed = seed_file();
        let declared = TopologyEdgeValue {
            topology: Arc::clone(&topology),
            edge: 0,
            from_id: domain.id().to_string(),
            build_file: seed.with_rel_path("domain/pom.xml"),
        };
        let undeclared = TopologyEdgeValue {
            topology,
            edge: 1,
            from_id: domain.id().to_string(),
            build_file: seed.with_rel_path("domain/pom.xml"),
        };
        let declared = public_topology_edge(&declared);
        assert_eq!(declared.from_id, domain.id().as_str());
        assert_eq!(declared.to_id, Some(persistence.id().to_string()));
        assert_eq!(declared.scope, "compile");
        assert_eq!(public_topology_edge(&undeclared).to_id, None);
    }

    /// A file two source sets claim publishes no owner row and one diagnostic
    /// that says why. The first claimant is never the answer.
    #[test]
    fn an_ambiguous_file_publishes_a_diagnostic_and_no_owner() {
        let mut cache = TopologyTraversalCache::default();
        let file = seed_file();
        let ownership = FileOwnership {
            file: file.rel_path().to_path_buf(),
            source_set: None,
            target: None,
            target_id: None,
            source_set_id: None,
            state: FileOwnershipState::Ambiguous,
        };
        let mut diagnostics = Vec::new();
        assert_eq!(
            owner_name(
                &mut cache,
                &file,
                &ownership,
                |owner| owner.target_id,
                &mut diagnostics
            ),
            None
        );
        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        assert_eq!(
            diagnostics[0].code,
            CodeQueryDiagnosticCode::TopologyOwnershipAmbiguous
        );
        // One reason is reported once per subject.
        owner_name(
            &mut cache,
            &file,
            &ownership,
            |owner| owner.target_id,
            &mut diagnostics,
        );
        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    }

    /// An axis no provider answers and a build model nobody could read fully
    /// are different reasons, and both make the response incomplete.
    #[test]
    fn an_unsupported_axis_and_an_unread_build_are_reported_apart() {
        let directory = tempfile::tempdir().unwrap();
        let analyzer = crate::analyzer::JavascriptAnalyzer::from_project(
            crate::analyzer::TestProject::new(directory.path().to_path_buf(), Language::JavaScript),
        );

        let mut cache = TopologyTraversalCache::default();
        let unsupported = WorkspaceTopology::new(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            TopologySupport::NONE,
            TopologyCompleteness::Complete,
        );
        let mut diagnostics = Vec::new();
        cache.report_axis(
            &analyzer,
            &unsupported,
            TopologyAxis::Targets,
            &mut diagnostics,
        );
        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        assert!(
            diagnostics[0].message.contains("no build model"),
            "{:?}",
            diagnostics[0]
        );

        let unread =
            WorkspaceTopology::incomplete(TopologySupport::NONE.supported(TopologyAxis::Targets));
        cache.report_axis(&analyzer, &unread, TopologyAxis::Targets, &mut diagnostics);
        assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
        assert!(
            diagnostics
                .iter()
                .all(|diagnostic| diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete),
            "{diagnostics:?}"
        );

        // A complete, supported axis says nothing at all: that is the one case
        // in which an empty row set is a proven absence.
        let complete = WorkspaceTopology::new(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            TopologySupport::NONE.supported(TopologyAxis::Targets),
            TopologyCompleteness::Complete,
        );
        cache.report_axis(
            &analyzer,
            &complete,
            TopologyAxis::Targets,
            &mut diagnostics,
        );
        assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
    }
}
