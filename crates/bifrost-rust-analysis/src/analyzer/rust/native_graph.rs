//! Native Rust broad consumer preparation for the production workspace graph provider.
use brokk_bifrost_analysis::analyzer::operation::stage::GraphStageOperation;
use brokk_bifrost_analysis::analyzer::operation::{RustSelectedOperation, SelectedOperationExt};
use brokk_bifrost_analysis::analyzer::store_bridge::rust_graph::RustGraphStageExt;
use brokk_bifrost_analysis::analyzer::store_bridge::{SelectedStop, open_selected_from_overlays};

use crate::analyzer::rust::RustAnalyzer;
use crate::analyzer::rust::header_evidence::{HeaderSite, edge_reason, query_evidence};
use brokk_bifrost_rust::header_evidence::HeaderGap;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_analysis::analyzer::languages::EdgePassId;

use brokk_bifrost_analysis::analyzer::languages::LanguageEdgeFailure;

use brokk_bifrost_analysis::analyzer::languages::NativeWorkspaceGraphProvider;

use brokk_bifrost_analysis::analyzer::resolution::fact_reference_edges::FactReferenceEdgeDeclarationDomain;

use brokk_bifrost_resolution::resolution::model::ResolutionCompletion;

use brokk_bifrost_analysis::analyzer::store::Result;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionContextMetrics;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome;

use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeCompleteness;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeIncompleteReason;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::canonical_workspace_graph::NativeWorkspaceUsageGraphAccumulator;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::canonical_workspace_graph::SelectedWorkspaceUsageGraphProjection;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::canonical_workspace_graph::SelectedWorkspaceUsageGraphProjectionOutcome;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::UsageEcosystem;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::WorkspaceUsageCatalog;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::is_graph_declaration;

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

use brokk_bifrost_core::hash::HashSet;

#[doc(hidden)]
pub enum RustNativeWorkspaceGraphOutcome {
    Complete(SelectedWorkspaceUsageGraphProjection),
    Incomplete(SelectedWorkspaceUsageGraphProjection),
    Cancelled,
    Stale(String),
    Unavailable(String),
}

#[doc(hidden)]
pub struct RustNativeWorkspaceGraphProvider;

impl NativeWorkspaceGraphProvider for RustNativeWorkspaceGraphProvider {
    fn id(&self) -> EdgePassId {
        EdgePassId::Rust
    }

    /// Live Rust blobs whose canonical facts were never published cannot
    /// contribute a reference, and the native projection cannot tell that
    /// absence from a file with no references. Reporting it here is what keeps
    /// "canonical Rust facts unavailable" from rendering as a complete empty
    /// graph.
    ///
    /// The question is asked of `request_files` alone. Rust publication is per
    /// blob, so a request's availability is decided by the blobs it resolves:
    /// a rooted request is unavailable only when one of its own files is
    /// unpublished, and an unrooted one still asks about every analyzable
    /// file, which is where the workspace-wide answer was the honest one.
    fn input_failure(
        &self,
        analyzer: &dyn IAnalyzer,
        request_files: &[ProjectFile],
    ) -> Option<LanguageEdgeFailure> {
        let rust = resolve_analyzer::<RustAnalyzer>(analyzer)?;
        match rust.rust_files_without_facts_among(request_files) {
            Ok(files) if files.is_empty() => None,
            Ok(files) => Some(LanguageEdgeFailure {
                reason: "canonical Rust facts are unavailable for live files",
                files,
            }),
            Err(error) => {
                rust.inner.record_store_error(error.context(
                    "checking canonical Rust publication before native workspace graph projection",
                ));
                Some(LanguageEdgeFailure {
                    reason: "canonical Rust fact publication could not be checked",
                    files: Vec::new(),
                })
            }
        }
    }

    /// Files that source admission refused hold references this provider
    /// never reads. Naming them keeps a graph, a dead-code proof or a
    /// workspace graph built without them from claiming completeness (#10334).
    fn excluded_sources(
        &self,
        analyzer: &dyn IAnalyzer,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<Vec<(ProjectFile, String)>> {
        let Some(rust) = resolve_analyzer::<RustAnalyzer>(analyzer) else {
            return Ok(Vec::new());
        };
        rust.inner.selected_graph_source_exclusions()
    }

    /// A Rust caller reaches a target only when one of its crates has the
    /// target's crate in its dependency closure; see
    /// `FullSelectedOperation::rust_callers_reaching`. A selection that
    /// cannot open narrows nothing: the projection that follows opens its
    /// own and reports why it could not.
    fn callers_reaching(
        &self,
        analyzer: &dyn IAnalyzer,
        callers: &[ProjectFile],
        targets: &[ProjectFile],
        cancellation: &CancellationToken,
    ) -> Result<Vec<ProjectFile>> {
        let Some(rust) = resolve_analyzer::<RustAnalyzer>(analyzer) else {
            return Ok(callers.to_vec());
        };
        Ok(with_rust_graph_operation(rust, cancellation, |operation| {
            operation.rust_callers_reaching(callers, targets, cancellation)
        })?
        .unwrap_or_else(|_| callers.to_vec()))
    }

    fn project(
        &self,
        analyzer: &dyn IAnalyzer,
        admitted_callers: &[ProjectFile],
        cancellation: &CancellationToken,
    ) -> Result<SelectedWorkspaceUsageGraphProjectionOutcome> {
        let Some(rust) = resolve_analyzer::<RustAnalyzer>(analyzer) else {
            return Ok(SelectedWorkspaceUsageGraphProjectionOutcome::Unavailable(
                "selected Rust analyzer is unavailable".into(),
            ));
        };
        Ok(build_rust_native_workspace_graph_for_files(
            rust,
            admitted_callers,
            brokk_bifrost_resolution::resolution::batch::MAX_REFERENCE_SEEDS_PER_BATCH,
            cancellation,
        )?
        .into_projection())
    }

    /// The dead-code proof counts reference edges into declarations that are
    /// not members: `dead_code_needs_precise_scan` sends every member elsewhere
    /// and `dead_code_vetoes` withholds every trait-impl member. Implicit
    /// callers describe only trait-impl members, so this projection does not
    /// read them, and a file whose impl headers cannot be resolved says nothing
    /// about the proof (#20930).
    fn project_dead_code(
        &self,
        analyzer: &dyn IAnalyzer,
        admitted_callers: &[ProjectFile],
        cancellation: &CancellationToken,
    ) -> Result<SelectedWorkspaceUsageGraphProjectionOutcome> {
        let Some(rust) = resolve_analyzer::<RustAnalyzer>(analyzer) else {
            return Ok(SelectedWorkspaceUsageGraphProjectionOutcome::Unavailable(
                "selected Rust analyzer is unavailable".into(),
            ));
        };
        let generation = rust.project().analysis_generation();
        let outcome = with_rust_graph_operation(rust, cancellation, |mut operation| {
            let _frame = rust.operation_read_frame(&*operation)?;
            let staged = match stage_rust_graph(
                rust,
                &mut *operation,
                generation,
                admitted_callers,
                brokk_bifrost_resolution::resolution::batch::MAX_REFERENCE_SEEDS_PER_BATCH,
                cancellation,
                &mut || {},
            )? {
                Ok(staged) => staged,
                Err(outcome) => return Ok(outcome),
            };
            match staged.finish(&mut *operation, generation, cancellation)? {
                Ok(projection) => rust_graph_outcome(rust, projection, generation, cancellation),
                Err(outcome) => Ok(outcome),
            }
        })?;
        Ok(match outcome {
            Ok(outcome) | Err(outcome) => outcome.into_projection(),
        })
    }
}

impl RustNativeWorkspaceGraphOutcome {
    fn into_projection(self) -> SelectedWorkspaceUsageGraphProjectionOutcome {
        match self {
            Self::Complete(graph) => SelectedWorkspaceUsageGraphProjectionOutcome::Complete(graph),
            Self::Incomplete(graph) => {
                SelectedWorkspaceUsageGraphProjectionOutcome::Incomplete(graph)
            }
            Self::Cancelled => SelectedWorkspaceUsageGraphProjectionOutcome::Cancelled,
            Self::Stale(reason) => {
                debug_assert!(!reason.is_empty());
                SelectedWorkspaceUsageGraphProjectionOutcome::Stale
            }
            Self::Unavailable(reason) => {
                SelectedWorkspaceUsageGraphProjectionOutcome::Unavailable(reason)
            }
        }
    }
}

/// Project outgoing edges from exactly the supplied caller files. Definitions
/// in dependencies remain available, and only returned endpoints join the
/// rooted node catalog. A depth traversal can call this for each caller frontier.
#[doc(hidden)]
pub fn build_rust_native_workspace_graph_for_files(
    rust: &RustAnalyzer,
    root_files: &[ProjectFile],
    maximum_batch_size: usize,
    cancellation: &CancellationToken,
) -> Result<RustNativeWorkspaceGraphOutcome> {
    build_rust_native_workspace_graph_with_progress(
        rust,
        root_files,
        maximum_batch_size,
        cancellation,
        &mut || {},
    )
}

/// Fold admitted files once through the canonical edge projector and shared
/// graph reducer. Every staged row remains private until operation authority
/// and the final analyzer generation check both pass.
#[doc(hidden)]
pub fn build_rust_native_workspace_graph_with_progress(
    rust: &RustAnalyzer,
    root_files: &[ProjectFile],
    maximum_batch_size: usize,
    cancellation: &CancellationToken,
    progress: &mut dyn FnMut(),
) -> Result<RustNativeWorkspaceGraphOutcome> {
    if cancellation.is_cancelled() {
        return Ok(RustNativeWorkspaceGraphOutcome::Cancelled);
    }
    let generation = rust.project().analysis_generation();
    match with_rust_graph_operation(rust, cancellation, |operation| {
        project_rust_graph_in_operation(
            rust,
            operation,
            generation,
            root_files,
            maximum_batch_size,
            cancellation,
            progress,
        )
    })? {
        Ok(outcome) | Err(outcome) => Ok(outcome),
    }
}

/// Open the selected operation a Rust graph request runs in and hand it to
/// `run`, or answer the outcome that kept it from opening.
pub(super) fn with_rust_graph_operation<T>(
    rust: &RustAnalyzer,
    cancellation: &CancellationToken,
    run: impl FnOnce(Box<dyn RustSelectedOperation<'_> + '_>) -> Result<T>,
) -> Result<std::result::Result<T, RustNativeWorkspaceGraphOutcome>> {
    let snapshots = rust.inner.selected_workspace_snapshots();
    let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
    let overlays = rust
        .inner
        .selected_rust_resolution_overlay_inputs(snapshots.as_ref(), cancellation)?;
    let operation = match open_selected_from_overlays(
        &rust.inner,
        overlays,
        snapshots.as_ref(),
        &languages,
        cancellation,
        |input| rust.with_selected_rust_services(input),
    )? {
        Ok(operation) => operation,
        Err(SelectedStop::Cancelled) => {
            return Ok(Err(RustNativeWorkspaceGraphOutcome::Cancelled));
        }
        Err(SelectedStop::Stale(reason)) => {
            return Ok(Err(RustNativeWorkspaceGraphOutcome::Stale(format!(
                "{reason:?}"
            ))));
        }
        Err(SelectedStop::Unavailable(reason)) => {
            return Ok(Err(RustNativeWorkspaceGraphOutcome::Unavailable(format!(
                "{reason:?}"
            ))));
        }
    };
    Ok(Ok(run(operation)?))
}

/// The reference edges of one Rust graph request, before the reducer.
struct StagedRustGraph {
    admitted_callers: HashSet<ProjectFile>,
    inventory_completeness:
        brokk_bifrost_analysis::analyzer::i_analyzer::DeclarationInventoryCompleteness,
    declarations: Vec<(
        brokk_bifrost_core::analyzer::model::CodeUnit,
        Vec<brokk_bifrost_core::analyzer::model::Range>,
    )>,
    rooted_rows:
        Vec<brokk_bifrost_analysis::analyzer::structural::reference_edges::ReferenceEdgeRow>,
    unresolved_names: std::collections::BTreeSet<String>,
    unresolved_names_complete: bool,
    withheld_references:
        Vec<brokk_bifrost_resolution::resolution::reference_vocabulary::WithheldReference>,
    reasons: Vec<EdgeIncompleteReason>,
    reference_count: usize,
    edge_count: usize,
    batch_count: usize,
    summary: brokk_bifrost_analysis::analyzer::resolution::FactResolutionBatchSummary,
}

/// Fold admitted files once through the canonical edge projector inside
/// `operation`, whose read frame the caller holds.
fn stage_rust_graph(
    rust: &RustAnalyzer,
    operation: &mut dyn RustSelectedOperation<'_>,
    generation: u64,
    root_files: &[ProjectFile],
    maximum_batch_size: usize,
    cancellation: &CancellationToken,
    progress: &mut dyn FnMut(),
) -> Result<std::result::Result<StagedRustGraph, RustNativeWorkspaceGraphOutcome>> {
    let mut admitted_callers = HashSet::default();
    for file in root_files {
        if cancellation.is_cancelled() {
            return Ok(Err(RustNativeWorkspaceGraphOutcome::Cancelled));
        }
        admitted_callers.insert(file.clone());
    }
    let mut units = Vec::new();
    let mut inventory_completeness =
        brokk_bifrost_analysis::analyzer::i_analyzer::DeclarationInventoryCompleteness::default();
    let mut seen_files = HashSet::default();
    for file in root_files {
        if cancellation.is_cancelled() {
            return Ok(Err(RustNativeWorkspaceGraphOutcome::Cancelled));
        }
        if seen_files.insert(file) {
            let Some(catalog) = WorkspaceUsageCatalog::build_for_files_with_cancellation(
                rust,
                std::slice::from_ref(file),
                cancellation,
            ) else {
                return Ok(Err(RustNativeWorkspaceGraphOutcome::Cancelled));
            };
            inventory_completeness
                .partial_files
                .extend(catalog.completeness.partial_files);
            units.extend(catalog.nodes.into_iter().map(|node| node.primary));
        }
    }
    let mut declarations = Vec::new();
    for unit in units {
        if cancellation.is_cancelled() {
            return Ok(Err(RustNativeWorkspaceGraphOutcome::Cancelled));
        }
        let ranges = rust.ranges(&unit);
        declarations.push((unit, ranges));
    }
    let mut rooted_declarations = declarations
        .iter()
        .map(|(unit, _)| unit.clone())
        .collect::<HashSet<_>>();
    let mut rooted_rows = Vec::new();
    // The names the edges this build withheld may reach. A forward gap is
    // evidence about the declarations one of these names reaches and about no
    // others, so the projection carries them and a dead-code consumer abstains
    // per candidate instead of discarding the whole pass.
    let mut unresolved_names = std::collections::BTreeSet::new();
    let mut unresolved_names_complete = true;
    let mut withheld_references = Vec::new();
    let mut reasons = Vec::new();
    let mut reference_count = 0;
    let mut edge_count = 0;
    let mut batch_count = 0;
    let mut stage = |batch: &brokk_bifrost_analysis::analyzer::resolution::fact_reference_edges::FactReferenceEdgeBatch| {
        assert_eq!(batch.generation(), generation);
        let status = batch.domain_status(FactReferenceEdgeDeclarationDomain::TypeOrCallable);
        if let EdgeCompleteness::Incomplete {
            reasons: batch_reasons,
        } = status.completeness()
        {
            for reason in batch_reasons {
                if !reasons.contains(reason) {
                    reasons.push(reason.clone());
                }
            }
        }
        for row in batch.edges() {
            for unit in row
                .site
                .enclosing
                .iter()
                .chain(std::iter::once(&row.target))
            {
                if is_graph_declaration(unit) && rooted_declarations.insert(unit.clone()) {
                    declarations.push((unit.clone(), rust.ranges(unit)));
                }
            }
        }
        for reference in batch.withheld_references() {
            for unit in reference.site.enclosing.iter().chain(match &reference.callee {
                brokk_bifrost_resolution::resolution::reference_vocabulary::WithheldCallee::Named(_) => None,
                brokk_bifrost_resolution::resolution::reference_vocabulary::WithheldCallee::Declaration(unit) => Some(unit),
            }) {
                if is_graph_declaration(unit) && rooted_declarations.insert(unit.clone()) {
                    declarations.push((unit.clone(), rust.ranges(unit)));
                }
            }
        }
        withheld_references.extend_from_slice(batch.withheld_references());
        match batch.unresolved_names() {
            Some(names) => {
                for name in names {
                    unresolved_names.insert(name.clone());
                }
            }
            None => unresolved_names_complete = false,
        }
        rooted_rows.extend_from_slice(batch.edges());
        reference_count += batch.reference_count();
        edge_count += batch.edges().len();
        batch_count += 1;
        progress();
        Ok(())
    };
    // The generic driver keeps each crate's language-owned rows inside one
    // stage, and places unowned request files in a final empty-crate unit.
    let stage_files = admitted_callers.iter().cloned().collect::<Vec<_>>();
    let graph: &dyn GraphStageOperation<'_> = &*operation;
    let summary = match graph.stage_rust_graph_units(
        rust.project().root(),
        rust,
        &stage_files,
        maximum_batch_size,
        rust.inner.analyzer_config().parallelism(),
        cancellation,
        &mut SelectedResolutionContextMetrics,
        &|operation| rust.operation_read_frame(operation),
        &mut stage,
    )? {
        SelectedResolutionOperationOutcome::Native(staged) => staged.summary,
        SelectedResolutionOperationOutcome::Cancelled(_) => {
            return Ok(Err(RustNativeWorkspaceGraphOutcome::Cancelled));
        }
        SelectedResolutionOperationOutcome::Stale(reason) => {
            return Ok(Err(RustNativeWorkspaceGraphOutcome::Stale(format!(
                "{reason:?}"
            ))));
        }
        SelectedResolutionOperationOutcome::Unavailable(reason) => {
            return Ok(Err(RustNativeWorkspaceGraphOutcome::Unavailable(format!(
                "{reason:?}"
            ))));
        }
    };
    Ok(Ok(StagedRustGraph {
        admitted_callers,
        inventory_completeness,
        declarations,
        rooted_rows,
        unresolved_names,
        unresolved_names_complete,
        withheld_references,
        reasons,
        reference_count,
        edge_count,
        batch_count,
        summary,
    }))
}

/// Project the staged graph and attach the implicit callers of its trait-impl
/// methods inside `operation`.
fn project_rust_graph_in_operation(
    rust: &RustAnalyzer,
    mut operation: Box<dyn RustSelectedOperation<'_> + '_>,
    generation: u64,
    root_files: &[ProjectFile],
    maximum_batch_size: usize,
    cancellation: &CancellationToken,
    progress: &mut dyn FnMut(),
) -> Result<RustNativeWorkspaceGraphOutcome> {
    // Route questions asked by the projection borrow this operation's
    // selection. The frame is a local, so it drops before the operation, which
    // checks that no frame outlives it.
    let _frame = rust.operation_read_frame(&*operation)?;
    let mut staged = match stage_rust_graph(
        rust,
        &mut *operation,
        generation,
        root_files,
        maximum_batch_size,
        cancellation,
        progress,
    )? {
        Ok(staged) => staged,
        Err(outcome) => return Ok(outcome),
    };
    // Every impl header of the graph's files is read through this request's
    // own operation, before its final authority check: the graph opens no
    // second operation and a header read can never outlive the selection.
    let Some((implicit_callers, implicit_incomplete)) = read_implicit_callers(
        rust,
        &mut *operation,
        staged
            .declarations
            .iter()
            .map(|(unit, _)| unit.source().clone()),
        cancellation,
    )?
    else {
        return Ok(RustNativeWorkspaceGraphOutcome::Cancelled);
    };
    if implicit_incomplete {
        staged.unresolved_names_complete = false;
        if !staged
            .reasons
            .contains(&EdgeIncompleteReason::ForwardResolutionIncomplete)
        {
            staged
                .reasons
                .push(EdgeIncompleteReason::ForwardResolutionIncomplete);
        }
    }
    let mut projection = match staged.finish(&mut *operation, generation, cancellation)? {
        Ok(projection) => projection,
        Err(outcome) => return Ok(outcome),
    };
    attach_implicit_callers(rust, &mut projection, implicit_callers, cancellation)?;
    rust_graph_outcome(rust, projection, generation, cancellation)
}

impl StagedRustGraph {
    /// Check the operation's final authority and reduce the staged edges.
    fn finish(
        self,
        operation: &mut dyn RustSelectedOperation<'_>,
        generation: u64,
        cancellation: &CancellationToken,
    ) -> Result<
        std::result::Result<
            SelectedWorkspaceUsageGraphProjectionOutcome,
            RustNativeWorkspaceGraphOutcome,
        >,
    > {
        let Self {
            admitted_callers,
            inventory_completeness,
            declarations,
            rooted_rows,
            unresolved_names,
            unresolved_names_complete,
            withheld_references,
            mut reasons,
            reference_count,
            edge_count,
            batch_count,
            summary,
        } = self;
        let completion = summary
            .completion()
            .combine(summary.reference_enumeration_completion());
        let summary = match operation.finish_native(summary, &completion, cancellation)? {
            SelectedResolutionOperationOutcome::Native(summary) => summary,
            SelectedResolutionOperationOutcome::Cancelled(_) => {
                return Ok(Err(RustNativeWorkspaceGraphOutcome::Cancelled));
            }
            SelectedResolutionOperationOutcome::Stale(reason) => {
                return Ok(Err(RustNativeWorkspaceGraphOutcome::Stale(format!(
                    "{reason:?}"
                ))));
            }
            SelectedResolutionOperationOutcome::Unavailable(reason) => {
                return Ok(Err(RustNativeWorkspaceGraphOutcome::Unavailable(format!(
                    "{reason:?}"
                ))));
            }
        };
        if cancellation.is_cancelled() {
            return Ok(Err(RustNativeWorkspaceGraphOutcome::Cancelled));
        }
        assert_eq!(reference_count, summary.reference_count());
        assert_eq!(batch_count, summary.batch_count());
        if summary.reference_enumeration_completion() != &ResolutionCompletion::Complete
            && !reasons.contains(&EdgeIncompleteReason::ReferenceEnumerationIncomplete)
        {
            reasons.push(EdgeIncompleteReason::ReferenceEnumerationIncomplete);
        }
        let completeness = if reasons.is_empty() {
            EdgeCompleteness::Complete
        } else {
            EdgeCompleteness::Incomplete { reasons }
        };
        let Some(mut accumulator) = NativeWorkspaceUsageGraphAccumulator::new(
            declarations,
            inventory_completeness,
            generation,
            UsageEcosystem::Rust,
            &admitted_callers,
            cancellation,
        ) else {
            return Ok(Err(RustNativeWorkspaceGraphOutcome::Cancelled));
        };
        if !accumulator.stage(&rooted_rows, cancellation) {
            return Ok(Err(RustNativeWorkspaceGraphOutcome::Cancelled));
        }
        if !accumulator.note_withheld_references(&withheld_references, cancellation) {
            return Ok(Err(RustNativeWorkspaceGraphOutcome::Cancelled));
        }
        if !accumulator.note_unresolved_names(
            unresolved_names_complete.then_some(&unresolved_names),
            cancellation,
        ) {
            return Ok(Err(RustNativeWorkspaceGraphOutcome::Cancelled));
        }
        Ok(Ok(accumulator.finish(
            &completeness,
            &summary,
            edge_count,
            cancellation,
        )))
    }
}

/// The request's outcome once every read of the graph is done.
fn rust_graph_outcome(
    rust: &RustAnalyzer,
    projection: SelectedWorkspaceUsageGraphProjectionOutcome,
    generation: u64,
    cancellation: &CancellationToken,
) -> Result<RustNativeWorkspaceGraphOutcome> {
    if cancellation.is_cancelled() {
        return Ok(RustNativeWorkspaceGraphOutcome::Cancelled);
    }
    if rust.project().analysis_generation() != generation {
        return Ok(RustNativeWorkspaceGraphOutcome::Stale(
            "analyzer generation changed during native graph projection".into(),
        ));
    }
    Ok(match projection {
        SelectedWorkspaceUsageGraphProjectionOutcome::Complete(graph) => {
            RustNativeWorkspaceGraphOutcome::Complete(graph)
        }
        SelectedWorkspaceUsageGraphProjectionOutcome::Incomplete(graph) => {
            RustNativeWorkspaceGraphOutcome::Incomplete(graph)
        }
        SelectedWorkspaceUsageGraphProjectionOutcome::Cancelled => {
            RustNativeWorkspaceGraphOutcome::Cancelled
        }
        SelectedWorkspaceUsageGraphProjectionOutcome::Unavailable(reason) => {
            RustNativeWorkspaceGraphOutcome::Unavailable(reason)
        }
        SelectedWorkspaceUsageGraphProjectionOutcome::Stale => {
            unreachable!("a reducer has no source authority to mark stale")
        }
    })
}

type ImplicitCallersByFile = brokk_bifrost_core::hash::HashMap<
    ProjectFile,
    Vec<brokk_bifrost_rust::hierarchy::RustImplicitImplCallers>,
>;

/// Read the implicit-caller facts of `files` through the graph request's own
/// `operation`, under the request's `cancellation`. `None` when cancelled.
fn read_implicit_callers(
    rust: &RustAnalyzer,
    operation: &mut dyn RustSelectedOperation<'_>,
    files: impl IntoIterator<Item = ProjectFile>,
    cancellation: &CancellationToken,
) -> Result<Option<(ImplicitCallersByFile, bool)>> {
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_core::analyzer::query_token::QueryScope;
    use brokk_bifrost_rust::graph_support::{HierarchyReadContext, UnavailableHierarchyContext};
    let scope = AnalyzerQueryScope::new(rust);
    let keep_going = || !cancellation.is_cancelled();
    let mut files = files.into_iter().collect::<Vec<_>>();
    files.sort();
    files.dedup();
    let factory = crate::analyzer::rust::native_points::RustDefinitionOperationFactory::new(
        rust,
        cancellation,
    );
    let resolver = factory.as_ref().and_then(|factory| {
        crate::analyzer::rust::std_types::model_proof_resolver(
            rust,
            factory,
            operation,
            Some(cancellation),
        )
    });
    let mut headers: Box<dyn HierarchyReadContext<'_> + '_> = match &resolver {
        Some(resolver) => Box::new(
            crate::analyzer::rust::impl_trait_header::HierarchyContext::borrowing(
                rust,
                &**resolver,
                &keep_going,
            ),
        ),
        None => Box::new(UnavailableHierarchyContext(&keep_going)),
    };
    let mut by_file = ImplicitCallersByFile::default();
    let mut incomplete = false;
    for file in files {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let read = AnalyzerQueryScope::capturing_read_incompleteness(rust);
        let result = brokk_bifrost_rust::hierarchy::rust_implicit_impl_callers_for_file(
            rust,
            &mut *headers,
            scope.token(),
            &file,
        );
        if matches!(
            result,
            Err(brokk_bifrost_rust::graph_support::RustCargoRouteError::Cancelled)
        ) || cancellation.is_cancelled()
        {
            return Ok(None);
        }
        if let Some(error) = read.store_error() {
            return Err(error);
        }
        let callers = match result {
            Ok(callers) => callers,
            // A cancelled read is the graph's cancelled outcome, never a store
            // failure.
            Err(brokk_bifrost_rust::graph_support::RustCargoRouteError::Cancelled) => {
                return Ok(None);
            }
            Err(brokk_bifrost_rust::graph_support::RustCargoRouteError::Unavailable) => {
                incomplete = true;
                Vec::new()
            }
        };
        by_file.insert(file, callers);
    }
    Ok(Some((by_file, incomplete)))
}

/// Attach query-local trait-impl metadata without changing forward resolution.
fn attach_implicit_callers(
    rust: &RustAnalyzer,
    outcome: &mut SelectedWorkspaceUsageGraphProjectionOutcome,
    mut implicit_callers: ImplicitCallersByFile,
    cancellation: &CancellationToken,
) -> Result<()> {
    use brokk_bifrost_analysis::analyzer::usages::workspace_graph::ImplicitUsageGraphCallers;
    let (SelectedWorkspaceUsageGraphProjectionOutcome::Complete(graph)
    | SelectedWorkspaceUsageGraphProjectionOutcome::Incomplete(graph)) = outcome
    else {
        return Ok(());
    };
    // Files are visited in path order, so the nodes added and the reasons
    // published are deterministic.
    let mut files = graph
        .nodes
        .iter()
        .map(|node| node.primary.source().clone())
        .collect::<Vec<_>>();
    files.sort();
    files.dedup();
    let mut implicit = brokk_bifrost_core::hash::HashMap::default();
    let mut implemented_members = brokk_bifrost_core::hash::HashMap::default();
    // The typed reason of each unproved header (published sorted by label).
    let mut header_reasons: Vec<EdgeIncompleteReason> = Vec::new();
    let mut node_ids = graph
        .nodes
        .iter()
        .map(|node| node.key.id.clone())
        .collect::<HashSet<_>>();
    for file in files {
        if cancellation.is_cancelled() {
            return Ok(());
        }
        let callers_of_file = implicit_callers.remove(&file).unwrap_or_else(|| {
            panic!("every graph node's file was read through the graph's operation: {file:?}")
        });
        for callers in callers_of_file {
            if cancellation.is_cancelled() {
                return Ok(());
            }
            for endpoint in callers.self_type.iter().chain(callers.implements.iter()) {
                if !node_ids.insert(endpoint.declaration_id()) {
                    continue;
                }
                // Scoped requests retain dispatch and fallback endpoints even
                // when their declarations are in another file.
                let range = rust
                    .ranges(endpoint)
                    .into_iter()
                    .min_by_key(|range| (range.start_line, range.start_byte));
                let Some(catalog) = WorkspaceUsageCatalog::from_declarations(
                    vec![(endpoint.clone(), range)], brokk_bifrost_analysis::analyzer::i_analyzer::DeclarationInventoryCompleteness::default(),
                    cancellation,
                ) else {
                    return Ok(());
                };
                assert_eq!(
                    catalog.nodes.len(),
                    1,
                    "one trait dispatch endpoint is one graph node"
                );
                graph.nodes.extend(catalog.nodes);
                graph.raw_proven_inbound.push(0);
            }
            // An external trait is an ordinary implicit caller. An unproved
            // header keeps the same fallback endpoint but the graph cannot
            // claim it is the whole answer.
            if let Some(cause) = callers.trait_header_open {
                let gap = HeaderGap { cause };
                let reason = edge_reason(gap);
                if !header_reasons.contains(&reason) {
                    header_reasons.push(reason);
                }
                use brokk_bifrost_analysis::analyzer::IAnalyzer;
                rust.record_query_incomplete(query_evidence(
                    gap,
                    &HeaderSite {
                        file: callers.method.source(),
                        start: callers.impl_span.0,
                        end: callers.impl_span.1,
                    },
                ));
            }
            if let Some(member) = callers.implements {
                implemented_members
                    .insert(callers.method.declaration_id(), member.declaration_id());
            } else {
                implicit.insert(
                    callers.method.declaration_id(),
                    ImplicitUsageGraphCallers {
                        trait_name: callers.trait_name,
                        self_type_id: callers.self_type.map(|unit| unit.declaration_id()),
                    },
                );
            }
        }
    }
    for node in &mut graph.nodes {
        node.implements = implemented_members.remove(&node.key.id);
        node.implicit_callers = implicit.remove(&node.key.id);
    }
    // The fallback endpoint of an unproved header is not the whole answer: the
    // gap is recorded in the projection's completeness evidence, which is the
    // one source the outcome, the renderers and any aggregation derive
    // completeness from.
    header_reasons.sort_by_key(|reason| reason.label());
    for reason in header_reasons {
        match &mut graph.forward_completeness {
            EdgeCompleteness::Complete => {
                graph.forward_completeness = EdgeCompleteness::Incomplete {
                    reasons: vec![reason],
                };
            }
            EdgeCompleteness::Incomplete { reasons } => {
                if !reasons.contains(&reason) {
                    reasons.push(reason);
                }
            }
        }
    }
    let evidence_incomplete = matches!(
        graph.forward_completeness,
        EdgeCompleteness::Incomplete { .. }
    );
    if evidence_incomplete {
        *outcome =
            match std::mem::replace(outcome, SelectedWorkspaceUsageGraphProjectionOutcome::Stale) {
                SelectedWorkspaceUsageGraphProjectionOutcome::Complete(graph) => {
                    SelectedWorkspaceUsageGraphProjectionOutcome::Incomplete(graph)
                }
                other => other,
            };
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::rust::test_support::project;

    #[test]
    fn implicit_callers_propagate_recorded_store_failure() {
        let (_temp, rust) = project(&[
            (
                "Cargo.toml",
                "[package]\nname = \"example\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            (
                "src/lib.rs",
                "pub trait T { fn f(&self); } pub struct S; impl T for S { fn f(&self) {} }",
            ),
        ]);
        let files = rust.get_analyzed_files().into_iter().collect::<Vec<_>>();
        let cancellation = CancellationToken::default();
        let result = with_rust_graph_operation(&rust, &cancellation, |mut operation| {
            let _frame = rust.operation_read_frame(&*operation)?;
            let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                rust.analyzer_store().as_ref(),
            );
            store.fail_next_rust_file_placement_read_for_test();
            read_implicit_callers(&rust, &mut *operation, files, &cancellation)
        });
        let error = result.err().expect("recorded store failure must propagate");
        assert!(
            error
                .to_string()
                .contains("injected transient Rust file placement read failure"),
            "{error}"
        );
    }
}
