//! File-major native Rust graph projection inside one selected operation.
use super::graph_workers::run_analyzer_graph_stages;

use super::graph_unit::{GraphUnitFile, GraphUnitRules, stage_unit_reference_edges};
use crate::CancellationToken;
use crate::analyzer::IAnalyzer;
use crate::analyzer::ProjectFile;
use crate::analyzer::operation::stage::{
    GraphStageOperation, GraphStageOperationExt, RustGraphDefinitionProjection,
};
use crate::analyzer::resolution::*;
use crate::analyzer::resolution::{FactReferenceEdgeBatch, NativeReferenceEdgeBatchProjector};
use crate::analyzer::store::resolution_operation::graph_stage::{
    GraphStageAdapter, GraphStageAdmission, GraphStageBatches, GraphStageGuard,
    GraphStageHelperTables, GraphStageMetrics, GraphStageResult,
};
use crate::analyzer::store::resolution_operation::*;
use crate::analyzer::store::*;
use crate::hash::HashSet;
use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
use brokk_bifrost_resolution_api::resolution::snapshot_api::SelectedFactResolutionBlueprintApi;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum RustGraphStageUnit {
    Crate([u8; 32]),
    OutsideCrates,
}

/// Entered for every graph unit, on the thread and operation that run it,
/// after the unit narrows to its crate. Pooled workers do not inherit the
/// owner thread's frame. The W=1 path runs units on the owner and enters a
/// nested frame there. `OperationReadFrame` does not borrow the operation, so
/// the higher-ranked lifetime is the unit operation's own input lifetime.
type RustGraphFrameOpener<'a> = dyn for<'input> Fn(
        &dyn GraphStageOperation<'input>,
    ) -> Result<
        crate::analyzer::derivation_host::read_frame::OperationReadFrame<'input>,
    > + Sync
    + 'a;

struct RustGraphStageAdapter<'a> {
    project_root: &'a Path,
    analyzer: &'a dyn IAnalyzer,
    frame: &'a RustGraphFrameOpener<'a>,
}

impl GraphStageAdapter for RustGraphStageAdapter<'_> {
    // lexical_readers.rs emits persisted references by mount, then generated references.
    const FILE_CHUNKS_REPRODUCE_UNIT: bool = false;

    type Unit = RustGraphStageUnit;
    type Payload = GraphStageBatches<FactReferenceEdgeBatch>;
    type HelperTables<'stage> = Box<dyn GraphStageHelperTables + 'stage>;

    fn units(
        &self,
        operation: &dyn GraphStageOperation<'_>,
        files: &[ProjectFile],
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<GraphStageAdmission<Self::Unit>>> {
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                cancelled_completion(),
            ));
        }
        let requested = files.iter().cloned().collect::<HashSet<_>>();
        let paths = requested
            .iter()
            .map(ProjectFile::rel_path)
            .collect::<Vec<_>>();
        let keys = operation.rust_crate_keys_for_files(&paths, cancellation)?;
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                cancelled_completion(),
            ));
        }

        let mut outside_crates = requested.clone();
        let mut groups = Vec::with_capacity(keys.len() + 1);
        for key in keys {
            if cancellation.is_cancelled() {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
            let mut crate_files = Vec::new();
            for member in operation.rust_crate_member_paths(key, cancellation)? {
                if cancellation.is_cancelled() {
                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                        cancelled_completion(),
                    ));
                }
                let file = ProjectFile::new(self.project_root, PathBuf::from(member));
                if requested.contains(&file) {
                    outside_crates.remove(&file);
                    crate_files.push(file);
                }
            }
            if !crate_files.is_empty() {
                groups.push((RustGraphStageUnit::Crate(key), crate_files));
            }
        }
        if !outside_crates.is_empty() {
            groups.push((
                RustGraphStageUnit::OutsideCrates,
                outside_crates.into_iter().collect(),
            ));
        }
        Ok(SelectedResolutionOperationOutcome::Native(
            GraphStageAdmission {
                units: groups,
                skipped: Default::default(),
            },
        ))
    }

    fn helper_tables<'stage>(
        &self,
        operation: &'stage dyn GraphStageOperation<'_>,
        _unit: &Self::Unit,
    ) -> Result<Self::HelperTables<'stage>> {
        Ok(operation.rust_graph_stage_tables())
    }

    fn run_unit<'operation, 'input>(
        &self,
        operation: &'operation dyn GraphStageOperation<'input>,
        unit: &Self::Unit,
        files: &[ProjectFile],
        _guard: &mut GraphStageGuard<'operation, Self::HelperTables<'operation>>,
        maximum_batch_size: usize,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        _metrics: &mut GraphStageMetrics,
    ) -> Result<SelectedResolutionOperationOutcome<(Self::Payload, FactResolutionBatchSummary)>>
    {
        let crate_keys = match unit {
            RustGraphStageUnit::Crate(key) => vec![*key],
            RustGraphStageUnit::OutsideCrates => Vec::new(),
        };
        let crate_files = files.iter().cloned().collect::<HashSet<_>>();
        let mut batches = Vec::new();
        let outcome = stage_rust_reference_edge_batches_in_files(
            operation,
            self.analyzer,
            &crate_keys,
            &crate_files,
            maximum_batch_size,
            cancellation,
            context_metrics,
            self.frame,
            &mut |edges| {
                batches.push(edges.clone());
                Ok(())
            },
        )?;
        Ok(GraphStageBatches(batches).finish(outcome))
    }
}

#[doc(hidden)]
pub trait RustGraphStageExt {
    #[allow(clippy::too_many_arguments)]
    fn stage_rust_graph_units(
        &self,
        project_root: &Path,
        analyzer: &dyn IAnalyzer,
        files: &[ProjectFile],
        maximum_batch_size: usize,
        worker_count: usize,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        frame: &RustGraphFrameOpener<'_>,
        stage: &mut dyn FnMut(&FactReferenceEdgeBatch) -> Result<()>,
    ) -> Result<SelectedResolutionOperationOutcome<GraphStageResult>>;
}

impl<'input, 'operation> RustGraphStageExt for dyn GraphStageOperation<'input> + 'operation {
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    fn stage_rust_graph_units(
        &self,
        project_root: &Path,
        analyzer: &dyn IAnalyzer,
        files: &[ProjectFile],
        maximum_batch_size: usize,
        worker_count: usize,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        frame: &RustGraphFrameOpener<'_>,
        stage: &mut dyn FnMut(&FactReferenceEdgeBatch) -> Result<()>,
    ) -> Result<SelectedResolutionOperationOutcome<GraphStageResult>> {
        let adapter = RustGraphStageAdapter {
            project_root,
            analyzer,
            frame,
        };
        run_analyzer_graph_stages(
            self,
            analyzer,
            &adapter,
            files,
            maximum_batch_size,
            worker_count,
            cancellation,
            context_metrics,
            |payload| payload.replay(cancellation, |batch| stage(&batch)),
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn stage_rust_reference_edge_batches_in_files(
    operation: &dyn GraphStageOperation<'_>,
    analyzer: &dyn IAnalyzer,
    crate_keys: &[[u8; 32]],
    files: &HashSet<ProjectFile>,
    maximum_batch_size: usize,
    cancellation: &CancellationToken,
    context_metrics: &mut SelectedResolutionContextMetrics,
    frame: &RustGraphFrameOpener<'_>,
    stage: &mut dyn FnMut(&FactReferenceEdgeBatch) -> Result<()>,
) -> Result<SelectedResolutionOperationOutcome<FactResolutionBatchSummary>> {
    let unit_files = files.iter().cloned().collect::<Vec<_>>();
    let mut rules = RustGraphUnitRules {
        context: None,
        crate_keys,
        cancellation,
        frame,
    };
    // The projector and its owner memo are local to this selected operation.
    let mut projector = NativeReferenceEdgeBatchProjector::new(analyzer);
    let trace = crate::profiling::enabled();
    let mut staged_batches = 0_usize;
    let outcome = stage_unit_reference_edges(
        operation,
        &mut rules,
        &unit_files,
        maximum_batch_size,
        None,
        cancellation,
        context_metrics,
        &mut projector,
        |edge_projector, definitions, _session, unprojected_definitions| {
            project_rust_graph_definitions(
                operation,
                edge_projector,
                definitions,
                cancellation,
                unprojected_definitions,
            )
        },
        |_file, _batch, projected, _projector| {
            if trace && (staged_batches == 0 || staged_batches.is_power_of_two()) {
                crate::profiling::note(format!("rust graph stage batch={staged_batches}"));
            }
            staged_batches += 1;
            stage(projected)?;
            Ok(true)
        },
    )?;
    if trace {
        crate::profiling::note(format!(
            "rust graph stage complete batches={staged_batches}"
        ));
    }
    Ok(outcome)
}

struct RustGraphUnitRules<'a> {
    context: Option<SelectedResolutionContextSet>,
    crate_keys: &'a [[u8; 32]],
    cancellation: &'a CancellationToken,
    frame: &'a RustGraphFrameOpener<'a>,
}

impl GraphUnitRules for RustGraphUnitRules<'_> {
    fn storage_language(&self) -> &'static str {
        "rust"
    }

    fn before_unit(
        &mut self,
        operation: &dyn GraphStageOperation<'_>,
        files: &[ProjectFile],
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<()>> {
        match operation.prepare_rust_unit_macro_overlay_and_context(
            self.crate_keys.to_vec(),
            files,
            cancellation,
        )? {
            SelectedResolutionOperationOutcome::Native(context) => {
                self.context = Some(context);
                Ok(SelectedResolutionOperationOutcome::Native(()))
            }
            SelectedResolutionOperationOutcome::Cancelled(reason) => {
                Ok(SelectedResolutionOperationOutcome::Cancelled(reason))
            }
            SelectedResolutionOperationOutcome::Stale(reason) => {
                Ok(SelectedResolutionOperationOutcome::Stale(reason))
            }
            SelectedResolutionOperationOutcome::Unavailable(reason) => {
                Ok(SelectedResolutionOperationOutcome::Unavailable(reason))
            }
        }
    }

    fn prepare_file_context(
        &mut self,
        _operation: &dyn GraphStageOperation<'_>,
        _path: &str,
        _cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<Option<SelectedResolutionContextSet>>> {
        Ok(SelectedResolutionOperationOutcome::Native(
            self.context.take(),
        ))
    }

    fn with_unit_scope<T>(
        &self,
        operation: &dyn GraphStageOperation<'_>,
        run: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        operation.with_rust_forward_crate_scope(
            self.crate_keys,
            self.cancellation,
            |operation| (self.frame)(operation),
            run,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn stage_unit_batches(
        &self,
        operation: &dyn GraphStageOperation<'_>,
        blueprint: &dyn SelectedFactResolutionBlueprintApi,
        _files: &[GraphUnitFile<'_>],
        lexical: &dyn BatchResolutionFragmentSource,
        typed: &dyn SelectedTypedFactSource,
        _session: &ResolutionSession,
        cancellation: &CancellationToken,
        maximum_batch_size: usize,
        sink: &mut dyn FnMut(&FactReferenceBatchAnswer) -> Result<()>,
    ) -> Result<FactResolutionBatchSummary> {
        operation.stage_rust_workspace_reference_batches(
            blueprint,
            lexical,
            typed,
            cancellation,
            maximum_batch_size,
            sink,
        )
    }
}

fn project_rust_graph_definitions(
    operation: &dyn GraphStageOperation<'_>,
    edge_projector: &mut NativeReferenceEdgeBatchProjector<'_>,
    definitions: &[SemanticId],
    cancellation: &CancellationToken,
    unprojected_definitions: &mut Vec<SemanticId>,
) -> Result<bool> {
    match operation.project_rust_graph_definitions(
        definitions,
        cancellation,
        &ResolutionSession::unbounded(),
    )? {
        RustGraphDefinitionProjection::Complete(definitions) => {
            for (semantic, unit) in definitions {
                match unit {
                    Some(unit) => edge_projector
                        .catalog_mut()
                        .insert_graph_declaration(semantic, unit)?,
                    // A lexical binding has no `CodeUnit`, and
                    // neither has an item the parser could not
                    // name. The graph's nodes are `CodeUnit`s,
                    // so both are edge endpoints the graph
                    // cannot draw, not failures of the request.
                    // A language universe entry (`i64`) is the
                    // same kind of endpoint: it declares no
                    // `CodeUnit` anywhere in the workspace.
                    None => edge_projector
                        .catalog_mut()
                        .insert_out_of_graph_declaration(semantic),
                }
                edge_projector.mark_projected(semantic);
            }
        }
        // A batch the projection cannot answer is one the graph
        // cannot draw those endpoints for. It is a hole in this
        // answer, not a reason to fail the request: a whole
        // workspace graph over tract died on one such batch and
        // published nothing at all, where 13,370 nodes and
        // 14,985 edges were available. Each definition becomes
        // an endpoint the graph does not draw, and the request
        // says so.
        RustGraphDefinitionProjection::Unavailable => {
            for &semantic in definitions {
                edge_projector
                    .catalog_mut()
                    .insert_out_of_graph_declaration(semantic);
                edge_projector.mark_projected(semantic);
                unprojected_definitions.push(semantic);
            }
        }
        RustGraphDefinitionProjection::Cancelled => {
            return Ok(false);
        }
    }
    Ok(true)
}
