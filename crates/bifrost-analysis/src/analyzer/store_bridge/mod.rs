//! Engine integration kept above the store and resolution layers.
pub mod epoch;
#[allow(dead_code, unused_imports)]
pub mod fact_reference_edges;
pub mod go_graph;
pub(crate) mod graph_unit;
mod graph_workers;
pub mod jvm_graph;
pub mod native_graph;
#[doc(hidden)]
pub mod parsed_blob;
pub mod python_graph;
pub mod rust_graph;
pub use parsed_blob::AnalyzerStoreEngineExt;
#[cfg(any(test, feature = "test-support"))]
pub use parsed_blob::prepare_parsed_blob_at_generations;

#[cfg(any(test, feature = "test-support"))]
pub use parsed_blob::PythonEnvironmentPublicationEngineExt;

use crate::analyzer::store::Result;
use crate::analyzer::store::resolution_operation::{
    FullSelectedOperation, SelectedOperationOpenOutcome, SelectedResolutionOperationInput,
};
use crate::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome;
use crate::analyzer::store::resolution_selection::{
    SelectedResolutionLanguage, SelectedResolutionStale, SelectedResolutionUnavailable,
};
use crate::analyzer::tree_sitter_analyzer::TreeSitterAnalyzerCore;
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_store_api::snapshot::WorkspaceSnapshots;

/// Why a selected operation did not open. Store failures stay in the outer `Result`.
#[derive(Debug)]
pub enum SelectedStop {
    Cancelled,
    Stale(SelectedResolutionStale),
    Unavailable(SelectedResolutionUnavailable),
}

/// Compute the overlay inputs for `snapshots`, apply `prepare_input` to the
/// operation input and open the selected operation.
#[doc(hidden)]
pub fn open_selected<'a>(
    inner: &'a TreeSitterAnalyzerCore,
    snapshots: &WorkspaceSnapshots,
    languages: &[SelectedResolutionLanguage],
    cancellation: &CancellationToken,
    prepare_input: impl for<'selection> FnOnce(
        SelectedResolutionOperationInput<'a, 'selection>,
    ) -> SelectedResolutionOperationInput<'a, 'selection>,
) -> Result<std::result::Result<Box<dyn FullSelectedOperation<'a> + 'a>, SelectedStop>> {
    let overlays = inner.selected_resolution_overlay_inputs(snapshots, cancellation)?;
    open_selected_from_overlays(
        inner,
        overlays,
        snapshots,
        languages,
        cancellation,
        prepare_input,
    )
}

/// Open the selected operation from already computed overlay inputs.
#[doc(hidden)]
pub fn open_selected_from_overlays<'a>(
    inner: &'a TreeSitterAnalyzerCore,
    overlays: SelectedResolutionOverlayInputsOutcome,
    snapshots: &WorkspaceSnapshots,
    languages: &[SelectedResolutionLanguage],
    cancellation: &CancellationToken,
    prepare_input: impl for<'selection> FnOnce(
        SelectedResolutionOperationInput<'a, 'selection>,
    ) -> SelectedResolutionOperationInput<'a, 'selection>,
) -> Result<std::result::Result<Box<dyn FullSelectedOperation<'a> + 'a>, SelectedStop>> {
    let (masks, content_mounts) = match overlays {
        SelectedResolutionOverlayInputsOutcome::Ready {
            masks,
            content_mounts,
        } => (masks, content_mounts),
        SelectedResolutionOverlayInputsOutcome::Cancelled => {
            return Ok(Err(SelectedStop::Cancelled));
        }
        SelectedResolutionOverlayInputsOutcome::Stale(reason) => {
            return Ok(Err(SelectedStop::Stale(reason)));
        }
        SelectedResolutionOverlayInputsOutcome::Unavailable(reason) => {
            return Ok(Err(SelectedStop::Unavailable(reason)));
        }
    };
    let input = prepare_input(
        SelectedResolutionOperationInput::new(
            inner.project(),
            inner.workspace_id(),
            snapshots,
            languages,
            &masks,
        )
        .with_content_mounts(content_mounts),
    );
    Ok(
        match inner
            .analyzer_store()
            .open_selected_operation(input, cancellation)?
        {
            SelectedOperationOpenOutcome::Ready(operation) => Ok(operation),
            SelectedOperationOpenOutcome::Cancelled => Err(SelectedStop::Cancelled),
            SelectedOperationOpenOutcome::Stale(reason) => Err(SelectedStop::Stale(reason)),
            SelectedOperationOpenOutcome::Unavailable(reason) => {
                Err(SelectedStop::Unavailable(reason))
            }
        },
    )
}
