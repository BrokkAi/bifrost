//! Object-safe selected snapshot execution and immutable blueprint metadata.

use super::answer_dto::{FactReferenceBatchAnswer, FactResolutionBatchSummary};
use super::local_identity::ResolutionSemanticIdentity;
use super::model::{BindingFragmentId, BindingNodeId, ResolutionCompletion, SemanticId};
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_store_api::error::Result as StoreResult;
use std::collections::BTreeSet;
use std::sync::Arc;

/// Execution over one immutable selection, including cancellation-safe staging.
pub trait SelectedFactResolutionSnapshotApi {
    fn selected_fragments(&self) -> Option<&[BindingFragmentId]>;
    fn stage_all_reference_batches(
        &self,
        maximum_batch_size: usize,
        cancellation: &CancellationToken,
        stager: &mut dyn FnMut(&FactReferenceBatchAnswer) -> StoreResult<()>,
    ) -> StoreResult<FactResolutionBatchSummary>;
}

/// Validated metadata for a selected operation's contextual publication.
/// The owner retains the concrete execution state behind this capability.
pub trait SelectedFactResolutionBlueprintApi: std::any::Any + Send + Sync {
    fn as_any(&self) -> &dyn std::any::Any;
    fn context_token(&self) -> super::SelectedContextPathToken;
    fn boundary_nodes(&self) -> &[BindingNodeId];
    fn context_owned_gap_identities(&self) -> &BTreeSet<SemanticId>;
    fn context_owned_semantic_digest(&self, semantic: SemanticId) -> StoreResult<[u8; 32]>;
    fn shared_semantic_identities(&self) -> &[ResolutionSemanticIdentity];
    fn fragment_local_semantic_identities(
        &self,
    ) -> &[(BindingFragmentId, ResolutionSemanticIdentity)];
    fn contextual_reverse_inventory_completion(&self) -> &ResolutionCompletion;
}

pub type SelectedFactResolutionBlueprintHandle = Arc<dyn SelectedFactResolutionBlueprintApi>;

/// Publication either owns a validated execution capability or cancellation evidence.
#[doc(hidden)]
pub enum SelectedFactOperationBlueprintConstruction {
    Ready(SelectedFactResolutionBlueprintHandle),
    Cancelled {
        cancellation_completion: ResolutionCompletion,
        contextual_reverse_inventory_completion: ResolutionCompletion,
    },
}
