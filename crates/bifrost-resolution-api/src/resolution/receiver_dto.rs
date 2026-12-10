//! Query boundary vocabulary for deferred receiver and hierarchy reads.

use super::model::{ResolutionCompletion, SemanticId};
use std::collections::BTreeSet;

/// Affirmatively selected source context for one deferred Super receiver.
/// Construct only after the ordinary context and owner-application questions
/// have been consumed under the receiver's typed read scope.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct DeferredBaseReceiverRequest {
    pub receiver_slot: SemanticId,
    pub source_reference: SemanticId,
    pub owner: SemanticId,
    pub owner_application: SemanticId,
    pub completion: ResolutionCompletion,
    pub provisional_reasons: BTreeSet<SemanticId>,
}

pub struct WrittenHierarchyBase<'a> {
    pub targets: &'a [SemanticId],
    pub complete: bool,
}
