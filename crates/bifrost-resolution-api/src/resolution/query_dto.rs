//! Validated reference query vocabulary.

use super::model::{
    ResolutionCompletion, ResolutionIncompleteReason, ResolutionWitness, SemanticId,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolutionQuery {
    reference: SemanticId,
}

impl ResolutionQuery {
    pub const fn new(reference: SemanticId) -> Self {
        Self { reference }
    }

    pub const fn reference(self) -> SemanticId {
        self.reference
    }
}

/// Exact references after reverse generation and per-reference forward
/// shadow validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceSearchAnswer {
    references: Box<[SemanticId]>,
    witnesses: Box<[ResolutionWitness]>,
    completion: ResolutionCompletion,
}

impl ReferenceSearchAnswer {
    pub fn empty(completion: ResolutionCompletion) -> Self {
        Self::new(Vec::new(), Vec::new(), completion)
    }

    pub fn new(
        references: impl Into<Box<[SemanticId]>>,
        witnesses: impl Into<Box<[ResolutionWitness]>>,
        completion: ResolutionCompletion,
    ) -> Self {
        Self {
            references: references.into(),
            witnesses: witnesses.into(),
            completion,
        }
    }

    pub fn references(&self) -> &[SemanticId] {
        &self.references
    }

    pub fn witnesses(&self) -> &[ResolutionWitness] {
        &self.witnesses
    }

    pub fn completion(&self) -> &ResolutionCompletion {
        &self.completion
    }

    pub fn with_extra_completion(mut self, completion: &ResolutionCompletion) -> Self {
        self.completion = self.completion.combine(completion);
        self
    }
}

#[doc(hidden)]
pub fn cancelled_completion() -> ResolutionCompletion {
    ResolutionCompletion::incomplete([ResolutionIncompleteReason::Cancelled])
}
