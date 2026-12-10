//! Pointer-provenance outcome contracts.

use super::result::ValueFlowMayStatus;
use brokk_bifrost_analysis::analyzer::semantic::{
    PointerAccess, PointerAlias, PointerByteOffset, PointerIncompleteReason, PointerInvalidation,
    PointerOrigin, PointerRelationStrength, ProcedureHandle, ScopeEndFact,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PointerBounds {
    InBounds,
    OutOfBounds,
    MayBeOutOfBounds,
    Incomplete(PointerIncompleteReason),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PointerInvalidationWitness {
    pub procedure: ProcedureHandle,
    pub invalidation: PointerInvalidation,
    pub path_status: ValueFlowMayStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PointerScopeEndWitness {
    pub procedure: ProcedureHandle,
    pub scope_end: ScopeEndFact,
    pub path_status: ValueFlowMayStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PointerProvenanceOrigin {
    pub procedure: ProcedureHandle,
    pub origin: PointerOrigin,
    pub byte_offset: PointerByteOffset,
    pub strength: PointerRelationStrength,
    pub bounds: PointerBounds,
    pub invalidations_before: Vec<PointerInvalidationWitness>,
    pub scope_ends_before: Vec<PointerScopeEndWitness>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PointerProvenanceAccess {
    pub procedure: ProcedureHandle,
    pub access: PointerAccess,
    pub origins: Vec<PointerProvenanceOrigin>,
    pub incomplete_reasons: Vec<PointerIncompleteReason>,
}

/// Query-local pointer facts supplied by a language-specific analyzer after
/// applying active semantic models to persisted structural facts.
#[derive(Debug, Default)]
pub struct PointerProvenanceAdditionalFacts {
    pub origins: Vec<(ProcedureHandle, PointerOrigin)>,
    pub aliases: Vec<(ProcedureHandle, PointerAlias)>,
    pub invalidations: Vec<(ProcedureHandle, PointerInvalidation)>,
}

impl PointerProvenanceAccess {
    pub fn is_complete(&self) -> bool {
        self.incomplete_reasons.is_empty()
    }
}
