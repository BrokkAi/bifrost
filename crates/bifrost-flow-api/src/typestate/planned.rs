//! Typestate planned-solve observation contracts.

use super::fact::TypestateFact;
use brokk_bifrost_analysis::analyzer::semantic::ProgramPointHandle;

/// A stable typestate reached observation independent of solver direction.
///
/// Context-specific rows that agree on the same semantic point and protocol
/// fact are intentionally canonicalized together. Direction-specific context
/// and call evidence remain available through [`TypestatePlannedEvidence`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TypestateCanonicalObservation {
    point: ProgramPointHandle,
    fact: TypestateFact,
}

impl TypestateCanonicalObservation {
    #[doc(hidden)]
    pub const fn new(point: ProgramPointHandle, fact: TypestateFact) -> Self {
        Self { point, fact }
    }

    pub fn point(&self) -> &ProgramPointHandle {
        &self.point
    }

    pub const fn fact(&self) -> TypestateFact {
        self.fact
    }
}
