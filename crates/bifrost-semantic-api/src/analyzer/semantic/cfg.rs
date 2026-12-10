use super::ids::{EvidenceId, SourceMappingId};
use super::{DropBehavior, SemanticPlace};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct CleanupRegionId(u32);

impl CleanupRegionId {
    #[doc(hidden)]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    #[doc(hidden)]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub enum CompletionKind {
    Normal,
    Return,
    Throw,
    Break,
    Continue,
    Yield,
}

impl CompletionKind {
    #[doc(hidden)]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Return => "return",
            Self::Throw => "throw",
            Self::Break => "break",
            Self::Continue => "continue",
            Self::Yield => "yield",
        }
    }
}

/// One typed lifecycle event registered for an owned cleanup scope.
#[allow(dead_code)] // Constructed by the dependent Rust producer in Lane C.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub enum ScopeCleanupAction {
    Drop {
        place: SemanticPlace,
        behavior: DropBehavior,
        source: SourceMappingId,
        evidence: EvidenceId,
    },
    ScopeEnd {
        place: SemanticPlace,
        source: SourceMappingId,
        evidence: EvidenceId,
    },
}

#[allow(dead_code)] // Accessed by the dependent Rust producer and planner in Lane C.
impl ScopeCleanupAction {
    #[doc(hidden)]
    pub const fn place(&self) -> &SemanticPlace {
        match self {
            Self::Drop { place, .. } | Self::ScopeEnd { place, .. } => place,
        }
    }

    #[doc(hidden)]
    pub const fn source(&self) -> SourceMappingId {
        match self {
            Self::Drop { source, .. } | Self::ScopeEnd { source, .. } => *source,
        }
    }

    #[doc(hidden)]
    pub const fn evidence(&self) -> EvidenceId {
        match self {
            Self::Drop { evidence, .. } | Self::ScopeEnd { evidence, .. } => *evidence,
        }
    }
}
