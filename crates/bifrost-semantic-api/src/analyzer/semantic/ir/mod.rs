pub mod cleanup;
pub mod model;
pub use cleanup::*;
pub use model::*;

/// Whether the evidence actually establishes the attached fact.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ProofStatus {
    Proven,
    Unproven(Box<str>),
}

impl ProofStatus {
    #[doc(hidden)]
    pub const fn establishes_complete_evidence(&self, completeness: &EvidenceCompleteness) -> bool {
        matches!(self, Self::Proven) && matches!(completeness, EvidenceCompleteness::Complete)
    }

    pub fn retained_heap_bytes(&self) -> usize {
        retained_reason_heap_bytes(match self {
            Self::Proven => None,
            Self::Unproven(reason) => Some(reason),
        })
    }
}

impl ProofStatus {
    /// The value domain the `proof` row fields fed by this status publish
    /// (issue #2515).
    pub const LABELS: &'static [&'static str] = &["proven", "unproven"];

    pub const fn label(&self) -> &'static str {
        match self {
            Self::Proven => "proven",
            Self::Unproven(_) => "unproven",
        }
    }
}

/// Whether evidence covers all semantics at the attached site.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EvidenceCompleteness {
    Complete,
    Partial(Box<str>),
}

impl EvidenceCompleteness {
    pub fn retained_heap_bytes(&self) -> usize {
        retained_reason_heap_bytes(match self {
            Self::Complete => None,
            Self::Partial(reason) => Some(reason),
        })
    }
}

fn retained_reason_heap_bytes(reason: Option<&str>) -> usize {
    reason.map_or(0, str::len)
}

impl EvidenceCompleteness {
    /// The value domain the `completeness` row fields fed by this status
    /// publish (issue #2515).
    pub const LABELS: &'static [&'static str] = &["complete", "partial"];

    pub const fn label(&self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial(_) => "partial",
        }
    }
}
