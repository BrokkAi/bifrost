//! Source-sensitive value-flow facts and uncertainty.

use super::model::{ValueFlowCarrierId, ValueFlowSinkId, ValueFlowSourceId};
use brokk_bifrost_analysis::analyzer::semantic::{EvidenceCompleteness, ProofStatus};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValueFlowUncertainty(u8);

impl ValueFlowUncertainty {
    const SEMANTIC: u8 = 1 << 0;

    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn is_uncertain(self) -> bool {
        !self.is_empty()
    }

    pub const fn with_semantic(self) -> Self {
        Self(self.0 | Self::SEMANTIC)
    }

    pub const fn with_complete(self, complete: bool) -> Self {
        if complete { self } else { self.with_semantic() }
    }

    pub const fn from_semantic_uncertainty(uncertain: bool) -> Self {
        if uncertain {
            Self::empty().with_semantic()
        } else {
            Self::empty()
        }
    }

    pub const fn with_quality(
        self,
        proof: &ProofStatus,
        completeness: &EvidenceCompleteness,
    ) -> Self {
        if matches!(proof, ProofStatus::Proven)
            && matches!(completeness, EvidenceCompleteness::Complete)
        {
            self
        } else {
            self.with_semantic()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValueFlowFactKind {
    Zero,
    Carrier {
        source: ValueFlowSourceId,
        carrier: ValueFlowCarrierId,
        uncertainty: ValueFlowUncertainty,
    },
    Meeting {
        source: ValueFlowSourceId,
        sink: ValueFlowSinkId,
        uncertainty: ValueFlowUncertainty,
    },
}

/// Finite source-sensitive fact used by the policy-free value-flow client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValueFlowFact(pub ValueFlowFactKind);

impl ValueFlowFact {
    pub const ZERO: Self = Self(ValueFlowFactKind::Zero);

    pub const fn zero() -> Self {
        Self::ZERO
    }

    pub const fn carrier_fact(
        source: ValueFlowSourceId,
        carrier: ValueFlowCarrierId,
        uncertainty: ValueFlowUncertainty,
    ) -> Self {
        Self(ValueFlowFactKind::Carrier {
            source,
            carrier,
            uncertainty,
        })
    }

    pub const fn meeting_fact(
        source: ValueFlowSourceId,
        sink: ValueFlowSinkId,
        uncertainty: ValueFlowUncertainty,
    ) -> Self {
        Self(ValueFlowFactKind::Meeting {
            source,
            sink,
            uncertainty,
        })
    }

    pub const fn source(self) -> Option<ValueFlowSourceId> {
        match self.0 {
            ValueFlowFactKind::Carrier { source, .. }
            | ValueFlowFactKind::Meeting { source, .. } => Some(source),
            ValueFlowFactKind::Zero => None,
        }
    }

    pub const fn carrier(self) -> Option<ValueFlowCarrierId> {
        match self.0 {
            ValueFlowFactKind::Carrier { carrier, .. } => Some(carrier),
            ValueFlowFactKind::Zero | ValueFlowFactKind::Meeting { .. } => None,
        }
    }

    pub const fn sink(self) -> Option<ValueFlowSinkId> {
        match self.0 {
            ValueFlowFactKind::Meeting { sink, .. } => Some(sink),
            ValueFlowFactKind::Zero | ValueFlowFactKind::Carrier { .. } => None,
        }
    }

    pub const fn uncertainty(self) -> ValueFlowUncertainty {
        match self.0 {
            ValueFlowFactKind::Carrier { uncertainty, .. }
            | ValueFlowFactKind::Meeting { uncertainty, .. } => uncertainty,
            ValueFlowFactKind::Zero => ValueFlowUncertainty(0),
        }
    }

    pub const fn is_terminal_meeting(self) -> bool {
        matches!(self.0, ValueFlowFactKind::Meeting { .. })
    }
}
