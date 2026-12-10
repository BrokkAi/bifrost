//! Value-flow meeting and discovery-status contracts.

use std::sync::Arc;

use super::fact::ValueFlowUncertainty;
use super::model::{ValueFlowSinkId, ValueFlowSourceId};
use crate::dataflow::input::SemanticInputStatus;
use crate::dataflow::quality::PathQualityFrontier;
use crate::dataflow::summary_result::{SummaryEntry, SummaryReachedFact};
use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;
use brokk_bifrost_analysis::analyzer::semantic::ProgramPointHandle;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueFlowMayStatus {
    Proven,
    Unproven,
}

pub fn meeting_may_status(
    uncertain: bool,
    path_qualities: PathQualityFrontier,
) -> ValueFlowMayStatus {
    if !uncertain && path_qualities.has_proven_path() {
        ValueFlowMayStatus::Proven
    } else {
        ValueFlowMayStatus::Unproven
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueFlowMeeting {
    source: ValueFlowSourceId,
    sink: ValueFlowSinkId,
    entry: SummaryEntry,
    point: ProgramPointHandle,
    path_qualities: PathQualityFrontier,
    may: ValueFlowMayStatus,
    uncertainty: ValueFlowUncertainty,
    reached_index: usize,
    owner: Arc<()>,
}

impl ValueFlowMeeting {
    /// One reached sink fact of the value-flow solve that `owner` identifies.
    #[doc(hidden)]
    pub fn from_reached(
        source: ValueFlowSourceId,
        sink: ValueFlowSinkId,
        uncertainty: ValueFlowUncertainty,
        reached: &SummaryReachedFact,
        reached_index: usize,
        owner: Arc<()>,
    ) -> Self {
        Self {
            source,
            sink,
            entry: reached.entry().clone(),
            point: reached.point().clone(),
            path_qualities: reached.path_qualities(),
            may: meeting_may_status(uncertainty.is_uncertain(), reached.path_qualities()),
            uncertainty,
            reached_index,
            owner,
        }
    }

    /// The identity of the summary result that produced this meeting.
    #[doc(hidden)]
    pub const fn owner(&self) -> &Arc<()> {
        &self.owner
    }

    /// Index of this derivation in its owning summary result.
    pub const fn reached_index(&self) -> usize {
        self.reached_index
    }
    pub const fn source(&self) -> ValueFlowSourceId {
        self.source
    }

    pub const fn sink(&self) -> ValueFlowSinkId {
        self.sink
    }

    pub const fn entry(&self) -> &SummaryEntry {
        &self.entry
    }

    pub const fn point(&self) -> &ProgramPointHandle {
        &self.point
    }

    pub const fn path_qualities(&self) -> PathQualityFrontier {
        self.path_qualities
    }

    pub const fn may_status(&self) -> ValueFlowMayStatus {
        self.may
    }

    pub const fn is_uncertain(&self) -> bool {
        self.uncertainty.is_uncertain()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueFlowSinkOutcome<'result> {
    Reached(Box<[&'result ValueFlowMeeting]>),
    NotReached,
    Inconclusive,
}

/// Why discovery remains open after applying this plan's model discharges.
/// Semantic gaps are content; an execution stop is never inferred from prose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueFlowDiscoveryStatus {
    Complete,
    Content,
    Operational(DerivationExecutionCause),
}

impl ValueFlowDiscoveryStatus {
    pub fn from_status(status: SemanticInputStatus) -> Self {
        match status {
            SemanticInputStatus::Cancelled => {
                Self::Operational(DerivationExecutionCause::Cancelled)
            }
            SemanticInputStatus::ExceededBudget { .. } => {
                Self::Operational(DerivationExecutionCause::Budget)
            }
            SemanticInputStatus::Complete => Self::Complete,
            SemanticInputStatus::Ambiguous
            | SemanticInputStatus::Unknown
            | SemanticInputStatus::Unsupported { .. }
            | SemanticInputStatus::Unproven => Self::Content,
        }
    }

    pub fn combine(self, incoming: Self) -> Self {
        match (self, incoming) {
            (Self::Operational(DerivationExecutionCause::Cancelled), _)
            | (_, Self::Operational(DerivationExecutionCause::Cancelled)) => {
                Self::Operational(DerivationExecutionCause::Cancelled)
            }
            (Self::Operational(_), _) => self,
            (_, Self::Operational(_)) => incoming,
            (Self::Content, _) | (_, Self::Content) => Self::Content,
            (Self::Complete, Self::Complete) => Self::Complete,
        }
    }

    pub const fn execution_cause(self) -> Option<DerivationExecutionCause> {
        match self {
            Self::Operational(cause) => Some(cause),
            Self::Complete | Self::Content => None,
        }
    }
}
