//! Failure of one value-flow summary solve.

use std::{error::Error, fmt};

use brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle;

use crate::dataflow::budget::SolverBudgetExceeded;
use crate::dataflow::input::DataflowError;
use crate::dataflow::summary_result::SummaryDataflowError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueFlowSolveError {
    RootMismatch,
    CallContextRequired,
    CaptureProjectionCancelled,
    CaptureProjectionBudgetExceeded(SolverBudgetExceeded),
    InvalidResult,
    Plan(super::plan::ValueFlowPlanError),
    Summary(SummaryDataflowError),
    Snapshot(DataflowError),
}

impl ValueFlowSolveError {
    #[doc(hidden)]
    pub const fn mandatory_summary_cut_miss(&self) -> Option<&ProcedureHandle> {
        match self {
            Self::Summary(SummaryDataflowError::MandatorySummaryCutMiss { procedure }) => {
                Some(procedure)
            }
            Self::RootMismatch
            | Self::CallContextRequired
            | Self::InvalidResult
            | Self::Plan(_)
            | Self::Summary(_)
            | Self::Snapshot(_)
            | Self::CaptureProjectionCancelled
            | Self::CaptureProjectionBudgetExceeded(_) => None,
        }
    }
}

impl fmt::Display for ValueFlowSolveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CaptureProjectionCancelled => {
                formatter.write_str("callback capture projection cancelled")
            }
            Self::CaptureProjectionBudgetExceeded(error) => error.fmt(formatter),
            Self::CallContextRequired => {
                formatter.write_str("contextual call bindings require contextual summary execution")
            }
            Self::RootMismatch => formatter.write_str("value-flow root does not match the plan"),
            Self::InvalidResult => {
                formatter.write_str("value-flow result contains an invalid fact")
            }
            Self::Plan(error) => error.fmt(formatter),
            Self::Summary(error) => error.fmt(formatter),
            Self::Snapshot(error) => error.fmt(formatter),
        }
    }
}

impl Error for ValueFlowSolveError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Plan(error) => Some(error),
            Self::Summary(error) => Some(error),
            Self::Snapshot(error) => Some(error),
            Self::CaptureProjectionBudgetExceeded(error) => Some(error),
            Self::RootMismatch
            | Self::CallContextRequired
            | Self::CaptureProjectionCancelled
            | Self::InvalidResult => None,
        }
    }
}

impl From<super::plan::ValueFlowPlanError> for ValueFlowSolveError {
    fn from(error: super::plan::ValueFlowPlanError) -> Self {
        Self::Plan(error)
    }
}

impl From<SummaryDataflowError> for ValueFlowSolveError {
    fn from(error: SummaryDataflowError) -> Self {
        Self::Summary(error)
    }
}

impl From<DataflowError> for ValueFlowSolveError {
    fn from(error: DataflowError) -> Self {
        Self::Snapshot(error)
    }
}
