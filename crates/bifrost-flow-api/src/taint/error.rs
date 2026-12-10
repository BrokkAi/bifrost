//! Taint solve and ICFG refinement error and stop contracts.

use std::error::Error;
use std::fmt;

use super::edge_function::TaintEdgeFunctionError;
use super::finding::{TaintFindingError, TaintWitnessTruncationCause};
use crate::dataflow::backward_snapshot::BackwardSnapshotDataflowError;
use crate::dataflow::budget::SolverTermination;
use crate::dataflow::ide_result::IdeDataflowError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaintSolveError {
    RootMismatch,
    UniverseMismatch,
    DuplicateTransformSource,
    UnsupportedValueTypeBarriers { operation: &'static str },
    Ide(IdeDataflowError),
    Backward(BackwardSnapshotDataflowError),
}

impl fmt::Display for TaintSolveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootMismatch => {
                formatter.write_str("taint root does not match the analysis plan")
            }
            Self::UniverseMismatch => {
                formatter.write_str("taint transfer uses a different universe")
            }
            Self::DuplicateTransformSource => {
                formatter.write_str("taint transform repeats one source class")
            }
            Self::UnsupportedValueTypeBarriers { operation } => write!(
                formatter,
                "value-type barriers are unsupported for {operation}; use request-local forward ICFG refinement"
            ),
            Self::Ide(error) => error.fmt(formatter),
            Self::Backward(error) => error.fmt(formatter),
        }
    }
}

impl Error for TaintSolveError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Ide(error) => Some(error),
            Self::Backward(error) => Some(error),
            Self::RootMismatch
            | Self::UniverseMismatch
            | Self::DuplicateTransformSource
            | Self::UnsupportedValueTypeBarriers { .. } => None,
        }
    }
}

impl From<TaintEdgeFunctionError> for TaintSolveError {
    fn from(error: TaintEdgeFunctionError) -> Self {
        match error {
            TaintEdgeFunctionError::UniverseMismatch => Self::UniverseMismatch,
            TaintEdgeFunctionError::DuplicateTransformSource => Self::DuplicateTransformSource,
        }
    }
}

impl From<IdeDataflowError> for TaintSolveError {
    fn from(error: IdeDataflowError) -> Self {
        Self::Ide(error)
    }
}

impl From<BackwardSnapshotDataflowError> for TaintSolveError {
    fn from(error: BackwardSnapshotDataflowError) -> Self {
        Self::Backward(error)
    }
}

/// Classifier failures propagate outside discovery's infallible callbacks.
#[derive(Debug)]
pub enum IcfgTaintError {
    Solve(TaintSolveError),
    Findings(TaintFindingError),
    Provider(Box<str>),
    Terminated(SolverTermination),
    RetentionBudget { limit: usize, attempted: usize },
}

impl fmt::Display for IcfgTaintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Solve(e) => e.fmt(f),
            Self::Findings(e) => e.fmt(f),
            Self::Provider(e) => f.write_str(e),
            Self::Terminated(e) => write!(f, "ICFG taint evaluation stopped: {e:?}"),
            Self::RetentionBudget { limit, attempted } => write!(
                f,
                "ICFG taint evaluation retained-byte budget exceeded: attempted {attempted}, limit {limit}"
            ),
        }
    }
}
impl Error for IcfgTaintError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Solve(error) => Some(error),
            Self::Findings(error) => Some(error),
            _ => None,
        }
    }
}

/// Why the captured batch could not establish complete source coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcfgTaintIncomplete {
    Terminated(SolverTermination),
    RetentionBudget { limit: usize, attempted: usize },
    OriginLimit { limit: usize },
    FindingLimit { limit: usize },
    WitnessLimit(TaintWitnessTruncationCause),
    CoverageUnavailable,
}
