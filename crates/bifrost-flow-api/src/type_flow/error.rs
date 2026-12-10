//! Why a type-flow root could not be planned or solved.

use std::error::Error;
use std::fmt;

use brokk_bifrost_analysis::analyzer::semantic::cfg_algorithms::CfgAlgorithmError;
use brokk_bifrost_analysis::analyzer::semantic::{
    ProgramPointId, SemanticBudgetExceeded, SemanticProviderError,
};
use brokk_bifrost_analysis::analyzer::store::StoreError;

use crate::semantic_summary::ProcedureSummaryBindingError;
use crate::value_flow::plan::ValueFlowPlanError;
use crate::value_flow::solve_error::ValueFlowSolveError;

/// Why one root's class-set plan could not be built.
#[derive(Debug)]
pub enum TypeFlowPlanError {
    /// The closure walk's provider failed on the root's own relations.
    Discovery(SemanticProviderError),
    /// The root's relations were unavailable, so no plan can seed its body.
    RootRelationsUnavailable,
    /// Acquiring the root's own body stopped on the semantic budget. A root
    /// handle minted under another request pays its artifact's census here,
    /// so this is an operational stop, not missing relations.
    RootBudget(SemanticBudgetExceeded),
    WorkspaceEnumeration(std::io::Error),
    Cancelled,
    RefinementBudget(SemanticBudgetExceeded),
    Flow(ValueFlowPlanError),
    GuardControl(CfgAlgorithmError<ProgramPointId>),
    ExternalSummary(ProcedureSummaryBindingError),
}

impl fmt::Display for TypeFlowPlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Discovery(error) => write!(formatter, "type-flow discovery failed: {error}"),
            Self::RootRelationsUnavailable => {
                formatter.write_str("the root procedure's value-flow relations are unavailable")
            }
            Self::RootBudget(error) => {
                write!(
                    formatter,
                    "type-flow root acquisition budget exhausted: {error}"
                )
            }
            Self::WorkspaceEnumeration(error) => {
                write!(formatter, "type-flow workspace enumeration failed: {error}")
            }
            Self::Cancelled => formatter.write_str("type-flow refinement was cancelled"),
            Self::RefinementBudget(error) => {
                write!(formatter, "type-flow refinement budget exhausted: {error}")
            }
            Self::Flow(error) => write!(formatter, "type-flow value-flow plan failed: {error}"),
            Self::GuardControl(error) => {
                write!(
                    formatter,
                    "type-flow guard control analysis failed: {error:?}"
                )
            }
            Self::ExternalSummary(error) => {
                write!(
                    formatter,
                    "type-flow external summary binding failed: {error}"
                )
            }
        }
    }
}

impl Error for TypeFlowPlanError {}

impl From<ValueFlowPlanError> for TypeFlowPlanError {
    fn from(error: ValueFlowPlanError) -> Self {
        Self::Flow(error)
    }
}

/// Why one root's class-set solve could not run.
#[derive(Debug)]
pub enum TypeFlowError {
    Plan(TypeFlowPlanError),
    Solve(ValueFlowSolveError),
    Io(std::io::Error),
    /// An operational failure of this request, never a reusable input fact.
    Store(StoreError),
    Cancelled,
}

impl fmt::Display for TypeFlowError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plan(error) => error.fmt(formatter),
            Self::Solve(error) => write!(formatter, "type-flow solve failed: {error}"),
            Self::Io(error) => write!(formatter, "type-flow workspace enumeration failed: {error}"),
            Self::Store(error) => write!(
                formatter,
                "type-flow store failure ({:?}): {error}",
                error.kind()
            ),
            Self::Cancelled => formatter.write_str("type-flow solve was cancelled"),
        }
    }
}

impl Error for TypeFlowError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Plan(error) => Some(error),
            Self::Solve(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Store(error) => Some(error),
            Self::Cancelled => None,
        }
    }
}

impl From<TypeFlowPlanError> for TypeFlowError {
    fn from(error: TypeFlowPlanError) -> Self {
        Self::Plan(error)
    }
}

impl From<ValueFlowSolveError> for TypeFlowError {
    fn from(error: ValueFlowSolveError) -> Self {
        Self::Solve(error)
    }
}
