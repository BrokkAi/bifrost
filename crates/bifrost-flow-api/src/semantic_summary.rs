//! Errors from binding compiled procedure summaries. The binding algorithm
//! stays in `brokk-bifrost-flow`.

use std::fmt;

use crate::dataflow::reusable_summary::ExternalSummarySetError;
use crate::dataflow::summary_key::SummaryValidationError;

/// Fail-closed errors from compiled procedure-summary binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcedureSummaryBindingError {
    ActiveModelSelection {
        detail: String,
    },
    MissingBinding {
        summary_id: String,
    },
    UnknownBinding {
        summary_id: String,
    },
    AmbiguousTarget {
        summary_id: String,
    },
    TargetMismatch {
        summary_id: String,
    },
    IncompatibleCompatibilityKey {
        summary_id: String,
    },
    UnboundCallee {
        summary_id: String,
        callee_id: String,
    },
    InvalidRecursion,
    UnsupportedLocationBinding {
        summary_id: String,
        location_id: String,
    },
    InvalidContentHash {
        summary_id: String,
    },
    InvalidSummary {
        summary_id: String,
        source: SummaryValidationError,
    },
    InvalidSummarySet {
        source: ExternalSummarySetError,
    },
}

impl fmt::Display for ProcedureSummaryBindingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ActiveModelSelection { detail } => formatter.write_str(detail),
            Self::MissingBinding { summary_id } => {
                write!(
                    formatter,
                    "compiled summary `{summary_id}` has no exact target binding"
                )
            }
            Self::UnknownBinding { summary_id } => {
                write!(
                    formatter,
                    "exact target binding `{summary_id}` has no compiled summary"
                )
            }
            Self::AmbiguousTarget { summary_id } => write!(
                formatter,
                "compiled summary `{summary_id}` does not have one unique exact target"
            ),
            Self::TargetMismatch { summary_id } => write!(
                formatter,
                "compiled summary `{summary_id}` disagrees with its exact structured target"
            ),
            Self::IncompatibleCompatibilityKey { summary_id } => write!(
                formatter,
                "compiled summary `{summary_id}` is incompatible with the consumer summary family"
            ),
            Self::UnboundCallee {
                summary_id,
                callee_id,
            } => write!(
                formatter,
                "compiled summary `{summary_id}` references unbound callee `{callee_id}`"
            ),
            Self::InvalidRecursion => {
                formatter.write_str("compiled summary dependency recursion is invalid")
            }
            Self::UnsupportedLocationBinding {
                summary_id,
                location_id,
            } => write!(
                formatter,
                "compiled summary `{summary_id}` has unsupported location binding `{location_id}`"
            ),
            Self::InvalidContentHash { summary_id } => write!(
                formatter,
                "compiled summary `{summary_id}` has an invalid content SHA-256"
            ),
            Self::InvalidSummary { summary_id, source } => {
                write!(
                    formatter,
                    "compiled summary `{summary_id}` lowered to invalid IR: {source}"
                )
            }
            Self::InvalidSummarySet { source } => {
                write!(
                    formatter,
                    "bound external procedure-summary set is invalid: {source}"
                )
            }
        }
    }
}

impl std::error::Error for ProcedureSummaryBindingError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidSummary { source, .. } => Some(source),
            Self::InvalidSummarySet { source } => Some(source),
            _ => None,
        }
    }
}
