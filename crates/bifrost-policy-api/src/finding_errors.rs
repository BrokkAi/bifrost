//! Errors for validating policy findings and runs.

use crate::{CompletionReasonError, FindingIncompleteReason, ReportValueError, WitnessId};
use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub enum PolicyFindingError {
    Value(ReportValueError),
    EmptyMessage,
    InvalidModelAttribution(&'static str),
    PrimaryEvidencePathMismatch,
    PrimaryLocationDomainMismatch,
    PrimaryTerminalLocationMismatch,
    MissingCompletenessReason { reason: FindingIncompleteReason },
    DuplicateWitnessId,
    DanglingWitnessReference { witness_id: WitnessId },
    CvssVulnerabilityIdentityMismatch,
    CvssSourceScenarioJoinMismatch,
    SuppressionRequiresStrongIdentity,
    DuplicateSuppressionAttachment,
    DuplicateScopeAttachment,
    DuplicateDiffAttachment,
    BaselineRequiresStrongIdentity,
    DuplicateBaselineAttachment,
}

impl PolicyFindingError {
    #[doc(hidden)]
    pub const fn is_budget_limit_exceeded(&self) -> bool {
        matches!(
            self,
            Self::Value(
                ReportValueError::TooManyItems { .. } | ReportValueError::TooManyBytes { .. }
            )
        )
    }
}

impl From<ReportValueError> for PolicyFindingError {
    fn from(value: ReportValueError) -> Self {
        Self::Value(value)
    }
}

impl fmt::Display for PolicyFindingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Value(error) => error.fmt(formatter),
            Self::EmptyMessage => formatter.write_str("finding message must not be empty"),
            Self::InvalidModelAttribution(reason) => formatter.write_str(reason),
            Self::PrimaryEvidencePathMismatch => {
                formatter.write_str("finding primary location does not match its semantic anchor")
            }
            Self::PrimaryLocationDomainMismatch => formatter
                .write_str("finding primary location shape does not match its analysis domain"),
            Self::PrimaryTerminalLocationMismatch => formatter.write_str(
                "finding primary location does not match its typed terminal result location",
            ),
            Self::MissingCompletenessReason { reason } => {
                write!(
                    formatter,
                    "finding completeness is missing reason {reason:?}"
                )
            }
            Self::DuplicateWitnessId => {
                formatter.write_str("finding witness identifiers must be unique")
            }
            Self::DanglingWitnessReference { witness_id } => write!(
                formatter,
                "finding evidence references unretained witness {witness_id}"
            ),
            Self::CvssVulnerabilityIdentityMismatch => formatter
                .write_str("CVSS variant vulnerability identity does not match the finding anchor"),
            Self::CvssSourceScenarioJoinMismatch => formatter
                .write_str("CVSS variant source scenarios do not resolve to the finding evidence"),
            Self::SuppressionRequiresStrongIdentity => {
                formatter.write_str("only a strong finding identity can carry a suppression")
            }
            Self::DuplicateSuppressionAttachment => {
                formatter.write_str("finding already carries a suppression")
            }
            Self::DuplicateScopeAttachment => {
                formatter.write_str("finding already carries a scope decision")
            }
            Self::DuplicateDiffAttachment => {
                formatter.write_str("finding already carries a diff decision")
            }
            Self::BaselineRequiresStrongIdentity => {
                formatter.write_str("only a strong finding identity can carry a baseline decision")
            }
            Self::DuplicateBaselineAttachment => {
                formatter.write_str("finding already carries a baseline decision")
            }
        }
    }
}

impl std::error::Error for PolicyFindingError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyRunError {
    InvalidSubjectVerdicts,
    InvalidCompletion(CompletionReasonError),
    TooManyFindings {
        max: usize,
    },
    TooManyDiagnostics {
        max: usize,
    },
    FindingJoinMismatch,
    DeclaredCertaintyMismatch,
    CompletionDoesNotReflectDiagnostics,
    WeakFindingRequiresIncompleteRun,
    OmittedFindingsRequireIncompleteRun,
    TooManyObligations {
        max: usize,
    },
    InconsistentObligationTruncation,
    ObligationsRequireInconclusiveRun,
    FindingBudgetViolation,
    ApproximateModelAttributionUnavailable,
    /// A finding refused an approximate-model marker for a reason other than
    /// a report budget, so the marker itself is invalid.
    ModelAttributionRejected(String),
    RetainedReportBytesExceeded {
        max: usize,
    },
}

impl PolicyRunError {
    #[doc(hidden)]
    pub fn model_attribution_rejected(error: &PolicyFindingError) -> Self {
        Self::ModelAttributionRejected(format!("{error:?}"))
    }
}

impl From<CompletionReasonError> for PolicyRunError {
    fn from(value: CompletionReasonError) -> Self {
        Self::InvalidCompletion(value)
    }
}

impl fmt::Display for PolicyRunError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSubjectVerdicts => {
                formatter.write_str("invalid subject verdict ordering, shape, or finding join")
            }
            Self::InvalidCompletion(error) => error.fmt(formatter),
            Self::TooManyFindings { max } => {
                write!(formatter, "policy run accepts at most {max} findings")
            }
            Self::TooManyDiagnostics { max } => {
                write!(formatter, "policy run accepts at most {max} diagnostics")
            }
            Self::DeclaredCertaintyMismatch => {
                formatter.write_str("finding does not carry the policy declared certainty")
            }
            Self::FindingJoinMismatch => formatter.write_str(
                "every finding must join its run by policy ID, policy hash, and analysis type",
            ),
            Self::CompletionDoesNotReflectDiagnostics => formatter.write_str(
                "policy run completion does not reflect retained or omitted diagnostic impact",
            ),
            Self::WeakFindingRequiresIncompleteRun => formatter.write_str(
                "a weak finding identity requires stable_anchor_unavailable run completion",
            ),
            Self::OmittedFindingsRequireIncompleteRun => {
                formatter.write_str("omitted findings require an incomplete run")
            }
            Self::TooManyObligations { max } => {
                write!(formatter, "policy run accepts at most {max} obligations")
            }
            Self::InconsistentObligationTruncation => formatter
                .write_str("policy run obligation truncation flag and omitted count disagree"),
            Self::ObligationsRequireInconclusiveRun => {
                formatter.write_str("unmet obligations require an inconclusive run completion")
            }
            Self::FindingBudgetViolation => {
                formatter.write_str("a finding exceeds the original host budget")
            }
            Self::ApproximateModelAttributionUnavailable => formatter.write_str(
                "an active approximate model lacks the provenance required to mark findings",
            ),
            Self::ModelAttributionRejected(error) => {
                write!(
                    formatter,
                    "a finding rejected its approximate model marker: {error}"
                )
            }
            Self::RetainedReportBytesExceeded { max } => {
                write!(formatter, "policy run retains more than {max} bytes")
            }
        }
    }
}

impl std::error::Error for PolicyRunError {}
