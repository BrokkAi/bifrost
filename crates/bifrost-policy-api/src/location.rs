//! Validated source locations and report value errors.

use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use serde::de;
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct PolicyByteSpan {
    start: u64,
    end: u64,
}

impl PolicyByteSpan {
    pub fn new(start: u64, end: u64) -> Result<Self, PolicyLocationError> {
        if start > end {
            return Err(PolicyLocationError::ReversedByteSpan { start, end });
        }
        Ok(Self { start, end })
    }

    pub const fn start(&self) -> u64 {
        self.start
    }

    pub const fn end(&self) -> u64 {
        self.end
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct PolicyDisplayRegion {
    start_line: u64,
    start_column: u64,
    end_line: u64,
    end_column: u64,
}

impl PolicyDisplayRegion {
    pub fn new(
        start_line: u64,
        start_column: u64,
        end_line: u64,
        end_column: u64,
    ) -> Result<Self, PolicyLocationError> {
        if [start_line, start_column, end_line, end_column]
            .into_iter()
            .any(|value| value == 0)
        {
            return Err(PolicyLocationError::ZeroDisplayCoordinate);
        }
        if (start_line, start_column) > (end_line, end_column) {
            return Err(PolicyLocationError::ReversedDisplayRegion);
        }
        Ok(Self {
            start_line,
            start_column,
            end_line,
            end_column,
        })
    }

    pub const fn start_line(&self) -> u64 {
        self.start_line
    }

    pub const fn start_column(&self) -> u64 {
        self.start_column
    }

    pub const fn end_line(&self) -> u64 {
        self.end_line
    }

    pub const fn end_column(&self) -> u64 {
        self.end_column
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct PolicySourceLocation {
    path: String,
    byte_span: Option<PolicyByteSpan>,
    region: Option<PolicyDisplayRegion>,
}

impl PolicySourceLocation {
    pub fn artifact(path: WorkspaceRelativePath) -> Self {
        Self {
            path: path.as_str().to_string(),
            byte_span: None,
            region: None,
        }
    }

    pub fn span(
        path: WorkspaceRelativePath,
        byte_span: PolicyByteSpan,
        region: PolicyDisplayRegion,
    ) -> Self {
        Self {
            path: path.as_str().to_string(),
            byte_span: Some(byte_span),
            region: Some(region),
        }
    }

    #[doc(hidden)]
    pub fn span_from_coordinates(
        path: WorkspaceRelativePath,
        start_byte: u64,
        end_byte: u64,
        start_line: u64,
        start_column: u64,
        end_line: u64,
        end_column: u64,
    ) -> Result<Self, String> {
        let byte_span =
            PolicyByteSpan::new(start_byte, end_byte).map_err(|error| error.to_string())?;
        let region = PolicyDisplayRegion::new(start_line, start_column, end_line, end_column)
            .map_err(|error| error.to_string())?;
        Ok(Self::span(path, byte_span, region))
    }

    pub fn try_new(
        path: WorkspaceRelativePath,
        byte_span: Option<PolicyByteSpan>,
        region: Option<PolicyDisplayRegion>,
    ) -> Result<Self, PolicyLocationError> {
        if byte_span.is_some() != region.is_some() {
            return Err(PolicyLocationError::SpanRegionMismatch);
        }
        Ok(Self {
            path: path.as_str().to_string(),
            byte_span,
            region,
        })
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub const fn byte_span(&self) -> Option<PolicyByteSpan> {
        self.byte_span
    }

    pub const fn region(&self) -> Option<PolicyDisplayRegion> {
        self.region
    }

    pub const fn is_artifact_only(&self) -> bool {
        self.byte_span.is_none()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyLocationError {
    ReversedByteSpan { start: u64, end: u64 },
    ZeroDisplayCoordinate,
    ReversedDisplayRegion,
    SpanRegionMismatch,
}

impl fmt::Display for PolicyLocationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReversedByteSpan { start, end } => {
                write!(formatter, "byte span start {start} exceeds end {end}")
            }
            Self::ZeroDisplayCoordinate => {
                formatter.write_str("display lines and columns are one-based")
            }
            Self::ReversedDisplayRegion => {
                formatter.write_str("display region start must not follow its exclusive end")
            }
            Self::SpanRegionMismatch => formatter.write_str(
                "a policy location must carry both byte span and display region, or neither",
            ),
        }
    }
}

impl std::error::Error for PolicyLocationError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportValueError {
    TypestatePartialScopeRequired,
    EmptyIdentifier,
    EmptyCollection {
        field: &'static str,
    },
    IdentifierTooLong {
        max_bytes: usize,
    },
    InvalidIdentifier,
    InvalidPatternProvenance,
    ProseTooLong {
        max_bytes: usize,
    },
    InvalidWorkspacePath,
    AnchorDomainMismatch,
    TerminalDomainMismatch,
    TerminalAnchorPathMismatch,
    UnsupportedTerminalResult,
    ResultLocationMustHaveSpan,
    StableIdentityPathMismatch,
    TooManyItems {
        field: &'static str,
        max_items: usize,
    },
    TooManyBytes {
        field: &'static str,
        max_bytes: u64,
    },
    InconsistentTruncation {
        field: &'static str,
    },
    DuplicateWorkMetric,
    WorkMetricMustBeNamespaced,
    NonCanonicalSet {
        field: &'static str,
    },
    InvalidDeclaredCertaintyReason,
}

impl fmt::Display for ReportValueError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TypestatePartialScopeRequired => formatter.write_str("policy typestate partial requires explicit scope"),
            Self::EmptyIdentifier => formatter.write_str("report identifier must not be empty"),
            Self::EmptyCollection { field } => {
                write!(formatter, "{field} must contain at least one item")
            }
            Self::IdentifierTooLong { max_bytes } => {
                write!(
                    formatter,
                    "report identifier must be at most {max_bytes} bytes"
                )
            }
            Self::InvalidIdentifier => formatter.write_str(
                "report identifier must use lowercase ASCII alphanumerics, `.`, `-`, or `_`",
            ),
            Self::InvalidPatternProvenance => formatter.write_str(
                "admitted pattern witness provenance must identify one bounded field and exact binder",
            ),
            Self::ProseTooLong { max_bytes } => {
                write!(formatter, "report text must be at most {max_bytes} bytes")
            }
            Self::InvalidWorkspacePath => {
                formatter.write_str("report path must be normalized and workspace-relative")
            }
            Self::AnchorDomainMismatch => {
                formatter.write_str("match evidence domain does not match its anchor domain")
            }
            Self::TerminalDomainMismatch => formatter
                .write_str("match evidence terminal domain does not match its declared domain"),
            Self::TerminalAnchorPathMismatch => {
                formatter.write_str("match evidence terminal path does not match its anchor path")
            }
            Self::UnsupportedTerminalResult => formatter
                .write_str("match evidence terminal must be an accepted diagnostic result domain"),
            Self::ResultLocationMustHaveSpan => formatter
                .write_str("non-file query provenance requires a span-bearing source location"),
            Self::StableIdentityPathMismatch => formatter
                .write_str("stable semantic identity path does not match its source location"),
            Self::TooManyItems { field, max_items } => {
                write!(formatter, "{field} must contain at most {max_items} items")
            }
            Self::TooManyBytes { field, max_bytes } => {
                write!(formatter, "{field} must retain at most {max_bytes} bytes")
            }
            Self::InconsistentTruncation { field } => write!(
                formatter,
                "{field} truncation and omitted-count fields are inconsistent"
            ),
            Self::DuplicateWorkMetric => {
                formatter.write_str("policy work metric names must be unique")
            }
            Self::WorkMetricMustBeNamespaced => {
                formatter.write_str("extension work metrics must have a namespaced name")
            }
            Self::NonCanonicalSet { field } => {
                write!(formatter, "{field} must be sorted, unique, and non-empty")
            }
            Self::InvalidDeclaredCertaintyReason => write!(
                formatter,
                "a policy-declared certainty reason must be nonblank single-line text of at most {} bytes",
                crate::MAX_DECLARED_CERTAINTY_REASON_BYTES
            ),
        }
    }
}

impl std::error::Error for ReportValueError {}

impl<'de> Deserialize<'de> for PolicyByteSpan {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            start: u64,
            end: u64,
        }

        let wire = Wire::deserialize(deserializer)?;
        Self::new(wire.start, wire.end).map_err(de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for PolicyDisplayRegion {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            start_line: u64,
            start_column: u64,
            end_line: u64,
            end_column: u64,
        }

        let wire = Wire::deserialize(deserializer)?;
        Self::new(
            wire.start_line,
            wire.start_column,
            wire.end_line,
            wire.end_column,
        )
        .map_err(de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for PolicySourceLocation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            path: String,
            byte_span: Option<PolicyByteSpan>,
            region: Option<PolicyDisplayRegion>,
        }

        let wire = Wire::deserialize(deserializer)?;
        let path = WorkspaceRelativePath::new(&wire.path).map_err(de::Error::custom)?;
        Self::try_new(path, wire.byte_span, wire.region).map_err(de::Error::custom)
    }
}

#[doc(hidden)]
pub fn validate_report_identifier(value: &str) -> Result<(), ReportValueError> {
    if value.is_empty() {
        return Err(ReportValueError::EmptyIdentifier);
    }
    if value.len() > 128 {
        return Err(ReportValueError::IdentifierTooLong { max_bytes: 128 });
    }
    if !crate::is_valid_namespaced_identifier(value) {
        return Err(ReportValueError::InvalidIdentifier);
    }
    Ok(())
}

#[doc(hidden)]
pub fn validate_report_prose(value: &str) -> Result<(), ReportValueError> {
    if value.len() > brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES {
        return Err(ReportValueError::ProseTooLong {
            max_bytes: brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES,
        });
    }
    Ok(())
}
