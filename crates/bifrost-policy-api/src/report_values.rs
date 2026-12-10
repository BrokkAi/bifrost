//! Validated source ranges and diagnostic values for policy reports.

use serde::Serialize;
use std::fmt;
use std::ops::Range;

/// Stable byte range in one policy source identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct PolicySourceRange {
    start: u64,
    end: u64,
}

impl PolicySourceRange {
    pub fn new(start: u64, end: u64) -> Result<Self, PolicyReportValueError> {
        if start > end {
            return Err(PolicyReportValueError::ReversedSourceRange { start, end });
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

impl TryFrom<Range<usize>> for PolicySourceRange {
    type Error = PolicyReportValueError;

    fn try_from(range: Range<usize>) -> Result<Self, Self::Error> {
        Self::new(
            u64::try_from(range.start).map_err(|_| PolicyReportValueError::SourceRangeOverflow)?,
            u64::try_from(range.end).map_err(|_| PolicyReportValueError::SourceRangeOverflow)?,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyReportDiagnosticCode {
    WorkspaceSnapshotDeadlineExceeded,
    DiffBaseDeadlineExceeded,
    DiffBaseUnreliable,
    DiffBasePolicyUnqualified,
    SuppressionLoadFailed,
    SuppressionAuditRetentionExceeded,
    ScopeLoadFailed,
    ScopeAuditRetentionExceeded,
    BaselineLoadFailed,
    BaselineAuditRetentionExceeded,
    PacksLoadFailed,
    PackActivationFailed,
    /// No standard-library semantic models were active for a checked language.
    StdlibModelsUnavailable,
    /// The built-in policy catalog rejected a configured pack (#10941). An
    /// error when the batch's built-in selection may be missing its policies,
    /// otherwise a warning.
    BuiltinPolicyPackRejected,
    /// The built-in policy catalog rejected one policy of a loaded pack, such
    /// as one whose pinned identity is stale (#10941). An error when the
    /// batch's built-in selection would have included it, otherwise a
    /// warning.
    BuiltinPolicyRejected,
    /// A policy that reads the identifier typo table ran while the built-in
    /// catalog's table may be incomplete (#10941).
    IdentifierTyposIncomplete,
    /// A policy that reads every registered catalog ran while the built-in
    /// catalog failed or rejected a pack that may have supplied catalogs
    /// (#10941).
    PackCatalogsIncomplete,
    /// A reviewed model under `.bifrost/semantic-models/` could not be
    /// discovered, compiled, registered, or activated (#2493).
    WorkspaceModelLoadFailed,
    /// A reviewed workspace model is registered but held back by its own
    /// review gate, so it contributes nothing to this run (#2493).
    WorkspaceModelInert,
    /// A standard-library pack selected without an exact project toolchain.
    ApproximateStandardLibrary,
    /// A selected Rust dependency declaration pack uses a recorded nearby
    /// rustdoc artifact or feature superset.
    ApproximateDependencyArtifact,
    PolicyLoadFailed,
    PolicyParseFailed,
    PolicyValidationFailed,
    NotExecutableEndpoint,
    DuplicatePolicyId,
    DuplicateEndpointId,
    PolicyCountLimit,
    EndpointCountLimit,
    MatchDirectoryLimit,
    MatchDirectoryManifestMismatch,
    UnsupportedPolicySchemaVersion,
    UnsupportedRqlSchemaVersion,
    ConflictingRqlSchemaVersion,
    ExplicitPolicySchemaVersionRequired,
    ExplicitRqlSchemaVersionRequired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyReportValueError {
    EmptyText {
        field: &'static str,
    },
    TextTooLong {
        field: &'static str,
        max_bytes: usize,
    },
    UnsafeText {
        field: &'static str,
    },
    ReversedSourceRange {
        start: u64,
        end: u64,
    },
    SourceRangeOverflow,
    RangeWithoutSource,
    TooManyRelatedDiagnostics {
        max: usize,
    },
}

impl fmt::Display for PolicyReportValueError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyText { field } => write!(formatter, "{field} must not be empty"),
            Self::TextTooLong { field, max_bytes } => {
                write!(formatter, "{field} must be at most {max_bytes} bytes")
            }
            Self::UnsafeText { field } => {
                write!(
                    formatter,
                    "{field} must not contain control or bidi characters"
                )
            }
            Self::ReversedSourceRange { start, end } => {
                write!(formatter, "source range start {start} exceeds end {end}")
            }
            Self::SourceRangeOverflow => formatter.write_str("source range does not fit in u64"),
            Self::RangeWithoutSource => {
                formatter.write_str("a report diagnostic byte range requires a source identity")
            }
            Self::TooManyRelatedDiagnostics { max } => {
                write!(
                    formatter,
                    "a report diagnostic accepts at most {max} related diagnostics"
                )
            }
        }
    }
}

impl std::error::Error for PolicyReportValueError {}
