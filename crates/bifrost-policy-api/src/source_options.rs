//! Request sources and options shared between policy hosts and execution.

use std::fmt;
use std::path::Path;

use crate::{
    MAX_POLICY_BASELINE_PATH_BYTES, MAX_POLICY_SCOPE_PATH_BYTES, MAX_POLICY_SUPPRESSION_PATH_BYTES,
    RetainedSize, retained_extra, retained_size_with_extra, retained_size_with_field_extra,
};
use brokk_bifrost_analysis::analyzer::semantic::{
    WorkspaceRelativePath, WorkspaceRelativePathError,
};
use serde::Serialize;

pub const DEFAULT_POLICY_BASELINE_PATH: &str = ".bifrost/baseline.json";
/// Location used to load one baseline document.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PolicyBaselineSource {
    #[default]
    Conventional,
    Explicit(WorkspaceRelativePath),
}

impl PolicyBaselineSource {
    pub fn explicit_portable(path: impl AsRef<str>) -> Result<Self, PolicyBaselineSourceError> {
        Self::from_workspace_path(WorkspaceRelativePath::new(path)?)
    }

    pub fn relative_path(&self) -> &str {
        match self {
            Self::Conventional => DEFAULT_POLICY_BASELINE_PATH,
            Self::Explicit(path) => path.as_str(),
        }
    }

    fn from_workspace_path(path: WorkspaceRelativePath) -> Result<Self, PolicyBaselineSourceError> {
        if path.as_str().len() > MAX_POLICY_BASELINE_PATH_BYTES {
            return Err(PolicyBaselineSourceError::TooLong {
                max_bytes: MAX_POLICY_BASELINE_PATH_BYTES,
            });
        }
        Ok(Self::Explicit(path))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PolicyBaselineOptions {
    source: PolicyBaselineSource,
}

impl PolicyBaselineOptions {
    pub const fn new(source: PolicyBaselineSource) -> Self {
        Self { source }
    }

    pub const fn source(&self) -> &PolicyBaselineSource {
        &self.source
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyBaselineSourceError {
    Path(WorkspaceRelativePathError),
    TooLong { max_bytes: usize },
}

impl From<WorkspaceRelativePathError> for PolicyBaselineSourceError {
    fn from(error: WorkspaceRelativePathError) -> Self {
        Self::Path(error)
    }
}

impl fmt::Display for PolicyBaselineSourceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Path(error) => error.fmt(formatter),
            Self::TooLong { max_bytes } => {
                write!(formatter, "baseline path must be at most {max_bytes} bytes")
            }
        }
    }
}

impl std::error::Error for PolicyBaselineSourceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Path(error) => Some(error),
            Self::TooLong { .. } => None,
        }
    }
}

pub const DEFAULT_POLICY_SCOPE_PATH: &str = ".bifrost/policy-scope.json";
/// Location used to load one scope document.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PolicyScopeSource {
    #[default]
    Conventional,
    Explicit(WorkspaceRelativePath),
}

impl PolicyScopeSource {
    pub fn explicit_portable(path: impl AsRef<str>) -> Result<Self, PolicyScopeSourceError> {
        Self::from_workspace_path(WorkspaceRelativePath::new(path)?)
    }

    pub fn relative_path(&self) -> &str {
        match self {
            Self::Conventional => DEFAULT_POLICY_SCOPE_PATH,
            Self::Explicit(path) => path.as_str(),
        }
    }

    fn from_workspace_path(path: WorkspaceRelativePath) -> Result<Self, PolicyScopeSourceError> {
        if path.as_str().len() > MAX_POLICY_SCOPE_PATH_BYTES {
            return Err(PolicyScopeSourceError::TooLong {
                max_bytes: MAX_POLICY_SCOPE_PATH_BYTES,
            });
        }
        Ok(Self::Explicit(path))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PolicyScopeOptions {
    source: PolicyScopeSource,
}

impl PolicyScopeOptions {
    pub const fn new(source: PolicyScopeSource) -> Self {
        Self { source }
    }

    pub const fn source(&self) -> &PolicyScopeSource {
        &self.source
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyScopeSourceError {
    Path(WorkspaceRelativePathError),
    TooLong { max_bytes: usize },
}

impl From<WorkspaceRelativePathError> for PolicyScopeSourceError {
    fn from(error: WorkspaceRelativePathError) -> Self {
        Self::Path(error)
    }
}

impl fmt::Display for PolicyScopeSourceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Path(error) => error.fmt(formatter),
            Self::TooLong { max_bytes } => {
                write!(formatter, "scope path must be at most {max_bytes} bytes")
            }
        }
    }
}

impl std::error::Error for PolicyScopeSourceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Path(error) => Some(error),
            Self::TooLong { .. } => None,
        }
    }
}

/// The projected, checked-in decision record. Its records must name only
/// paths that are published, because this file is published with them.
pub const DEFAULT_POLICY_SUPPRESSION_PATH: &str = ".bifrost/suppressions.json";
/// Checked in, but not published. Holds decisions whose finding lives in a
/// file the publishing repository does not ship.
pub const PRIVATE_POLICY_SUPPRESSION_PATH: &str = ".bifrost/suppressions.private.json";
/// Never checked in. One developer's or agent's working decisions.
pub const LOCAL_POLICY_SUPPRESSION_PATH: &str = ".bifrost/suppressions.local.json";

/// Every conventional source, in load order.
///
/// Splitting the record set by file is what lets each record carry its full
/// provenance. A single published document cannot: a decision about an
/// unpublished file would have to either omit the path -- leaving the record
/// unreadable and the run unable to tell a dead record from an unseen file --
/// or disclose it. Separate files decide that per record instead of per field.
pub const CONVENTIONAL_POLICY_SUPPRESSION_PATHS: [&str; 3] = [
    DEFAULT_POLICY_SUPPRESSION_PATH,
    PRIVATE_POLICY_SUPPRESSION_PATH,
    LOCAL_POLICY_SUPPRESSION_PATH,
];
/// Location used to load one suppression document.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PolicySuppressionSource {
    #[default]
    Conventional,
    Explicit(WorkspaceRelativePath),
}

impl PolicySuppressionSource {
    pub fn explicit(path: impl AsRef<Path>) -> Result<Self, PolicySuppressionSourceError> {
        Self::from_workspace_path(WorkspaceRelativePath::try_from_path(path.as_ref())?)
    }

    pub fn explicit_portable(path: impl AsRef<str>) -> Result<Self, PolicySuppressionSourceError> {
        Self::from_workspace_path(WorkspaceRelativePath::new(path)?)
    }

    /// Every path this source loads, in order.
    ///
    /// An explicit source names exactly one file: an override that silently
    /// also read the conventional files would not be an override.
    pub fn relative_paths(&self) -> Vec<&str> {
        match self {
            Self::Conventional => CONVENTIONAL_POLICY_SUPPRESSION_PATHS.to_vec(),
            Self::Explicit(path) => vec![path.as_str()],
        }
    }

    fn from_workspace_path(
        path: WorkspaceRelativePath,
    ) -> Result<Self, PolicySuppressionSourceError> {
        if path.as_str().len() > MAX_POLICY_SUPPRESSION_PATH_BYTES {
            return Err(PolicySuppressionSourceError::TooLong {
                max_bytes: MAX_POLICY_SUPPRESSION_PATH_BYTES,
            });
        }
        Ok(Self::Explicit(path))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PolicySuppressionOptions {
    source: PolicySuppressionSource,
}

impl PolicySuppressionOptions {
    pub const fn new(source: PolicySuppressionSource) -> Self {
        Self { source }
    }

    pub const fn source(&self) -> &PolicySuppressionSource {
        &self.source
    }

    /// The identity to attach to a diagnostic that concerns the suppression
    /// configuration as a whole rather than one document, such as an audit
    /// that outgrew its retention budget. Always the first configured source.
    pub fn primary_relative_path(&self) -> &str {
        self.source
            .relative_paths()
            .first()
            .copied()
            .unwrap_or(DEFAULT_POLICY_SUPPRESSION_PATH)
    }

    /// Every configured source reported in one uniform state, for a run that
    /// ended before the sources could be consulted. Reporting the configured
    /// set is what distinguishes "not consulted" from "not configured".
    pub fn source_states(
        &self,
        state: PolicySuppressionDocumentState,
    ) -> Vec<PolicySuppressionSourceState> {
        self.source
            .relative_paths()
            .into_iter()
            .map(|path| PolicySuppressionSourceState::new(path, state))
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicySuppressionSourceError {
    Path(WorkspaceRelativePathError),
    TooLong { max_bytes: usize },
}

impl From<WorkspaceRelativePathError> for PolicySuppressionSourceError {
    fn from(error: WorkspaceRelativePathError) -> Self {
        Self::Path(error)
    }
}

impl fmt::Display for PolicySuppressionSourceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Path(error) => error.fmt(formatter),
            Self::TooLong { max_bytes } => write!(
                formatter,
                "suppression path must be at most {max_bytes} bytes"
            ),
        }
    }
}

impl std::error::Error for PolicySuppressionSourceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Path(error) => Some(error),
            Self::TooLong { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySuppressionDocumentState {
    NotEvaluated,
    NotFound,
    Loaded,
    Invalid,
}

/// What one configured suppression source contributed to this run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicySuppressionSourceState {
    path: Box<str>,
    state: PolicySuppressionDocumentState,
}

impl PolicySuppressionSourceState {
    #[doc(hidden)]
    pub fn new(path: &str, state: PolicySuppressionDocumentState) -> Self {
        Self {
            path: path.into(),
            state,
        }
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub const fn state(&self) -> PolicySuppressionDocumentState {
        self.state
    }
}

impl RetainedSize for PolicyBaselineSource {
    fn retained_size(&self) -> usize {
        retained_size_with_extra(
            self,
            match self {
                Self::Conventional => 0,
                Self::Explicit(path) => retained_extra(path),
            },
        )
    }
}

impl RetainedSize for PolicyBaselineOptions {
    fn retained_size(&self) -> usize {
        retained_size_with_field_extra(self, self.source())
    }
}
