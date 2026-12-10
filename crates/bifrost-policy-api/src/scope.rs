//! Validated and normalized policy scope documents.

use crate::{
    MAX_POLICY_SCOPE_PATH_BYTES, PolicyCategoryId, PolicyId, PolicyIdentifierError,
    TextValidationError, validate_required_text,
};
use brokk_bifrost_analysis::analyzer::semantic::{
    WorkspaceRelativePath, WorkspaceRelativePathError,
};
use brokk_bifrost_analysis::workspace_document::fmt_json_decode_error;
use serde::{Deserialize, Serialize, Serializer};
use std::cmp::Ordering;
use std::fmt;

pub const MAX_POLICY_SCOPE_DOCUMENT_BYTES: u64 = 256 * 1024;
pub const MAX_POLICY_SCOPES: usize = 256;
pub const MAX_POLICY_SCOPE_REASON_BYTES: usize = 4_096;
pub const MAX_POLICY_SCOPE_SELECTORS: usize = 64;
const POLICY_SCOPE_SCHEMA_VERSION: u32 = 1;
const MAX_JSON_ERROR_BYTES: usize = 512;

#[doc(hidden)]
pub fn serialize_workspace_relative_path<S>(
    path: &WorkspaceRelativePath,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(path.as_str())
}

/// One normalized directory scope entry.
///
/// Empty selector slices mean the entry applies to every policy; a non-empty
/// entry applies to a policy when its id is listed or any of its categories is
/// listed (union semantics).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyScopeEntry {
    #[serde(serialize_with = "serialize_workspace_relative_path")]
    path: WorkspaceRelativePath,
    reason: Box<str>,
    exclude_roots: bool,
    policy_ids: Box<[PolicyId]>,
    policy_categories: Box<[PolicyCategoryId]>,
}

impl PolicyScopeEntry {
    pub fn path(&self) -> &str {
        self.path.as_str()
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }

    pub const fn excludes_roots(&self) -> bool {
        self.exclude_roots
    }

    pub fn policy_ids(&self) -> &[PolicyId] {
        &self.policy_ids
    }

    pub fn policy_categories(&self) -> &[PolicyCategoryId] {
        &self.policy_categories
    }

    /// Whether this entry accepts findings of `policy_id` (with `categories`
    /// from the policy's metadata) anchored at `primary_path`.
    pub fn matches(
        &self,
        primary_path: &str,
        policy_id: &PolicyId,
        categories: &[PolicyCategoryId],
    ) -> bool {
        self.matches_policy(policy_id, categories) && self.contains_path(primary_path)
    }

    /// Whether this opt-in entry excludes `root_path` as an analysis starting
    /// file for `policy_id`. Acceptance matching does not use this method.
    pub fn excludes_root(
        &self,
        root_path: &str,
        policy_id: &PolicyId,
        categories: &[PolicyCategoryId],
    ) -> bool {
        self.exclude_roots && self.matches(root_path, policy_id, categories)
    }

    #[doc(hidden)]
    pub fn matches_policy(&self, policy_id: &PolicyId, categories: &[PolicyCategoryId]) -> bool {
        if self.policy_ids.is_empty() && self.policy_categories.is_empty() {
            return true;
        }
        self.policy_ids.contains(policy_id)
            || categories
                .iter()
                .any(|category| self.policy_categories.contains(category))
    }

    /// The decision metadata attached to a finding this entry accepts.
    #[doc(hidden)]
    pub fn finding_scope(&self) -> PolicyFindingScope {
        PolicyFindingScope {
            path: self.path.as_str().into(),
            reason: self.reason.clone(),
        }
    }

    /// Component-wise directory-prefix test on a portable slash-separated
    /// workspace-relative path, so `tests` matches `tests/a.rs` but not
    /// `tests_extra/a.rs`.
    fn contains_path(&self, primary_path: &str) -> bool {
        let prefix = self.path.as_str();
        primary_path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }
}

/// Canonically sorted schema-version-one scope document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyScopeDocument {
    schema_version: u32,
    scopes: Box<[PolicyScopeEntry]>,
}

impl PolicyScopeDocument {
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    pub fn scopes(&self) -> &[PolicyScopeEntry] {
        &self.scopes
    }

    /// Whether any entry matching `policy_id` excludes `root_path` as an
    /// analysis starting file. Dependency files are not tested here.
    pub fn excludes_root(
        &self,
        root_path: &str,
        policy_id: &PolicyId,
        categories: &[PolicyCategoryId],
    ) -> bool {
        self.scopes
            .iter()
            .any(|entry| entry.excludes_root(root_path, policy_id, categories))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyScopeDocumentState {
    NotEvaluated,
    NotFound,
    Loaded,
    Invalid,
}

/// Active scope metadata attached to a retained finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyFindingScope {
    path: Box<str>,
    reason: Box<str>,
}

impl PolicyFindingScope {
    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }
}

pub fn parse_policy_scope_document(
    source: &str,
) -> Result<PolicyScopeDocument, PolicyScopeDocumentError> {
    if u64::try_from(source.len()).unwrap_or(u64::MAX) > MAX_POLICY_SCOPE_DOCUMENT_BYTES {
        return Err(PolicyScopeDocumentError::Validation(
            PolicyScopeValidationError::DocumentTooLarge {
                max_bytes: MAX_POLICY_SCOPE_DOCUMENT_BYTES,
            },
        ));
    }
    let wire = serde_json::from_str::<WireScopeDocument>(source).map_err(|error| {
        PolicyScopeDocumentError::JsonDecode {
            message: bounded_error_message(&error.to_string()),
            line: error.line(),
            column: error.column(),
        }
    })?;
    normalize_wire_document(wire).map_err(PolicyScopeDocumentError::Validation)
}

fn normalize_wire_document(
    wire: WireScopeDocument,
) -> Result<PolicyScopeDocument, PolicyScopeValidationError> {
    if wire.schema_version != u64::from(POLICY_SCOPE_SCHEMA_VERSION) {
        return Err(PolicyScopeValidationError::UnsupportedSchemaVersion {
            observed: wire.schema_version,
        });
    }
    if wire.scopes.len() > MAX_POLICY_SCOPES {
        return Err(PolicyScopeValidationError::TooManyScopes {
            max: MAX_POLICY_SCOPES,
        });
    }
    let mut scopes = Vec::with_capacity(wire.scopes.len());
    for (index, entry) in wire.scopes.into_iter().enumerate() {
        scopes.push(normalize_wire_entry(index, entry)?);
    }
    scopes.sort_by(compare_scope_key);
    for entries in scopes.windows(2) {
        if compare_scope_key(&entries[0], &entries[1]) == Ordering::Equal {
            return Err(PolicyScopeValidationError::DuplicateScope {
                path: entries[1].path.as_str().into(),
            });
        }
    }
    scopes.shrink_to_fit();
    Ok(PolicyScopeDocument {
        schema_version: POLICY_SCOPE_SCHEMA_VERSION,
        scopes: scopes.into_boxed_slice(),
    })
}

fn normalize_wire_entry(
    index: usize,
    wire: WireScopeEntry,
) -> Result<PolicyScopeEntry, PolicyScopeValidationError> {
    if wire.path.len() > MAX_POLICY_SCOPE_PATH_BYTES {
        return Err(PolicyScopeValidationError::PathTooLong {
            index,
            max_bytes: MAX_POLICY_SCOPE_PATH_BYTES,
        });
    }
    let path = WorkspaceRelativePath::new(&wire.path)
        .map_err(|source| PolicyScopeValidationError::InvalidPath { index, source })?;
    validate_required_text(&wire.reason, MAX_POLICY_SCOPE_REASON_BYTES)
        .map_err(|source| PolicyScopeValidationError::InvalidReason { index, source })?;
    if wire.reason.trim().is_empty() {
        return Err(PolicyScopeValidationError::BlankReason { index });
    }
    let policy_ids = normalize_selector(index, wire.policy_ids, "policy_ids", |value| {
        PolicyId::new(value)
            .map_err(|source| PolicyScopeValidationError::InvalidPolicyId { index, source })
    })?;
    let policy_categories = normalize_selector(
        index,
        wire.policy_categories,
        "policy_categories",
        |value| {
            PolicyCategoryId::new(value).map_err(|source| {
                PolicyScopeValidationError::InvalidPolicyCategory { index, source }
            })
        },
    )?;
    Ok(PolicyScopeEntry {
        path,
        reason: wire.reason.into_boxed_str(),
        exclude_roots: wire.exclude_roots,
        policy_ids,
        policy_categories,
    })
}

fn normalize_selector<T: Ord>(
    index: usize,
    values: Option<Vec<String>>,
    field: &'static str,
    parse: impl Fn(&str) -> Result<T, PolicyScopeValidationError>,
) -> Result<Box<[T]>, PolicyScopeValidationError> {
    let Some(values) = values else {
        return Ok(Box::default());
    };
    if values.is_empty() {
        return Err(PolicyScopeValidationError::EmptySelector { index, field });
    }
    if values.len() > MAX_POLICY_SCOPE_SELECTORS {
        return Err(PolicyScopeValidationError::TooManySelectors {
            index,
            field,
            max: MAX_POLICY_SCOPE_SELECTORS,
        });
    }
    let mut parsed = values
        .iter()
        .map(|value| parse(value))
        .collect::<Result<Vec<_>, _>>()?;
    parsed.sort();
    if parsed.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(PolicyScopeValidationError::DuplicateSelector { index, field });
    }
    Ok(parsed.into_boxed_slice())
}

#[doc(hidden)]
pub fn compare_scope_key(left: &PolicyScopeEntry, right: &PolicyScopeEntry) -> Ordering {
    left.path
        .cmp(&right.path)
        .then_with(|| left.exclude_roots.cmp(&right.exclude_roots))
        .then_with(|| left.policy_ids.cmp(&right.policy_ids))
        .then_with(|| left.policy_categories.cmp(&right.policy_categories))
}

fn bounded_error_message(message: &str) -> Box<str> {
    if message.len() <= MAX_JSON_ERROR_BYTES {
        return message.into();
    }
    let mut end = MAX_JSON_ERROR_BYTES;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &message[..end]).into_boxed_str()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireScopeDocument {
    schema_version: u64,
    scopes: Vec<WireScopeEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireScopeEntry {
    path: String,
    reason: String,
    #[serde(default)]
    exclude_roots: bool,
    #[serde(default)]
    policy_ids: Option<Vec<String>>,
    #[serde(default)]
    policy_categories: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyScopeDocumentError {
    JsonDecode {
        message: Box<str>,
        line: usize,
        column: usize,
    },
    Validation(PolicyScopeValidationError),
}

impl fmt::Display for PolicyScopeDocumentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::JsonDecode {
                message,
                line,
                column,
            } => fmt_json_decode_error(formatter, "scope", message, *line, *column),
            Self::Validation(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for PolicyScopeDocumentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::JsonDecode { .. } => None,
            Self::Validation(error) => Some(error),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyScopeValidationError {
    DocumentTooLarge {
        max_bytes: u64,
    },
    UnsupportedSchemaVersion {
        observed: u64,
    },
    TooManyScopes {
        max: usize,
    },
    PathTooLong {
        index: usize,
        max_bytes: usize,
    },
    InvalidPath {
        index: usize,
        source: WorkspaceRelativePathError,
    },
    InvalidReason {
        index: usize,
        source: TextValidationError,
    },
    BlankReason {
        index: usize,
    },
    EmptySelector {
        index: usize,
        field: &'static str,
    },
    TooManySelectors {
        index: usize,
        field: &'static str,
        max: usize,
    },
    DuplicateSelector {
        index: usize,
        field: &'static str,
    },
    InvalidPolicyId {
        index: usize,
        source: PolicyIdentifierError,
    },
    InvalidPolicyCategory {
        index: usize,
        source: PolicyIdentifierError,
    },
    DuplicateScope {
        path: Box<str>,
    },
}

impl fmt::Display for PolicyScopeValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DocumentTooLarge { max_bytes } => {
                write!(
                    formatter,
                    "scope document must be at most {max_bytes} bytes"
                )
            }
            Self::UnsupportedSchemaVersion { observed } => write!(
                formatter,
                "scope document schema_version {observed} is unsupported; expected {POLICY_SCOPE_SCHEMA_VERSION}"
            ),
            Self::TooManyScopes { max } => {
                write!(formatter, "scope document must list at most {max} scopes")
            }
            Self::PathTooLong { index, max_bytes } => write!(
                formatter,
                "scope {index} path must be at most {max_bytes} bytes"
            ),
            Self::InvalidPath { index, source } => {
                write!(formatter, "scope {index} path is invalid: {source}")
            }
            Self::InvalidReason { index, source } => {
                write!(formatter, "scope {index} reason is invalid: {source}")
            }
            Self::BlankReason { index } => {
                write!(formatter, "scope {index} reason must not be blank")
            }
            Self::EmptySelector { index, field } => write!(
                formatter,
                "scope {index} {field} must not be an empty array; omit the field to select every policy"
            ),
            Self::TooManySelectors { index, field, max } => {
                write!(
                    formatter,
                    "scope {index} {field} must list at most {max} values"
                )
            }
            Self::DuplicateSelector { index, field } => {
                write!(
                    formatter,
                    "scope {index} {field} contains a duplicate value"
                )
            }
            Self::InvalidPolicyId { index, source } => {
                write!(formatter, "scope {index} policy id is invalid: {source}")
            }
            Self::InvalidPolicyCategory { index, source } => {
                write!(
                    formatter,
                    "scope {index} policy category is invalid: {source}"
                )
            }
            Self::DuplicateScope { path } => write!(
                formatter,
                "scope document lists duplicate scopes for path {path}"
            ),
        }
    }
}

impl std::error::Error for PolicyScopeValidationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidPath { source, .. } => Some(source),
            Self::InvalidReason { source, .. } => Some(source),
            Self::InvalidPolicyId { source, .. } | Self::InvalidPolicyCategory { source, .. } => {
                Some(source)
            }
            _ => None,
        }
    }
}
