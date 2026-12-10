//! Validated suppression documents and analyzer-independent preflight results.

use crate::{
    DEFAULT_POLICY_SUPPRESSION_PATH, FindingIdentityStability, MAX_POLICY_SUPPRESSION_PATH_BYTES,
    PolicyDateError, PolicyEvaluationDate, PolicyFindingId, PolicyId, PolicyIdentifierError,
    PolicySemanticHash, PolicySuppressionDocumentState, PolicySuppressionOptions,
    PolicySuppressionSourceState, Sha256ValueError, TextValidationError, parse_lower_sha256,
    validate_required_text,
};
use brokk_bifrost_analysis::analyzer::semantic::{
    WorkspaceRelativePath, WorkspaceRelativePathError,
};
use brokk_bifrost_analysis::workspace_document::WorkspaceDocumentError;
use serde::{Deserialize, Serialize, Serializer};
use std::{cmp::Ordering, collections::HashMap, fmt, str::FromStr};

pub const MAX_POLICY_SUPPRESSION_DOCUMENT_BYTES: u64 = 256 * 1024;
pub const MAX_POLICY_SUPPRESSIONS: usize = 512;
pub const MAX_POLICY_SUPPRESSION_REASON_BYTES: usize = 4_096;
pub const MAX_POLICY_SUPPRESSION_ACCEPTED_BY_BYTES: usize = 256;
const POLICY_SUPPRESSION_SCHEMA_VERSION: u32 = 1;
const MAX_JSON_ERROR_BYTES: usize = 512;

/// Policy semantic hash recorded by an external reviewer at acceptance time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptedPolicyHash([u8; 32]);

impl AcceptedPolicyHash {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for AcceptedPolicyHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        brokk_bifrost_analysis::analyzer::canonical_hash::write_lower_hex(&self.0, formatter)
    }
}

impl FromStr for AcceptedPolicyHash {
    type Err = Sha256ValueError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse_lower_sha256(value).map(Self)
    }
}

impl Serialize for AcceptedPolicyHash {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySuppressionStatus {
    Accepted,
}

/// One normalized exact strong-finding review decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicySuppressionRecord {
    policy_id: PolicyId,
    finding_id: PolicyFindingId,
    /// The workspace-relative file the accepted finding was reported against.
    ///
    /// Optional, because a finding identity is a hash and older records
    /// predate the field. When it is present a run can tell an identity that
    /// rotated under an edit from one whose file this run never analyzed; when
    /// it is absent the two are indistinguishable. See
    /// [`PolicySuppressionOrphanState`].
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_optional_workspace_relative_path"
    )]
    path: Option<WorkspaceRelativePath>,
    identity_stability: FindingIdentityStability,
    status: PolicySuppressionStatus,
    reason: Box<str>,
    policy_hash_at_acceptance: Option<AcceptedPolicyHash>,
    accepted_by: Option<Box<str>>,
    accepted_at: PolicyEvaluationDate,
    expires_at: Option<PolicyEvaluationDate>,
}

impl PolicySuppressionRecord {
    pub const fn policy_id(&self) -> &PolicyId {
        &self.policy_id
    }

    pub const fn finding_id(&self) -> PolicyFindingId {
        self.finding_id
    }

    pub fn path(&self) -> Option<&WorkspaceRelativePath> {
        self.path.as_ref()
    }

    pub const fn identity_stability(&self) -> FindingIdentityStability {
        self.identity_stability
    }

    pub const fn status(&self) -> PolicySuppressionStatus {
        self.status
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }

    pub const fn policy_hash_at_acceptance(&self) -> Option<AcceptedPolicyHash> {
        self.policy_hash_at_acceptance
    }

    pub fn accepted_by(&self) -> Option<&str> {
        self.accepted_by.as_deref()
    }

    pub const fn accepted_at(&self) -> PolicyEvaluationDate {
        self.accepted_at
    }

    pub const fn expires_at(&self) -> Option<PolicyEvaluationDate> {
        self.expires_at
    }
}

/// Canonically sorted schema-version-one suppression document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicySuppressionDocument {
    schema_version: u32,
    suppressions: Box<[PolicySuppressionRecord]>,
}

impl PolicySuppressionDocument {
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    pub fn suppressions(&self) -> &[PolicySuppressionRecord] {
        &self.suppressions
    }
}

/// The fields needed to author one accepted suppression from a current strong
/// finding. The caller is responsible for proving that the finding is current
/// and strong before constructing this value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySuppressionAuthoringInput {
    pub policy_id: PolicyId,
    pub finding_id: PolicyFindingId,
    pub path: Option<WorkspaceRelativePath>,
    pub policy_hash_at_acceptance: Option<AcceptedPolicyHash>,
    pub accepted_at: PolicyEvaluationDate,
    pub reason: Option<String>,
    pub accepted_by: Option<String>,
    pub expires_at: Option<PolicyEvaluationDate>,
}

/// Parse, update, and serialize one suppression destination.
///
/// `existing_source` is `None` when the destination file does not exist. The
/// returned document is always schema version one, canonically sorted, and
/// terminated by one newline. The caller should check the other configured
/// suppression sources separately before applying the returned text.
pub fn prepare_policy_suppression_document(
    existing_source: Option<&str>,
    input: PolicySuppressionAuthoringInput,
) -> Result<String, PolicySuppressionDocumentError> {
    let mut document = existing_source
        .map(parse_policy_suppression_document)
        .transpose()?
        .unwrap_or_else(|| PolicySuppressionDocument {
            schema_version: POLICY_SUPPRESSION_SCHEMA_VERSION,
            suppressions: Box::new([]),
        });
    let index = document.suppressions.len();
    if index >= MAX_POLICY_SUPPRESSIONS {
        return Err(PolicySuppressionDocumentError::Validation(
            PolicySuppressionValidationError::TooManySuppressions {
                max: MAX_POLICY_SUPPRESSIONS,
            },
        ));
    }

    let record = normalize_authoring_input(index, input)
        .map_err(PolicySuppressionDocumentError::Validation)?;
    if let Some(existing) = document.suppressions.iter().find(|existing| {
        existing.policy_id == record.policy_id && existing.finding_id == record.finding_id
    }) {
        let error = if existing == &record {
            PolicySuppressionValidationError::DuplicateSuppression {
                policy_id: record.policy_id.clone(),
                finding_id: record.finding_id,
            }
        } else {
            PolicySuppressionValidationError::ConflictingSuppression {
                policy_id: record.policy_id.clone(),
                finding_id: record.finding_id,
            }
        };
        return Err(PolicySuppressionDocumentError::Validation(error));
    }

    let mut suppressions = document.suppressions.into_vec();
    suppressions.push(record);
    suppressions.sort_by(compare_suppression_key);
    document.suppressions = suppressions.into_boxed_slice();

    let mut encoded = serde_json::to_string_pretty(&document)
        .expect("policy suppression document serialization cannot fail");
    encoded.push('\n');
    if u64::try_from(encoded.len()).unwrap_or(u64::MAX) > MAX_POLICY_SUPPRESSION_DOCUMENT_BYTES {
        return Err(PolicySuppressionDocumentError::Validation(
            PolicySuppressionValidationError::DocumentTooLarge {
                max_bytes: MAX_POLICY_SUPPRESSION_DOCUMENT_BYTES,
            },
        ));
    }
    Ok(encoded)
}

/// Why one configured source contributed nothing.
#[derive(Debug)]
pub enum PolicySuppressionSourceFailureKind {
    /// The file exists but could not be read or parsed.
    Load(PolicySuppressionLoadError),
    /// Another source already recorded this finding.
    Collision {
        policy_id: PolicyId,
        finding_id: PolicyFindingId,
        first_source: Box<str>,
        identical: bool,
    },
    /// The merged record set is larger than any single document may be.
    TooManyRecords { observed: usize, max: usize },
}

impl fmt::Display for PolicySuppressionSourceFailureKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Load(error) => error.fmt(formatter),
            Self::Collision {
                policy_id,
                finding_id,
                first_source,
                identical,
            } => write!(
                formatter,
                "policy {policy_id} finding {finding_id} is {} `{first_source}`; one finding must have exactly one record",
                if *identical {
                    "already recorded identically in"
                } else {
                    "recorded with different terms in"
                }
            ),
            Self::TooManyRecords { observed, max } => write!(
                formatter,
                "the configured suppression sources hold {observed} records in total, exceeding {max}"
            ),
        }
    }
}

/// One source that failed to load, or a pair of sources that disagree.
#[derive(Debug)]
pub struct PolicySuppressionSourceFailure {
    pub path: Box<str>,
    pub error: PolicySuppressionSourceFailureKind,
}

/// Everything the configured sources contributed to one run.
#[derive(Debug, Default)]
pub struct PolicySuppressionLoadOutcome {
    /// The merged record set, absent when no source produced one.
    pub document: Option<PolicySuppressionDocument>,
    /// Every configured source and its state, in load order.
    pub sources: Vec<PolicySuppressionSourceState>,
    pub failures: Vec<PolicySuppressionSourceFailure>,
}

/// The analyzer-free result of loading every configured suppression source.
///
/// Hosts can perform this bounded configuration check before acquiring an
/// analyzer snapshot, then move the same result into policy evaluation. The
/// load outcome is intentionally owned rather than shared: one request has one
/// parsed suppression document and cannot observe a second read of the files.
#[derive(Debug)]
pub struct PolicySuppressionPreflight {
    outcome: PolicySuppressionLoadOutcome,
}

impl PolicySuppressionPreflight {
    #[doc(hidden)]
    pub fn new(outcome: PolicySuppressionLoadOutcome) -> Self {
        Self { outcome }
    }

    #[doc(hidden)]
    pub fn into_outcome(self) -> PolicySuppressionLoadOutcome {
        self.outcome
    }

    #[doc(hidden)]
    pub fn outcome(&self) -> &PolicySuppressionLoadOutcome {
        &self.outcome
    }

    pub fn is_valid(&self) -> bool {
        self.outcome.failures.is_empty()
    }
}

#[doc(hidden)]
pub fn load_policy_suppressions_with(
    options: &PolicySuppressionOptions,
    mut load: impl FnMut(&str) -> Result<Option<PolicySuppressionDocument>, PolicySuppressionLoadError>,
) -> PolicySuppressionLoadOutcome {
    let mut outcome = PolicySuppressionLoadOutcome::default();
    // Which source claimed each identity, so a collision can name both files.
    let mut claimed: HashMap<(PolicyId, PolicyFindingId), (usize, PolicySuppressionRecord)> =
        HashMap::new();
    let mut order = Vec::new();

    for relative_path in options.source().relative_paths() {
        let (state, loaded) = match load(relative_path) {
            Ok(Some(document)) => (PolicySuppressionDocumentState::Loaded, Some(document)),
            Ok(None) => (PolicySuppressionDocumentState::NotFound, None),
            Err(error) => {
                outcome.failures.push(PolicySuppressionSourceFailure {
                    path: relative_path.into(),
                    error: PolicySuppressionSourceFailureKind::Load(error),
                });
                (PolicySuppressionDocumentState::Invalid, None)
            }
        };
        let source_index = outcome.sources.len();
        outcome
            .sources
            .push(PolicySuppressionSourceState::new(relative_path, state));
        let Some(document) = loaded else {
            continue;
        };
        for record in document.suppressions() {
            let key = (record.policy_id.clone(), record.finding_id);
            match claimed.get(&key) {
                Some((first_index, first)) => {
                    outcome.failures.push(PolicySuppressionSourceFailure {
                        path: relative_path.into(),
                        error: PolicySuppressionSourceFailureKind::Collision {
                            policy_id: record.policy_id.clone(),
                            finding_id: record.finding_id,
                            first_source: outcome.sources[*first_index].path().into(),
                            identical: first == record,
                        },
                    });
                }
                None => {
                    claimed.insert(key.clone(), (source_index, record.clone()));
                    order.push(key);
                }
            }
        }
    }

    // Any collision leaves the merged set ambiguous, so apply none of it and
    // let the caller report the run unreliable rather than guess.
    if !outcome.failures.is_empty() {
        for source in &mut outcome.sources {
            if source.state() == PolicySuppressionDocumentState::Loaded {
                *source = PolicySuppressionSourceState::new(
                    source.path(),
                    PolicySuppressionDocumentState::Invalid,
                );
            }
        }
        return outcome;
    }
    if order.is_empty() {
        return outcome;
    }
    if order.len() > MAX_POLICY_SUPPRESSIONS {
        outcome.failures.push(PolicySuppressionSourceFailure {
            path: DEFAULT_POLICY_SUPPRESSION_PATH.into(),
            error: PolicySuppressionSourceFailureKind::TooManyRecords {
                observed: order.len(),
                max: MAX_POLICY_SUPPRESSIONS,
            },
        });
        return outcome;
    }

    let mut suppressions = order
        .into_iter()
        .map(|key| {
            claimed
                .remove(&key)
                .expect("every ordered key was inserted exactly once")
                .1
        })
        .collect::<Vec<_>>();
    suppressions.sort_by(compare_suppression_key);
    suppressions.shrink_to_fit();
    outcome.document = Some(PolicySuppressionDocument {
        schema_version: POLICY_SUPPRESSION_SCHEMA_VERSION,
        suppressions: suppressions.into_boxed_slice(),
    });
    outcome
}

pub fn parse_policy_suppression_document(
    source: &str,
) -> Result<PolicySuppressionDocument, PolicySuppressionDocumentError> {
    if u64::try_from(source.len()).unwrap_or(u64::MAX) > MAX_POLICY_SUPPRESSION_DOCUMENT_BYTES {
        return Err(PolicySuppressionDocumentError::Validation(
            PolicySuppressionValidationError::DocumentTooLarge {
                max_bytes: MAX_POLICY_SUPPRESSION_DOCUMENT_BYTES,
            },
        ));
    }
    let wire = serde_json::from_str::<WireSuppressionDocument>(source).map_err(|error| {
        PolicySuppressionDocumentError::JsonDecode {
            message: bounded_json_error_message(&error.to_string()),
            line: error.line(),
            column: error.column(),
        }
    })?;
    normalize_wire_document(wire).map_err(PolicySuppressionDocumentError::Validation)
}

fn normalize_wire_document(
    wire: WireSuppressionDocument,
) -> Result<PolicySuppressionDocument, PolicySuppressionValidationError> {
    if wire.schema_version != u64::from(POLICY_SUPPRESSION_SCHEMA_VERSION) {
        return Err(PolicySuppressionValidationError::UnsupportedSchemaVersion {
            observed: wire.schema_version,
        });
    }
    if wire.suppressions.len() > MAX_POLICY_SUPPRESSIONS {
        return Err(PolicySuppressionValidationError::TooManySuppressions {
            max: MAX_POLICY_SUPPRESSIONS,
        });
    }

    let mut suppressions = Vec::with_capacity(wire.suppressions.len());
    for (index, record) in wire.suppressions.into_iter().enumerate() {
        suppressions.push(normalize_wire_record(index, record)?);
    }
    suppressions.sort_by(compare_suppression_key);
    for records in suppressions.windows(2) {
        let previous = &records[0];
        let current = &records[1];
        if compare_suppression_key(previous, current) == Ordering::Equal {
            let error = if previous == current {
                PolicySuppressionValidationError::DuplicateSuppression {
                    policy_id: current.policy_id.clone(),
                    finding_id: current.finding_id,
                }
            } else {
                PolicySuppressionValidationError::ConflictingSuppression {
                    policy_id: current.policy_id.clone(),
                    finding_id: current.finding_id,
                }
            };
            return Err(error);
        }
    }
    suppressions.shrink_to_fit();
    Ok(PolicySuppressionDocument {
        schema_version: POLICY_SUPPRESSION_SCHEMA_VERSION,
        suppressions: suppressions.into_boxed_slice(),
    })
}

fn normalize_wire_record(
    index: usize,
    wire: WireSuppressionRecord,
) -> Result<PolicySuppressionRecord, PolicySuppressionValidationError> {
    let policy_id = PolicyId::new(&wire.policy_id)
        .map_err(|source| PolicySuppressionValidationError::InvalidPolicyId { index, source })?;
    let finding_id = wire
        .finding_id
        .parse()
        .map_err(|source| PolicySuppressionValidationError::InvalidFindingId { index, source })?;
    if wire.identity_stability != "strong" {
        return Err(PolicySuppressionValidationError::IdentityMustBeStrong { index });
    }
    if wire.status != "accepted" {
        return Err(PolicySuppressionValidationError::StatusMustBeAccepted { index });
    }
    validate_required_text(&wire.reason, MAX_POLICY_SUPPRESSION_REASON_BYTES)
        .map_err(|source| PolicySuppressionValidationError::InvalidReason { index, source })?;
    if wire.reason.trim().is_empty() {
        return Err(PolicySuppressionValidationError::BlankReason { index });
    }
    if let Some(accepted_by) = wire.accepted_by.as_deref() {
        validate_required_text(accepted_by, MAX_POLICY_SUPPRESSION_ACCEPTED_BY_BYTES).map_err(
            |source| PolicySuppressionValidationError::InvalidAcceptedBy { index, source },
        )?;
        if accepted_by.trim().is_empty() {
            return Err(PolicySuppressionValidationError::BlankAcceptedBy { index });
        }
    }
    let accepted_at = wire.accepted_at.parse().map_err(|source| {
        PolicySuppressionValidationError::InvalidDate {
            index,
            field: PolicySuppressionDateField::AcceptedAt,
            source,
        }
    })?;
    let expires_at = wire
        .expires_at
        .as_deref()
        .map(str::parse)
        .transpose()
        .map_err(|source| PolicySuppressionValidationError::InvalidDate {
            index,
            field: PolicySuppressionDateField::ExpiresAt,
            source,
        })?;
    if expires_at.is_some_and(|expires_at| expires_at < accepted_at) {
        return Err(PolicySuppressionValidationError::ExpirationBeforeAcceptance { index });
    }
    let policy_hash_at_acceptance = wire
        .policy_hash_at_acceptance
        .as_deref()
        .map(str::parse)
        .transpose()
        .map_err(
            |source| PolicySuppressionValidationError::InvalidAcceptedPolicyHash { index, source },
        )?;
    let path = wire
        .path
        .as_deref()
        .map(WorkspaceRelativePath::new)
        .transpose()
        .map_err(|source| PolicySuppressionValidationError::InvalidPath { index, source })?;
    if path
        .as_ref()
        .is_some_and(|path| path.as_str().len() > MAX_POLICY_SUPPRESSION_PATH_BYTES)
    {
        return Err(PolicySuppressionValidationError::PathTooLong {
            index,
            max_bytes: MAX_POLICY_SUPPRESSION_PATH_BYTES,
        });
    }

    Ok(PolicySuppressionRecord {
        policy_id,
        finding_id,
        path,
        identity_stability: FindingIdentityStability::Strong,
        status: PolicySuppressionStatus::Accepted,
        reason: wire.reason.into_boxed_str(),
        policy_hash_at_acceptance,
        accepted_by: wire.accepted_by.map(String::into_boxed_str),
        accepted_at,
        expires_at,
    })
}

fn normalize_authoring_input(
    index: usize,
    input: PolicySuppressionAuthoringInput,
) -> Result<PolicySuppressionRecord, PolicySuppressionValidationError> {
    let reason = input
        .reason
        .filter(|reason| !reason.trim().is_empty())
        .unwrap_or_else(|| "unspecified".to_owned());
    validate_required_text(&reason, MAX_POLICY_SUPPRESSION_REASON_BYTES)
        .map_err(|source| PolicySuppressionValidationError::InvalidReason { index, source })?;

    if let Some(accepted_by) = input.accepted_by.as_deref() {
        validate_required_text(accepted_by, MAX_POLICY_SUPPRESSION_ACCEPTED_BY_BYTES).map_err(
            |source| PolicySuppressionValidationError::InvalidAcceptedBy { index, source },
        )?;
        if accepted_by.trim().is_empty() {
            return Err(PolicySuppressionValidationError::BlankAcceptedBy { index });
        }
    }
    if input
        .expires_at
        .is_some_and(|expires_at| expires_at < input.accepted_at)
    {
        return Err(PolicySuppressionValidationError::ExpirationBeforeAcceptance { index });
    }
    if input
        .path
        .as_ref()
        .is_some_and(|path| path.as_str().len() > MAX_POLICY_SUPPRESSION_PATH_BYTES)
    {
        return Err(PolicySuppressionValidationError::PathTooLong {
            index,
            max_bytes: MAX_POLICY_SUPPRESSION_PATH_BYTES,
        });
    }

    Ok(PolicySuppressionRecord {
        policy_id: input.policy_id,
        finding_id: input.finding_id,
        path: input.path,
        identity_stability: FindingIdentityStability::Strong,
        status: PolicySuppressionStatus::Accepted,
        reason: reason.into_boxed_str(),
        policy_hash_at_acceptance: input.policy_hash_at_acceptance,
        accepted_by: input.accepted_by.map(String::into_boxed_str),
        accepted_at: input.accepted_at,
        expires_at: input.expires_at,
    })
}

/// Emit the record's optional path as the same portable slash-separated
/// string the loader accepted. `WorkspaceRelativePath` is not `Serialize`,
/// and the field is skipped entirely when absent.
fn serialize_optional_workspace_relative_path<S>(
    path: &Option<WorkspaceRelativePath>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match path {
        Some(path) => serializer.serialize_some(path.as_str()),
        None => serializer.serialize_none(),
    }
}

fn compare_suppression_key(
    left: &PolicySuppressionRecord,
    right: &PolicySuppressionRecord,
) -> Ordering {
    compare_suppression_identity(
        &left.policy_id,
        left.finding_id,
        &right.policy_id,
        right.finding_id,
    )
}

#[doc(hidden)]
pub fn compare_suppression_identity(
    left_policy_id: &PolicyId,
    left_finding_id: PolicyFindingId,
    right_policy_id: &PolicyId,
    right_finding_id: PolicyFindingId,
) -> Ordering {
    (left_policy_id, left_finding_id).cmp(&(right_policy_id, right_finding_id))
}

/// Truncate one serde_json decode message to a bounded, char-safe prefix for
/// report diagnostics. Shared by the suppression and baseline document kinds.
#[doc(hidden)]
pub fn bounded_json_error_message(message: &str) -> Box<str> {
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
struct WireSuppressionDocument {
    schema_version: u64,
    suppressions: Vec<WireSuppressionRecord>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSuppressionRecord {
    policy_id: String,
    finding_id: String,
    #[serde(default)]
    path: Option<String>,
    identity_stability: String,
    status: String,
    reason: String,
    policy_hash_at_acceptance: Option<String>,
    accepted_by: Option<String>,
    accepted_at: String,
    expires_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicySuppressionDocumentError {
    JsonDecode {
        message: Box<str>,
        line: usize,
        column: usize,
    },
    Validation(PolicySuppressionValidationError),
}

impl fmt::Display for PolicySuppressionDocumentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::JsonDecode {
                message,
                line,
                column,
            } => crate::fmt_policy_json_decode_error(
                formatter,
                "suppression",
                message,
                *line,
                *column,
            ),
            Self::Validation(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for PolicySuppressionDocumentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::JsonDecode { .. } => None,
            Self::Validation(error) => Some(error),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicySuppressionValidationError {
    DocumentTooLarge {
        max_bytes: u64,
    },
    UnsupportedSchemaVersion {
        observed: u64,
    },
    TooManySuppressions {
        max: usize,
    },
    InvalidPolicyId {
        index: usize,
        source: PolicyIdentifierError,
    },
    InvalidFindingId {
        index: usize,
        source: Sha256ValueError,
    },
    IdentityMustBeStrong {
        index: usize,
    },
    StatusMustBeAccepted {
        index: usize,
    },
    InvalidReason {
        index: usize,
        source: TextValidationError,
    },
    BlankReason {
        index: usize,
    },
    InvalidAcceptedBy {
        index: usize,
        source: TextValidationError,
    },
    BlankAcceptedBy {
        index: usize,
    },
    InvalidDate {
        index: usize,
        field: PolicySuppressionDateField,
        source: PolicyDateError,
    },
    ExpirationBeforeAcceptance {
        index: usize,
    },
    InvalidAcceptedPolicyHash {
        index: usize,
        source: Sha256ValueError,
    },
    InvalidPath {
        index: usize,
        source: WorkspaceRelativePathError,
    },
    PathTooLong {
        index: usize,
        max_bytes: usize,
    },
    DuplicateSuppression {
        policy_id: PolicyId,
        finding_id: PolicyFindingId,
    },
    ConflictingSuppression {
        policy_id: PolicyId,
        finding_id: PolicyFindingId,
    },
}

impl fmt::Display for PolicySuppressionValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DocumentTooLarge { max_bytes } => {
                write!(formatter, "suppression document exceeds {max_bytes} bytes")
            }
            Self::UnsupportedSchemaVersion { observed } => write!(
                formatter,
                "unsupported suppression schema version {observed}; expected {POLICY_SUPPRESSION_SCHEMA_VERSION}"
            ),
            Self::TooManySuppressions { max } => {
                write!(
                    formatter,
                    "suppression document may contain at most {max} records"
                )
            }
            Self::InvalidPolicyId { index, source } => {
                write!(
                    formatter,
                    "suppression {index} has an invalid policy_id: {source}"
                )
            }
            Self::InvalidFindingId { index, source } => write!(
                formatter,
                "suppression {index} has an invalid finding_id: {source}"
            ),
            Self::IdentityMustBeStrong { index } => write!(
                formatter,
                "suppression {index} identity_stability must be strong"
            ),
            Self::StatusMustBeAccepted { index } => {
                write!(formatter, "suppression {index} status must be accepted")
            }
            Self::InvalidReason { index, source } => {
                write!(
                    formatter,
                    "suppression {index} has an invalid reason: {source}"
                )
            }
            Self::BlankReason { index } => {
                write!(formatter, "suppression {index} reason must not be blank")
            }
            Self::InvalidAcceptedBy { index, source } => write!(
                formatter,
                "suppression {index} has invalid accepted_by text: {source}"
            ),
            Self::BlankAcceptedBy { index } => write!(
                formatter,
                "suppression {index} accepted_by must not be blank when present"
            ),
            Self::InvalidDate {
                index,
                field,
                source,
            } => write!(
                formatter,
                "suppression {index} has invalid {}: {source}",
                field.as_str()
            ),
            Self::ExpirationBeforeAcceptance { index } => write!(
                formatter,
                "suppression {index} expires_at must not precede accepted_at"
            ),
            Self::InvalidAcceptedPolicyHash { index, source } => write!(
                formatter,
                "suppression {index} has invalid policy_hash_at_acceptance: {source}"
            ),
            Self::InvalidPath { index, source } => {
                write!(formatter, "suppression {index} has invalid path: {source}")
            }
            Self::PathTooLong { index, max_bytes } => write!(
                formatter,
                "suppression {index} path exceeds {max_bytes} bytes"
            ),
            Self::DuplicateSuppression {
                policy_id,
                finding_id,
            } => write!(
                formatter,
                "duplicate suppression for policy {policy_id} finding {finding_id}"
            ),
            Self::ConflictingSuppression {
                policy_id,
                finding_id,
            } => write!(
                formatter,
                "conflicting suppression records for policy {policy_id} finding {finding_id}"
            ),
        }
    }
}

impl std::error::Error for PolicySuppressionValidationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidPolicyId { source, .. } => Some(source),
            Self::InvalidFindingId { source, .. }
            | Self::InvalidAcceptedPolicyHash { source, .. } => Some(source),
            Self::InvalidReason { source, .. } | Self::InvalidAcceptedBy { source, .. } => {
                Some(source)
            }
            Self::InvalidDate { source, .. } => Some(source),
            Self::InvalidPath { source, .. } => Some(source),
            Self::PathTooLong { .. }
            | Self::DocumentTooLarge { .. }
            | Self::UnsupportedSchemaVersion { .. }
            | Self::TooManySuppressions { .. }
            | Self::IdentityMustBeStrong { .. }
            | Self::StatusMustBeAccepted { .. }
            | Self::BlankReason { .. }
            | Self::BlankAcceptedBy { .. }
            | Self::ExpirationBeforeAcceptance { .. }
            | Self::DuplicateSuppression { .. }
            | Self::ConflictingSuppression { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicySuppressionDateField {
    AcceptedAt,
    ExpiresAt,
}

impl PolicySuppressionDateField {
    const fn as_str(self) -> &'static str {
        match self {
            Self::AcceptedAt => "accepted_at",
            Self::ExpiresAt => "expires_at",
        }
    }
}

#[derive(Debug)]
pub enum PolicySuppressionLoadError {
    Workspace(WorkspaceDocumentError),
    Document(PolicySuppressionDocumentError),
}

impl fmt::Display for PolicySuppressionLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Workspace(error) => error.fmt(formatter),
            Self::Document(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for PolicySuppressionLoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Workspace(error) => Some(error),
            Self::Document(error) => Some(error),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySuppressionPolicyHashState {
    Matching,
    Drifted,
    Unknown,
}

impl PolicySuppressionPolicyHashState {
    #[doc(hidden)]
    pub fn compare(
        accepted: Option<AcceptedPolicyHash>,
        current: Option<PolicySemanticHash>,
    ) -> Self {
        match (accepted, current) {
            (Some(accepted), Some(current)) if accepted.as_bytes() == current.as_bytes() => {
                Self::Matching
            }
            (Some(_), Some(_)) => Self::Drifted,
            (None, _) | (_, None) => Self::Unknown,
        }
    }
}
