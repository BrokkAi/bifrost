//! Bounded, capability-confined bulk baseline-acceptance documents (#1881).
//!
//! A baseline document accepts every finding that exists at one explicit
//! acceptance point so later runs gate only on what appears afterwards. It is
//! deliberately a separate document kind from the suppression store: entries
//! are identity-only (strong finding-id hashes grouped per policy), and the
//! prose burden is one batch-level reason instead of one reason per record.
//!
//! Cap rationale. The size target is tens of thousands of entries, two decimal
//! orders above the 512-record suppression cap. [`MAX_POLICY_BASELINE_ENTRIES`]
//! is 100,000: comfortably above a 50k-finding onboarding while still loading
//! in milliseconds, and far above the 10,000 retained-findings-per-batch cap
//! that bounds what one generation run can produce (the headroom admits a
//! hand-merged multi-selection document). One pretty-printed entry line costs
//! about 80 bytes (64 hex digits plus quotes, comma, and indentation), so
//! 100,000 entries encode in about 8 MiB;
//! [`MAX_POLICY_BASELINE_DOCUMENT_BYTES`] doubles that to 16 MiB for metadata
//! and formatting slack.

use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use brokk_bifrost_analysis::workspace_document::{
    WorkspaceDocumentError, WorkspaceRoot, read_optional_workspace_document,
};

use super::classification::{TextValidationError, validate_required_text};
use super::definition::{PolicyId, PolicyIdentifierError, Sha256ValueError};
use super::finding_identity::PolicyFindingId;
use super::report::PolicyReportDocument;
use super::suppression::{AcceptedPolicyHash, PolicyEvaluationDate, bounded_json_error_message};

pub use brokk_bifrost_policy_api::DEFAULT_POLICY_BASELINE_PATH;
pub const MAX_POLICY_BASELINE_DOCUMENT_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_POLICY_BASELINE_ENTRIES: usize = 100_000;
pub const MAX_POLICY_BASELINE_REASON_BYTES: usize = 4_096;
pub const MAX_POLICY_BASELINE_ACCEPTED_BY_BYTES: usize = 256;
pub use brokk_bifrost_policy_api::MAX_POLICY_BASELINE_PATH_BYTES;

/// Upper bound on retained per-entry audit reviews in one baseline review.
///
/// The per-state counts always stay exact; only the entry list truncates,
/// mirroring the diff review's fixed-finding list.
#[cfg(test)]
pub(crate) use brokk_bifrost_policy_api::MAX_BASELINE_REVIEW_ENTRIES;

const POLICY_BASELINE_SCHEMA_VERSION: u32 = 1;

/// One policy's accepted strong finding identities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyBaselinePolicyRecord {
    policy_id: PolicyId,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_hash_at_acceptance: Option<AcceptedPolicyHash>,
    finding_ids: Box<[PolicyFindingId]>,
}

impl PolicyBaselinePolicyRecord {
    pub(crate) fn candidate_matches(&self, finding: &crate::PolicyFinding) -> bool {
        self.policy_id() == finding.policy_id()
            && self.finding_ids.binary_search(&finding.id()).is_ok()
    }

    pub const fn policy_id(&self) -> &PolicyId {
        &self.policy_id
    }

    pub const fn policy_hash_at_acceptance(&self) -> Option<AcceptedPolicyHash> {
        self.policy_hash_at_acceptance
    }

    pub fn finding_ids(&self) -> &[PolicyFindingId] {
        &self.finding_ids
    }
}

/// Canonically sorted schema-version-one baseline document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyBaselineDocument {
    schema_version: u32,
    reason: Box<str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    accepted_by: Option<Box<str>>,
    accepted_at: PolicyEvaluationDate,
    policies: Box<[PolicyBaselinePolicyRecord]>,
}

impl PolicyBaselineDocument {
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }

    pub fn accepted_by(&self) -> Option<&str> {
        self.accepted_by.as_deref()
    }

    pub const fn accepted_at(&self) -> PolicyEvaluationDate {
        self.accepted_at
    }

    pub fn policies(&self) -> &[PolicyBaselinePolicyRecord] {
        &self.policies
    }

    pub fn entry_count(&self) -> usize {
        self.policies
            .iter()
            .map(|policy| policy.finding_ids.len())
            .sum()
    }

    /// Build a baseline from one completed run's report: every strong finding
    /// not already claimed by a suppression or scope decision is accepted, and
    /// the count of excluded weak-identity findings is returned beside the
    /// document.
    ///
    /// The caller owns the reliability rule: only a run whose exit status is
    /// clean may define a baseline, because an omitted or unproven finding
    /// cannot be accepted by identity.
    pub fn from_completed_report(
        report: &PolicyReportDocument,
        reason: &str,
        accepted_by: Option<&str>,
        accepted_at: PolicyEvaluationDate,
    ) -> Result<(Self, u64), PolicyBaselineValidationError> {
        validate_reason(reason)?;
        if let Some(accepted_by) = accepted_by {
            validate_accepted_by(accepted_by)?;
        }
        let mut weak_excluded = 0_u64;
        let mut policies = Vec::new();
        for run in report.runs() {
            let mut finding_ids = Vec::new();
            for finding in run.findings() {
                if finding.identity_stability()
                    != super::finding_identity::FindingIdentityStability::Strong
                {
                    weak_excluded = weak_excluded.saturating_add(1);
                    continue;
                }
                if finding.is_explicitly_accepted() {
                    continue;
                }
                finding_ids.push(finding.id());
            }
            if finding_ids.is_empty() {
                continue;
            }
            finding_ids.sort();
            // Findings that share an id are accepted by that one id.
            finding_ids.dedup();
            policies.push(PolicyBaselinePolicyRecord {
                policy_id: run.policy_id().clone(),
                policy_hash_at_acceptance: Some(AcceptedPolicyHash::from_bytes(
                    *run.policy_hash().as_bytes(),
                )),
                finding_ids: finding_ids.into_boxed_slice(),
            });
        }
        policies.sort_by(|left, right| left.policy_id.cmp(&right.policy_id));
        let document = Self {
            schema_version: POLICY_BASELINE_SCHEMA_VERSION,
            reason: reason.into(),
            accepted_by: accepted_by.map(Into::into),
            accepted_at,
            policies: policies.into_boxed_slice(),
        };
        assert!(
            document.entry_count() <= MAX_POLICY_BASELINE_ENTRIES,
            "one report cannot exceed the baseline entry cap: {} > {MAX_POLICY_BASELINE_ENTRIES}",
            document.entry_count()
        );
        Ok((document, weak_excluded))
    }

    /// The canonical on-disk encoding: pretty-printed JSON plus one trailing
    /// newline, guaranteed to re-load within the document caps.
    pub fn to_canonical_json(&self) -> String {
        let mut encoded =
            serde_json::to_string_pretty(self).expect("baseline document serializes to JSON");
        encoded.push('\n');
        assert!(
            u64::try_from(encoded.len()).unwrap_or(u64::MAX) <= MAX_POLICY_BASELINE_DOCUMENT_BYTES,
            "a capped baseline document encodes within the document byte cap"
        );
        encoded
    }
}

pub use brokk_bifrost_policy_api::{
    PolicyBaselineOptions, PolicyBaselineSource, PolicyBaselineSourceError,
};

#[cfg(test)]
#[path = "baseline/contract_tests.rs"]
mod contract_tests;

pub(crate) fn load_policy_baseline_from_root(
    root: &WorkspaceRoot,
    options: &PolicyBaselineOptions,
) -> Result<Option<PolicyBaselineDocument>, PolicyBaselineLoadError> {
    let relative_path = Path::new(options.source().relative_path());
    let document = match read_optional_workspace_document(
        root,
        relative_path,
        &["json"],
        MAX_POLICY_BASELINE_DOCUMENT_BYTES,
    )
    .map_err(PolicyBaselineLoadError::Workspace)?
    {
        Some(document) => document,
        None => return Ok(None),
    };
    parse_policy_baseline_document(document.source())
        .map(Some)
        .map_err(PolicyBaselineLoadError::Document)
}

pub fn parse_policy_baseline_document(
    source: &str,
) -> Result<PolicyBaselineDocument, PolicyBaselineDocumentError> {
    if crate::is_over_u64_byte_limit(source, MAX_POLICY_BASELINE_DOCUMENT_BYTES) {
        return Err(PolicyBaselineDocumentError::Validation(
            PolicyBaselineValidationError::DocumentTooLarge {
                max_bytes: MAX_POLICY_BASELINE_DOCUMENT_BYTES,
            },
        ));
    }
    let wire = serde_json::from_str::<WireBaselineDocument>(source).map_err(|error| {
        PolicyBaselineDocumentError::JsonDecode {
            message: bounded_json_error_message(&error.to_string()),
            line: error.line(),
            column: error.column(),
        }
    })?;
    normalize_wire_document(wire).map_err(PolicyBaselineDocumentError::Validation)
}

fn normalize_wire_document(
    wire: WireBaselineDocument,
) -> Result<PolicyBaselineDocument, PolicyBaselineValidationError> {
    if wire.schema_version != u64::from(POLICY_BASELINE_SCHEMA_VERSION) {
        return Err(PolicyBaselineValidationError::UnsupportedSchemaVersion {
            observed: wire.schema_version,
        });
    }
    validate_reason(&wire.reason)?;
    if let Some(accepted_by) = wire.accepted_by.as_deref() {
        validate_accepted_by(accepted_by)?;
    }
    let accepted_at = wire
        .accepted_at
        .parse()
        .map_err(|source| PolicyBaselineValidationError::InvalidAcceptedAt { source })?;

    let mut entry_count = 0_usize;
    let mut policies = Vec::with_capacity(wire.policies.len());
    for (policy_index, policy) in wire.policies.into_iter().enumerate() {
        let policy_id = PolicyId::new(&policy.policy_id).map_err(|source| {
            PolicyBaselineValidationError::InvalidPolicyId {
                policy_index,
                source,
            }
        })?;
        let policy_hash_at_acceptance = policy
            .policy_hash_at_acceptance
            .as_deref()
            .map(str::parse)
            .transpose()
            .map_err(
                |source| PolicyBaselineValidationError::InvalidAcceptedPolicyHash {
                    policy_index,
                    source,
                },
            )?;
        entry_count = entry_count.saturating_add(policy.finding_ids.len());
        if entry_count > MAX_POLICY_BASELINE_ENTRIES {
            return Err(PolicyBaselineValidationError::TooManyEntries {
                max: MAX_POLICY_BASELINE_ENTRIES,
            });
        }
        let mut finding_ids = Vec::with_capacity(policy.finding_ids.len());
        for (entry_index, finding_id) in policy.finding_ids.iter().enumerate() {
            finding_ids.push(finding_id.parse::<PolicyFindingId>().map_err(|source| {
                PolicyBaselineValidationError::InvalidFindingId {
                    policy_index,
                    entry_index,
                    source,
                }
            })?);
        }
        finding_ids.sort();
        if let Some(duplicate) = finding_ids
            .windows(2)
            .find(|pair| pair[0] == pair[1])
            .map(|pair| pair[0])
        {
            return Err(PolicyBaselineValidationError::DuplicateFindingId {
                policy_id,
                finding_id: duplicate,
            });
        }
        policies.push(PolicyBaselinePolicyRecord {
            policy_id,
            policy_hash_at_acceptance,
            finding_ids: finding_ids.into_boxed_slice(),
        });
    }
    policies.sort_by(|left, right| left.policy_id.cmp(&right.policy_id));
    if let Some(duplicate) = policies
        .windows(2)
        .find(|pair| pair[0].policy_id == pair[1].policy_id)
    {
        return Err(PolicyBaselineValidationError::DuplicatePolicy {
            policy_id: duplicate[0].policy_id.clone(),
        });
    }
    Ok(PolicyBaselineDocument {
        schema_version: POLICY_BASELINE_SCHEMA_VERSION,
        reason: wire.reason.into_boxed_str(),
        accepted_by: wire.accepted_by.map(String::into_boxed_str),
        accepted_at,
        policies: policies.into_boxed_slice(),
    })
}

fn validate_reason(reason: &str) -> Result<(), PolicyBaselineValidationError> {
    validate_required_text(reason, MAX_POLICY_BASELINE_REASON_BYTES)
        .map_err(|source| PolicyBaselineValidationError::InvalidReason { source })?;
    if reason.trim().is_empty() {
        return Err(PolicyBaselineValidationError::BlankReason);
    }
    Ok(())
}

fn validate_accepted_by(accepted_by: &str) -> Result<(), PolicyBaselineValidationError> {
    validate_required_text(accepted_by, MAX_POLICY_BASELINE_ACCEPTED_BY_BYTES)
        .map_err(|source| PolicyBaselineValidationError::InvalidAcceptedBy { source })?;
    if accepted_by.trim().is_empty() {
        return Err(PolicyBaselineValidationError::BlankAcceptedBy);
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireBaselineDocument {
    schema_version: u64,
    reason: String,
    accepted_by: Option<String>,
    accepted_at: String,
    policies: Vec<WireBaselinePolicy>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireBaselinePolicy {
    policy_id: String,
    policy_hash_at_acceptance: Option<String>,
    finding_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyBaselineDocumentError {
    JsonDecode {
        message: Box<str>,
        line: usize,
        column: usize,
    },
    Validation(PolicyBaselineValidationError),
}

impl fmt::Display for PolicyBaselineDocumentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::JsonDecode {
                message,
                line,
                column,
            } => {
                crate::fmt_policy_json_decode_error(formatter, "baseline", message, *line, *column)
            }
            Self::Validation(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for PolicyBaselineDocumentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::JsonDecode { .. } => None,
            Self::Validation(error) => Some(error),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyBaselineValidationError {
    DocumentTooLarge {
        max_bytes: u64,
    },
    UnsupportedSchemaVersion {
        observed: u64,
    },
    TooManyEntries {
        max: usize,
    },
    InvalidReason {
        source: TextValidationError,
    },
    BlankReason,
    InvalidAcceptedBy {
        source: TextValidationError,
    },
    BlankAcceptedBy,
    InvalidAcceptedAt {
        source: super::suppression::PolicyDateError,
    },
    InvalidPolicyId {
        policy_index: usize,
        source: PolicyIdentifierError,
    },
    InvalidAcceptedPolicyHash {
        policy_index: usize,
        source: Sha256ValueError,
    },
    InvalidFindingId {
        policy_index: usize,
        entry_index: usize,
        source: Sha256ValueError,
    },
    DuplicatePolicy {
        policy_id: PolicyId,
    },
    DuplicateFindingId {
        policy_id: PolicyId,
        finding_id: PolicyFindingId,
    },
}

impl fmt::Display for PolicyBaselineValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DocumentTooLarge { max_bytes } => {
                write!(formatter, "baseline document exceeds {max_bytes} bytes")
            }
            Self::UnsupportedSchemaVersion { observed } => write!(
                formatter,
                "unsupported baseline schema version {observed}; expected {POLICY_BASELINE_SCHEMA_VERSION}"
            ),
            Self::TooManyEntries { max } => {
                write!(
                    formatter,
                    "baseline document may contain at most {max} finding entries"
                )
            }
            Self::InvalidReason { source } => {
                write!(formatter, "baseline has an invalid reason: {source}")
            }
            Self::BlankReason => formatter.write_str("baseline reason must not be blank"),
            Self::InvalidAcceptedBy { source } => {
                write!(formatter, "baseline has invalid accepted_by text: {source}")
            }
            Self::BlankAcceptedBy => {
                formatter.write_str("baseline accepted_by must not be blank when present")
            }
            Self::InvalidAcceptedAt { source } => {
                write!(formatter, "baseline has invalid accepted_at: {source}")
            }
            Self::InvalidPolicyId {
                policy_index,
                source,
            } => write!(
                formatter,
                "baseline policy {policy_index} has an invalid policy_id: {source}"
            ),
            Self::InvalidAcceptedPolicyHash {
                policy_index,
                source,
            } => write!(
                formatter,
                "baseline policy {policy_index} has invalid policy_hash_at_acceptance: {source}"
            ),
            Self::InvalidFindingId {
                policy_index,
                entry_index,
                source,
            } => write!(
                formatter,
                "baseline policy {policy_index} entry {entry_index} has an invalid finding id: {source}"
            ),
            Self::DuplicatePolicy { policy_id } => {
                write!(formatter, "duplicate baseline policy {policy_id}")
            }
            Self::DuplicateFindingId {
                policy_id,
                finding_id,
            } => write!(
                formatter,
                "duplicate baseline finding {finding_id} for policy {policy_id}"
            ),
        }
    }
}

impl std::error::Error for PolicyBaselineValidationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidReason { source } | Self::InvalidAcceptedBy { source } => Some(source),
            Self::InvalidAcceptedAt { source } => Some(source),
            Self::InvalidPolicyId { source, .. } => Some(source),
            Self::InvalidAcceptedPolicyHash { source, .. }
            | Self::InvalidFindingId { source, .. } => Some(source),
            Self::DocumentTooLarge { .. }
            | Self::UnsupportedSchemaVersion { .. }
            | Self::TooManyEntries { .. }
            | Self::BlankReason
            | Self::BlankAcceptedBy
            | Self::DuplicatePolicy { .. }
            | Self::DuplicateFindingId { .. } => None,
        }
    }
}

#[derive(Debug)]
pub enum PolicyBaselineLoadError {
    Workspace(WorkspaceDocumentError),
    Document(PolicyBaselineDocumentError),
}

impl fmt::Display for PolicyBaselineLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Workspace(error) => error.fmt(formatter),
            Self::Document(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for PolicyBaselineLoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Workspace(error) => Some(error),
            Self::Document(error) => Some(error),
        }
    }
}

pub use brokk_bifrost_policy_api::{
    PolicyBaselineEntryReview, PolicyBaselineMatchState, PolicyBaselineReview,
    PolicyFindingBaseline,
};

impl brokk_bifrost_policy_api::PolicyBaselineDocumentView for PolicyBaselineDocument {
    fn reason(&self) -> &str {
        self.reason()
    }
    fn accepted_by(&self) -> Option<&str> {
        self.accepted_by()
    }
    fn accepted_at(&self) -> PolicyEvaluationDate {
        self.accepted_at()
    }
    fn entry_count(&self) -> usize {
        self.entry_count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn valid_document(policies: serde_json::Value) -> String {
        json!({
            "schema_version": 1,
            "reason": "Onboarding acceptance",
            "accepted_by": "platform-team",
            "accepted_at": "2026-08-08",
            "policies": policies,
        })
        .to_string()
    }

    fn finding_id_hex(byte: u8) -> String {
        format!("{:02x}", byte).repeat(32)
    }

    #[test]
    fn canonical_document_round_trips_with_sorted_policies_and_ids() {
        let source = valid_document(json!([
            {
                "policy_id": "test.b-policy",
                "policy_hash_at_acceptance": "1".repeat(64),
                "finding_ids": [finding_id_hex(0xbb), finding_id_hex(0xaa)],
            },
            {
                "policy_id": "test.a-policy",
                "finding_ids": [finding_id_hex(0xcc)],
            },
        ]));
        let document = parse_policy_baseline_document(&source).expect("valid document");
        assert_eq!(document.schema_version(), 1);
        assert_eq!(document.reason(), "Onboarding acceptance");
        assert_eq!(document.accepted_by(), Some("platform-team"));
        assert_eq!(document.entry_count(), 3);
        assert_eq!(document.policies()[0].policy_id().as_str(), "test.a-policy");
        assert_eq!(document.policies()[1].policy_id().as_str(), "test.b-policy");
        let ids = document.policies()[1].finding_ids();
        assert!(ids[0] < ids[1], "finding ids are canonically sorted");

        let encoded = document.to_canonical_json();
        let reparsed = parse_policy_baseline_document(&encoded).expect("canonical round trip");
        assert_eq!(reparsed, document);
    }

    #[test]
    fn malformed_documents_are_typed_rejections() {
        assert!(matches!(
            parse_policy_baseline_document("{ not json"),
            Err(PolicyBaselineDocumentError::JsonDecode { .. })
        ));
        assert!(matches!(
            parse_policy_baseline_document(
                &json!({
                    "schema_version": 2,
                    "reason": "r",
                    "accepted_at": "2026-08-08",
                    "policies": [],
                })
                .to_string()
            ),
            Err(PolicyBaselineDocumentError::Validation(
                PolicyBaselineValidationError::UnsupportedSchemaVersion { observed: 2 }
            ))
        ));
        assert!(matches!(
            parse_policy_baseline_document(&valid_document(json!([
                { "policy_id": "test.p", "finding_ids": ["zz"] }
            ]))),
            Err(PolicyBaselineDocumentError::Validation(
                PolicyBaselineValidationError::InvalidFindingId {
                    policy_index: 0,
                    entry_index: 0,
                    ..
                }
            ))
        ));
        assert!(matches!(
            parse_policy_baseline_document(&valid_document(json!([
                {
                    "policy_id": "test.p",
                    "finding_ids": [finding_id_hex(0xaa), finding_id_hex(0xaa)]
                }
            ]))),
            Err(PolicyBaselineDocumentError::Validation(
                PolicyBaselineValidationError::DuplicateFindingId { .. }
            ))
        ));
        assert!(matches!(
            parse_policy_baseline_document(&valid_document(json!([
                { "policy_id": "test.p", "finding_ids": [finding_id_hex(0xaa)] },
                { "policy_id": "test.p", "finding_ids": [finding_id_hex(0xbb)] },
            ]))),
            Err(PolicyBaselineDocumentError::Validation(
                PolicyBaselineValidationError::DuplicatePolicy { .. }
            ))
        ));
        assert!(matches!(
            parse_policy_baseline_document(
                &json!({
                    "schema_version": 1,
                    "reason": " ",
                    "accepted_at": "2026-08-08",
                    "policies": [],
                })
                .to_string()
            ),
            Err(PolicyBaselineDocumentError::Validation(
                PolicyBaselineValidationError::BlankReason
            ))
        ));
        assert!(matches!(
            parse_policy_baseline_document(
                &json!({
                    "schema_version": 1,
                    "reason": "r",
                    "accepted_at": "2026-08-08",
                    "policies": [],
                    "unexpected": true,
                })
                .to_string()
            ),
            Err(PolicyBaselineDocumentError::JsonDecode { .. })
        ));
    }

    #[test]
    fn entry_cap_rejects_oversized_documents_before_allocation() {
        // Two policies whose combined finding_ids exceed the cap; the cap
        // check runs on the running total, so the fixture stays small by
        // using one policy at the cap plus one more entry.
        let mut ids = Vec::with_capacity(MAX_POLICY_BASELINE_ENTRIES);
        for index in 0..MAX_POLICY_BASELINE_ENTRIES {
            ids.push(format!("{index:064x}"));
        }
        let source = json!({
            "schema_version": 1,
            "reason": "r",
            "accepted_at": "2026-08-08",
            "policies": [
                { "policy_id": "test.a", "finding_ids": ids },
                { "policy_id": "test.b", "finding_ids": [finding_id_hex(0xaa)] },
            ],
        })
        .to_string();
        assert!(matches!(
            parse_policy_baseline_document(&source),
            Err(PolicyBaselineDocumentError::Validation(
                PolicyBaselineValidationError::TooManyEntries { .. }
            ))
        ));
    }
}
