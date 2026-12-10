//! Bounded, capability-confined policy suppression documents.

use std::path::Path;

#[cfg(test)]
use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use brokk_bifrost_analysis::workspace_document::{WorkspaceRoot, read_optional_workspace_document};

#[cfg(test)]
use super::definition::PolicyId;

pub use brokk_bifrost_policy_api::MAX_POLICY_SUPPRESSION_PATH_BYTES;
/// Identities offered as re-key targets for one orphaned record. A file with
/// more matches than this is a re-keying job the report cannot shorten.
pub use brokk_bifrost_policy_api::MAX_SUPPRESSION_REKEY_CANDIDATES;
pub use brokk_bifrost_policy_api::{
    CONVENTIONAL_POLICY_SUPPRESSION_PATHS, DEFAULT_POLICY_SUPPRESSION_PATH,
    LOCAL_POLICY_SUPPRESSION_PATH, PRIVATE_POLICY_SUPPRESSION_PATH,
};
pub use brokk_bifrost_policy_api::{
    MAX_POLICY_SUPPRESSION_ACCEPTED_BY_BYTES, MAX_POLICY_SUPPRESSION_DOCUMENT_BYTES,
    MAX_POLICY_SUPPRESSION_REASON_BYTES, MAX_POLICY_SUPPRESSIONS,
};

pub use brokk_bifrost_policy_api::{PolicyDateError, PolicyEvaluationDate};

pub use brokk_bifrost_policy_api::{
    AcceptedPolicyHash, PolicySuppressionAuthoringInput, PolicySuppressionDateField,
    PolicySuppressionDocument, PolicySuppressionDocumentError, PolicySuppressionLoadError,
    PolicySuppressionLoadOutcome, PolicySuppressionPreflight, PolicySuppressionRecord,
    PolicySuppressionSourceFailure, PolicySuppressionSourceFailureKind, PolicySuppressionStatus,
    PolicySuppressionValidationError, parse_policy_suppression_document,
    prepare_policy_suppression_document,
};
pub(crate) use brokk_bifrost_policy_api::{
    bounded_json_error_message, load_policy_suppressions_with,
};

pub(crate) trait PolicySuppressionRecordExt {
    fn candidate_matches(&self, finding: &crate::PolicyFinding) -> bool;
}
impl PolicySuppressionRecordExt for PolicySuppressionRecord {
    fn candidate_matches(&self, finding: &crate::PolicyFinding) -> bool {
        self.policy_id() == finding.policy_id() && self.finding_id() == finding.id()
    }
}

pub use brokk_bifrost_policy_api::{
    PolicySuppressionDocumentState, PolicySuppressionOptions, PolicySuppressionSource,
    PolicySuppressionSourceError, PolicySuppressionSourceState,
};

pub use brokk_bifrost_policy_api::PolicyReportEvaluationContext;

pub use brokk_bifrost_policy_api::{
    PolicyFindingSuppression, PolicySuppressionDecision, PolicySuppressionMatchState,
    PolicySuppressionOrphanState, PolicySuppressionPolicyHashState, PolicySuppressionReview,
    PolicySuppressionTemporalState,
};

/// Open a workspace capability once, then load and normalize its configured
/// suppression document. Only an actual missing file maps to `Ok(None)`.
pub fn load_policy_suppressions(
    workspace_root: &Path,
    options: &PolicySuppressionOptions,
) -> Result<PolicySuppressionLoadOutcome, PolicySuppressionLoadError> {
    let root =
        WorkspaceRoot::open(workspace_root).map_err(PolicySuppressionLoadError::Workspace)?;
    Ok(load_policy_suppressions_from_root(&root, options))
}

fn load_one_policy_suppression_document(
    root: &WorkspaceRoot,
    relative_path: &str,
) -> Result<Option<PolicySuppressionDocument>, PolicySuppressionLoadError> {
    let document = match read_optional_workspace_document(
        root,
        Path::new(relative_path),
        &["json"],
        MAX_POLICY_SUPPRESSION_DOCUMENT_BYTES,
    )
    .map_err(PolicySuppressionLoadError::Workspace)?
    {
        Some(document) => document,
        None => return Ok(None),
    };
    parse_policy_suppression_document(document.source())
        .map(Some)
        .map_err(PolicySuppressionLoadError::Document)
}

/// Load every configured source and merge them into one record set.
///
/// A source that is absent contributes nothing and is not an error: the local
/// file is expected to be missing on most machines, and the private file is
/// absent in a repository that publishes everything.
///
/// Two sources that claim the same finding are rejected rather than resolved.
/// Picking one silently is precisely the failure mode this document exists to
/// prevent, and the disagreement is a mistake in the records, not an ordering
/// question the tool can settle.
pub(crate) fn load_policy_suppressions_from_root(
    root: &WorkspaceRoot,
    options: &PolicySuppressionOptions,
) -> PolicySuppressionLoadOutcome {
    load_policy_suppressions_with(options, |path| {
        load_one_policy_suppression_document(root, path)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn authoring_input(
        policy_id: &str,
        finding_byte: u8,
        reason: Option<&str>,
    ) -> PolicySuppressionAuthoringInput {
        PolicySuppressionAuthoringInput {
            policy_id: PolicyId::new(policy_id).expect("policy id"),
            finding_id: char::from(finding_byte)
                .to_string()
                .repeat(64)
                .parse()
                .expect("finding id"),
            path: Some(WorkspaceRelativePath::new("src/app.rs").expect("path")),
            policy_hash_at_acceptance: Some(
                "a".repeat(64)
                    .parse::<AcceptedPolicyHash>()
                    .expect("policy hash"),
            ),
            accepted_at: "2026-08-01".parse().expect("accepted date"),
            reason: reason.map(str::to_owned),
            accepted_by: Some("reviewer".to_owned()),
            expires_at: Some("2026-09-01".parse().expect("expiry date")),
        }
    }

    fn document_with_path(path: Option<&str>) -> String {
        let path_field = path.map_or_else(String::new, |path| {
            format!("\"path\": \"{path}\",\n            ")
        });
        format!(
            r#"{{
  "schema_version": 1,
  "suppressions": [
    {{
      "policy_id": "test.policy",
      "finding_id": "{id}",
      {path_field}"identity_stability": "strong",
      "status": "accepted",
      "reason": "Reviewed",
      "accepted_at": "2026-08-01"
    }}
  ]
}}"#,
            id = "a".repeat(64),
            path_field = path_field,
        )
    }

    #[test]
    fn authoring_creates_a_canonical_document_and_normalizes_blank_reason() {
        let encoded = prepare_policy_suppression_document(
            None,
            authoring_input("test.policy", b'a', Some("   ")),
        )
        .expect("authoring succeeds");

        assert!(encoded.ends_with("}\n"));
        let document = parse_policy_suppression_document(&encoded).expect("encoded document");
        assert_eq!(document.schema_version(), 1);
        assert_eq!(document.suppressions().len(), 1);
        let record = &document.suppressions()[0];
        assert_eq!(record.reason(), "unspecified");
        assert_eq!(record.accepted_by(), Some("reviewer"));
        assert_eq!(
            record.path().map(WorkspaceRelativePath::as_str),
            Some("src/app.rs")
        );
        assert_eq!(
            record
                .policy_hash_at_acceptance()
                .map(|hash| hash.to_string()),
            Some("a".repeat(64))
        );
    }

    #[test]
    fn authoring_inserts_and_sorts_records() {
        let first = authoring_input("test.z-policy", b'f', Some("first"));
        let first_encoded =
            prepare_policy_suppression_document(None, first).expect("first authoring");
        let second = authoring_input("test.a-policy", b'b', Some("second"));
        let encoded = prepare_policy_suppression_document(Some(&first_encoded), second)
            .expect("second authoring");
        let document = parse_policy_suppression_document(&encoded).expect("encoded document");

        assert_eq!(document.suppressions().len(), 2);
        assert_eq!(
            document.suppressions()[0].policy_id().as_str(),
            "test.a-policy"
        );
        assert_eq!(
            document.suppressions()[1].policy_id().as_str(),
            "test.z-policy"
        );
        assert!(encoded.ends_with('\n'));
    }

    #[test]
    fn a_record_path_is_optional_and_round_trips_as_a_portable_string() {
        let without = parse_policy_suppression_document(&document_with_path(None))
            .expect("document without a path");
        assert_eq!(without.suppressions()[0].path(), None);
        let encoded = serde_json::to_value(&without).expect("encode");
        assert!(
            encoded["suppressions"][0].get("path").is_none(),
            "an absent path must not be emitted: {encoded}"
        );

        let with = parse_policy_suppression_document(&document_with_path(Some("src/app.rs")))
            .expect("document with a path");
        assert_eq!(
            with.suppressions()[0]
                .path()
                .map(WorkspaceRelativePath::as_str),
            Some("src/app.rs")
        );
        let encoded = serde_json::to_value(&with).expect("encode");
        assert_eq!(encoded["suppressions"][0]["path"], "src/app.rs");
    }

    #[test]
    fn a_record_path_must_be_workspace_relative_and_portable() {
        let error = parse_policy_suppression_document(&document_with_path(Some("/etc/passwd")))
            .expect_err("an absolute path is not workspace-relative");
        assert!(
            matches!(
                error,
                PolicySuppressionDocumentError::Validation(
                    PolicySuppressionValidationError::InvalidPath { index: 0, .. }
                )
            ),
            "unexpected error: {error}"
        );

        let error =
            parse_policy_suppression_document(&document_with_path(Some("src/../../escape.rs")))
                .expect_err("a traversing path is not workspace-relative");
        assert!(
            matches!(
                error,
                PolicySuppressionDocumentError::Validation(
                    PolicySuppressionValidationError::InvalidPath { index: 0, .. }
                )
            ),
            "unexpected error: {error}"
        );
    }
}

#[cfg(test)]
#[path = "suppression_contract_tests.rs"]
mod suppression_contract_tests;
