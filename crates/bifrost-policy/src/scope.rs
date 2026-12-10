//! Bounded, capability-confined directory scope documents.
//!
//! A policy scope document (`.bifrost/policy-scope.json` by convention) lists
//! workspace-relative directories whose findings are pre-accepted for some or
//! all policies. Scoped findings stay in the canonical report with an attached
//! decision but no longer count toward the failure status. Scope complements
//! per-finding suppression: a suppression accepts one finding of one rule
//! version, a scope entry is a standing statement about a directory (a fixture
//! corpus, a test tree).

use std::fmt;
use std::path::Path;

use brokk_bifrost_analysis::workspace_document::{
    WorkspaceDocumentError, WorkspaceRoot, read_optional_workspace_document,
};

pub use brokk_bifrost_policy_api::DEFAULT_POLICY_SCOPE_PATH;
pub use brokk_bifrost_policy_api::MAX_POLICY_SCOPE_PATH_BYTES;
pub use brokk_bifrost_policy_api::{
    MAX_POLICY_SCOPE_DOCUMENT_BYTES, MAX_POLICY_SCOPE_REASON_BYTES, MAX_POLICY_SCOPE_SELECTORS,
    MAX_POLICY_SCOPES,
};

pub use brokk_bifrost_policy_api::{
    PolicyFindingScope, PolicyScopeDocument, PolicyScopeDocumentError, PolicyScopeDocumentState,
    PolicyScopeEntry, PolicyScopeOptions, PolicyScopeSource, PolicyScopeSourceError,
    PolicyScopeValidationError, parse_policy_scope_document,
};

pub use brokk_bifrost_policy_api::PolicyScopeReview;
pub(crate) use brokk_bifrost_policy_api::compare_scope_reviews;

pub(crate) fn load_policy_scope_from_root(
    root: &WorkspaceRoot,
    options: &PolicyScopeOptions,
) -> Result<Option<PolicyScopeDocument>, PolicyScopeLoadError> {
    let relative_path = Path::new(options.source().relative_path());
    let document = match read_optional_workspace_document(
        root,
        relative_path,
        &["json"],
        MAX_POLICY_SCOPE_DOCUMENT_BYTES,
    )
    .map_err(PolicyScopeLoadError::Workspace)?
    {
        Some(document) => document,
        None => return Ok(None),
    };
    parse_policy_scope_document(document.source())
        .map(Some)
        .map_err(PolicyScopeLoadError::Document)
}

#[derive(Debug)]
pub enum PolicyScopeLoadError {
    Workspace(WorkspaceDocumentError),
    Document(PolicyScopeDocumentError),
}

impl fmt::Display for PolicyScopeLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Workspace(error) => error.fmt(formatter),
            Self::Document(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for PolicyScopeLoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Workspace(error) => Some(error),
            Self::Document(error) => Some(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::definition::{PolicyCategoryId, PolicyId};
    use brokk_bifrost_test_macros::hardwon;

    fn parse(source: &str) -> Result<PolicyScopeDocument, PolicyScopeDocumentError> {
        parse_policy_scope_document(source)
    }

    #[test]
    #[hardwon(
        "9e032012f530: the root-scope fix applies exclusions before solving while retaining the excluded-file count in the review."
    )]
    fn document_excludes_roots_and_review_counts_excluded_files() {
        let document = parse(
            r#"{
                "schema_version": 1,
                "scopes": [
                    {"path": "tests", "reason": "policy roots", "exclude_roots": true, "policy_categories": ["performance"]}
                ]
            }"#,
        )
        .unwrap();
        let performance = PolicyCategoryId::new("performance").unwrap();
        let correctness = PolicyCategoryId::new("correctness").unwrap();
        let sleep = PolicyId::new("bifrost.performance.sleep-in-loop").unwrap();
        let dynamic = PolicyId::new("bifrost.correctness.dynamic-evaluation").unwrap();

        assert!(document.excludes_root("tests/a.py", &sleep, std::slice::from_ref(&performance)));
        assert!(!document.excludes_root(
            "tests/a.py",
            &dynamic,
            std::slice::from_ref(&correctness)
        ));
        assert!(!document.excludes_root("src/a.py", &sleep, &[performance]));

        let entry = entry(&document, 0);
        assert!(entry.excludes_roots());
        let mut review = PolicyScopeReview::new(entry, 0);
        assert!(!review.applied());
        review.set_excluded_root_files(2);
        assert_eq!(review.excluded_root_files(), 2);
        assert!(review.applied());
    }

    #[test]
    #[hardwon(
        "9e032012f530: the scope fix keeps old documents inclusive unless they explicitly opt into root exclusion."
    )]
    fn root_exclusion_defaults_off_for_existing_acceptance_scopes() {
        let document = parse(
            r#"{
                "schema_version": 1,
                "scopes": [
                    {"path": "tests", "reason": "acceptance only"}
                ]
            }"#,
        )
        .unwrap();
        let entry = entry(&document, 0);
        let correctness = PolicyCategoryId::new("correctness").unwrap();
        let dynamic = PolicyId::new("bifrost.correctness.dynamic-evaluation").unwrap();

        assert!(!entry.excludes_roots());
        assert!(entry.matches("tests/a.py", &dynamic, std::slice::from_ref(&correctness)));
        assert!(!document.excludes_root(
            "tests/a.py",
            &dynamic,
            std::slice::from_ref(&correctness)
        ));
    }

    fn entry(document: &PolicyScopeDocument, index: usize) -> &PolicyScopeEntry {
        &document.scopes()[index]
    }

    #[test]
    fn parses_and_sorts_a_valid_document() {
        let document = parse(
            r#"{
                "schema_version": 1,
                "scopes": [
                    {
                        "path": "tests",
                        "reason": "Test code is not performance-sensitive.",
                        "policy_categories": ["performance"]
                    },
                    {
                        "path": "tests/fixtures",
                        "reason": "Intentional smell corpus."
                    }
                ]
            }"#,
        )
        .unwrap();
        assert_eq!(document.schema_version(), 1);
        assert_eq!(document.scopes().len(), 2);
        assert_eq!(entry(&document, 0).path(), "tests");
        assert_eq!(entry(&document, 1).path(), "tests/fixtures");
        assert!(entry(&document, 1).policy_ids().is_empty());
        assert!(entry(&document, 1).policy_categories().is_empty());
    }

    #[test]
    fn component_wise_prefix_matching() {
        let document = parse(
            r#"{
                "schema_version": 1,
                "scopes": [
                    {"path": "tests", "reason": "Test tree."}
                ]
            }"#,
        )
        .unwrap();
        let scope = entry(&document, 0);
        let policy = PolicyId::new("bifrost.performance.sleep-in-loop").unwrap();
        assert!(scope.matches("tests/a.rs", &policy, &[]));
        assert!(scope.matches("tests", &policy, &[]));
        assert!(!scope.matches("tests_extra/a.rs", &policy, &[]));
        assert!(!scope.matches("src/tests/a.rs", &policy, &[]));
    }

    #[test]
    fn rejects_invalid_documents() {
        let cases = [
            (r#"{"schema_version": 2, "scopes": []}"#, "schema_version"),
            (
                r#"{"schema_version": 1, "scopes": [{"path": "/abs", "reason": "x"}]}"#,
                "path",
            ),
            (
                r#"{"schema_version": 1, "scopes": [{"path": "a/../b", "reason": "x"}]}"#,
                "path",
            ),
            (
                r#"{"schema_version": 1, "scopes": [{"path": "tests", "reason": "   "}]}"#,
                "reason",
            ),
            (
                r#"{"schema_version": 1, "scopes": [{"path": "tests", "reason": "x", "policy_ids": []}]}"#,
                "policy_ids",
            ),
            (
                r#"{"schema_version": 1, "scopes": [{"path": "tests", "reason": "x", "policy_categories": ["performance", "performance"]}]}"#,
                "duplicate",
            ),
            (
                r#"{"schema_version": 1, "scopes": [{"path": "tests", "reason": "a"}, {"path": "tests", "reason": "b"}]}"#,
                "duplicate",
            ),
            (
                r#"{"schema_version": 1, "scopes": [{"path": "tests", "reason": "x", "unknown": 1}]}"#,
                "unknown",
            ),
        ];
        for (source, needle) in cases {
            let error = parse(source).unwrap_err();
            let message = error.to_string();
            assert!(
                message.contains(needle),
                "expected error for {source} to mention {needle}, got: {message}"
            );
        }
    }

    #[test]
    fn same_path_with_different_selectors_is_allowed() {
        let document = parse(
            r#"{
                "schema_version": 1,
                "scopes": [
                    {"path": "tests", "reason": "a", "policy_categories": ["performance"]},
                    {"path": "tests", "reason": "b", "policy_categories": ["correctness"]}
                ]
            }"#,
        )
        .unwrap();
        assert_eq!(document.scopes().len(), 2);
    }

    #[test]
    fn selector_union_semantics() {
        let document = parse(
            r#"{
                "schema_version": 1,
                "scopes": [
                    {
                        "path": "tests",
                        "reason": "Performance prompts and one exact rule.",
                        "policy_ids": ["bifrost.correctness.dynamic-evaluation"],
                        "policy_categories": ["performance"]
                    }
                ]
            }"#,
        )
        .unwrap();
        let scope = entry(&document, 0);
        let performance = PolicyCategoryId::new("performance").unwrap();
        let correctness = PolicyCategoryId::new("correctness").unwrap();
        let sleep = PolicyId::new("bifrost.performance.sleep-in-loop").unwrap();
        let dynamic = PolicyId::new("bifrost.correctness.dynamic-evaluation").unwrap();
        let unsafe_deser = PolicyId::new("bifrost.correctness.unsafe-deserialization").unwrap();
        assert!(scope.matches("tests/a.py", &sleep, std::slice::from_ref(&performance)));
        assert!(scope.matches("tests/a.py", &dynamic, std::slice::from_ref(&correctness)));
        assert!(!scope.matches(
            "tests/a.py",
            &unsafe_deser,
            std::slice::from_ref(&correctness)
        ));
    }
}
