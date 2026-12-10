//! Stable, domain-separated public finding identity primitives.

#[cfg(test)]
use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;

#[cfg(test)]
use super::definition::PolicyId;

pub use brokk_bifrost_policy_api::FindingIdentityStability;

pub use brokk_bifrost_policy_api::MatchResultDomain;

pub use brokk_bifrost_policy_api::{
    StableIdentityDerivation, StableSemanticIdentity, StableSemanticIdentityError,
};

#[cfg(test)]
pub(crate) use brokk_bifrost_policy_api::retain_sorted_evidence_refs;
pub use brokk_bifrost_policy_api::{
    AdapterNamespaceError, AdapterOpaqueIdError, AnalysisEventRef, AnalysisFindingId,
    AnalysisSubjectRef, EvidenceRef, OpaqueFindingKey, SourceScenarioId, TypestateScenarioId,
    WitnessId,
};

pub use brokk_bifrost_policy_api::{
    AssertionFindingAnchor, MatchFindingAnchor, MatchFindingAnchorError, MatchStrongAnchor,
    MatchWeakAnchor, SourceSliceHash,
};

pub use brokk_bifrost_policy_api::{PolicyFindingId, PolicyFindingIdParseError};

pub use brokk_bifrost_policy_api::PolicyFindingIdExt;
pub(crate) use brokk_bifrost_policy_api::match_vulnerability_digest;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn path() -> WorkspaceRelativePath {
        WorkspaceRelativePath::new("src/app.rs").unwrap()
    }

    fn declaration_id(byte: char) -> String {
        format!("decl:v1:{}", byte.to_string().repeat(64))
    }

    #[test]
    fn stable_semantic_identity_rejects_paths_coordinates_and_local_handles() {
        for key in [
            "/abs/path.rs",
            r"C:\\repo\\src\\app.rs",
            r"\\server\share\app.rs",
            r"\\?\C:\repo\app.rs",
            r"\\.\device",
            "function:/Users/x",
            "catalog:file://host/x",
            r"kind:C:\repo",
        ] {
            assert_eq!(
                StableSemanticIdentity::catalog_entry("catalog", path(), key).unwrap_err(),
                StableSemanticIdentityError::AbsoluteOrNativePathPrefix,
                "key: {key}"
            );
        }

        for key in ["src/app.rs:12:34", "offset:42", "byte_offset=9"] {
            assert_eq!(
                StableSemanticIdentity::catalog_entry("catalog", path(), key).unwrap_err(),
                StableSemanticIdentityError::CoordinateOrOffsetEncoding,
                "key: {key}"
            );
        }

        for key in [
            "42",
            "node:42",
            "node_id=42",
            "arena#7",
            "run-local:abc",
            "snapshot@19",
            "adapter:node:42",
        ] {
            assert_eq!(
                StableSemanticIdentity::catalog_entry("catalog", path(), key).unwrap_err(),
                StableSemanticIdentityError::DenseOrRunLocalHandle,
                "key: {key}"
            );
        }

        for (key, expected) in [
            (
                r#"[["node","42"]]"#,
                StableSemanticIdentityError::DenseOrRunLocalHandle,
            ),
            (
                r#"[["function","/Users/x"]]"#,
                StableSemanticIdentityError::AbsoluteOrNativePathPrefix,
            ),
            (
                r#"[["call","src/app.rs:12:34"]]"#,
                StableSemanticIdentityError::CoordinateOrOffsetEncoding,
            ),
        ] {
            assert_eq!(
                StableSemanticIdentity::canonical_ast_identity("rust", path(), key).unwrap_err(),
                expected,
                "key: {key}"
            );
        }
    }

    #[test]
    fn strong_anchor_requires_bytes_and_file_anchor_is_path_only() {
        assert_eq!(
            MatchFindingAnchor::strong(MatchResultDomain::CallSite, path(), None, None, 0,)
                .unwrap_err(),
            MatchFindingAnchorError::MissingSelectedSourceHash
        );
        assert_eq!(
            MatchFindingAnchor::strong(
                MatchResultDomain::File,
                path(),
                None,
                Some(SourceSliceHash::from_bytes([1; 32])),
                0,
            )
            .unwrap_err(),
            MatchFindingAnchorError::FileAnchorMustUseOnlyPath
        );
        let file_anchor =
            MatchFindingAnchor::strong(MatchResultDomain::File, path(), None, None, 0).unwrap();
        let MatchFindingAnchor::Strong(fields) = file_anchor else {
            panic!("expected strong anchor");
        };
        assert_eq!(fields.result_domain(), MatchResultDomain::File);
        assert_eq!(fields.path(), &path());
        assert_eq!(fields.semantic_owner(), None);
        assert_eq!(fields.selected_source_sha256(), None);
        assert_eq!(fields.occurrence_ordinal(), 0);

        let cross_file_owner = StableSemanticIdentity::analyzer_declaration_id(
            "rust",
            WorkspaceRelativePath::new("src/other.rs").unwrap(),
            declaration_id('b'),
        )
        .unwrap();
        assert_eq!(
            MatchFindingAnchor::strong(
                MatchResultDomain::CallSite,
                path(),
                Some(cross_file_owner),
                Some(SourceSliceHash::from_bytes([1; 32])),
                0,
            )
            .unwrap_err(),
            MatchFindingAnchorError::SemanticOwnerPathMismatch
        );
    }

    #[test]
    fn finding_id_uses_semantic_anchor_not_coordinates_or_presentation() {
        let policy_id = PolicyId::new("security.dynamic-eval").unwrap();
        let anchor = MatchFindingAnchor::strong(
            MatchResultDomain::StructuralMatch,
            path(),
            None,
            Some(SourceSliceHash::from_bytes([7; 32])),
            0,
        )
        .unwrap();
        let same_anchor = anchor.clone();
        let changed_slice = MatchFindingAnchor::strong(
            MatchResultDomain::StructuralMatch,
            path(),
            None,
            Some(SourceSliceHash::from_bytes([8; 32])),
            0,
        )
        .unwrap();
        let changed_ordinal = MatchFindingAnchor::strong(
            MatchResultDomain::StructuralMatch,
            path(),
            None,
            Some(SourceSliceHash::from_bytes([7; 32])),
            1,
        )
        .unwrap();

        let id = PolicyFindingId::from_match_anchor(&policy_id, &anchor);
        assert_eq!(
            id,
            PolicyFindingId::from_match_anchor(&policy_id, &same_anchor)
        );
        assert_ne!(
            id,
            PolicyFindingId::from_match_anchor(&policy_id, &changed_slice)
        );
        assert_ne!(
            id,
            PolicyFindingId::from_match_anchor(&policy_id, &changed_ordinal)
        );
        assert_eq!(id.to_string().len(), 64);
        assert!(id.to_string().bytes().all(|byte| byte.is_ascii_hexdigit()));

        let file_anchor =
            MatchFindingAnchor::strong(MatchResultDomain::File, path(), None, None, 0).unwrap();
        assert_eq!(
            PolicyFindingId::from_match_anchor(&policy_id, &file_anchor).to_string(),
            "ecc560daa8640be23c53c93ad906a27bf978dcf6e0b13948d0dbbace13a1e47b"
        );
    }

    #[test]
    fn stable_semantic_identity_accepts_producer_contract_keys() {
        let declaration_id = declaration_id('a');
        let identity =
            StableSemanticIdentity::analyzer_declaration_id("rust", path(), &declaration_id)
                .unwrap();
        assert_eq!(identity.declaration_id(), Some(declaration_id.as_str()));
        assert_eq!(identity.derivation(), None);
        assert_eq!(identity.semantic_key(), None);
        let wire = serde_json::to_value(&identity).unwrap();
        assert_eq!(
            wire,
            json!({
                "namespace": "rust",
                "path": "src/app.rs",
                "id": declaration_id,
            })
        );
        assert_eq!(
            serde_json::from_value::<StableSemanticIdentity>(wire).unwrap(),
            identity
        );

        let canonical = StableSemanticIdentity::canonical_ast_identity(
            "rust",
            path(),
            r#"[["function_item","run"],["call_expression","sink"]]"#,
        )
        .unwrap();
        assert_eq!(
            canonical.derivation(),
            Some(StableIdentityDerivation::CanonicalAstIdentity)
        );
    }

    #[test]
    fn finding_id_parser_round_trips_only_exact_lowercase_sha256() {
        let text = "ecc560daa8640be23c53c93ad906a27bf978dcf6e0b13948d0dbbace13a1e47b";
        let parsed: PolicyFindingId = text.parse().unwrap();

        assert_eq!(parsed.to_string(), text);
        assert!(matches!(
            text[..63].parse::<PolicyFindingId>(),
            Err(super::super::definition::Sha256ValueError::InvalidLength)
        ));
        assert!(matches!(
            text.to_uppercase().parse::<PolicyFindingId>(),
            Err(super::super::definition::Sha256ValueError::Uppercase)
        ));
        let mut invalid = text.to_string();
        invalid.replace_range(10..11, "g");
        assert!(matches!(
            invalid.parse::<PolicyFindingId>(),
            Err(super::super::definition::Sha256ValueError::InvalidCharacter { index: 10 })
        ));
    }

    #[test]
    fn weak_anchor_is_namespaced_and_serializes_without_fake_stable_fields() {
        let key = OpaqueFindingKey::try_new("test-adapter", "snapshot-key-7").unwrap();
        let anchor = MatchFindingAnchor::weak(MatchResultDomain::CallSite, path(), key);
        assert_eq!(anchor.stability(), FindingIdentityStability::Weak);
        let MatchFindingAnchor::Weak(fields) = &anchor else {
            panic!("expected weak anchor");
        };
        assert_eq!(fields.result_domain(), MatchResultDomain::CallSite);
        assert_eq!(fields.path(), &path());
        assert_eq!(fields.typed_key().as_str(), "test-adapter:snapshot-key-7");
        assert_eq!(
            serde_json::to_value(anchor).unwrap(),
            json!({
                "type": "weak",
                "result_domain": "call_site",
                "path": "src/app.rs",
                "typed_key": "test-adapter:snapshot-key-7",
            })
        );
    }
}
