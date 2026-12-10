//! Schema-version-1 taint and typestate evidence and projection values.

pub use brokk_bifrost_policy_api::{
    FlowFindingEvidence, FutureEvidenceError, ResolvedTypestateTerminal, TaintFindingAnchor,
    TaintFindingEvidence, TaintOriginEvidence, TaintPolicyProjectionFacts,
    TaintProjectionFactsHash, TaintSourceProjectionFact, TaintStrongAnchor, TaintWeakAnchor,
    TypestateBindingPlanHash, TypestateFindingAnchor, TypestateFindingEvidence,
    TypestatePolicyProjectionFacts, TypestateProjectionFactsHash, TypestateProtocolHash,
    TypestateScenarioSetHash, TypestateStrongAnchor, TypestateViolationEvidence,
    TypestateViolationHash, TypestateWeakAnchor,
};
pub(crate) use brokk_bifrost_policy_api::{
    StoredTypestateFindingAnchor, TypestateProjectionFactsSeed, empty_source_scenario_set_hash,
    taint_vulnerability_digest, typestate_violation_hash, typestate_vulnerability_digest,
};

#[cfg(test)]
use super::budget::PolicyBudget;
#[cfg(test)]
use super::classification::{MAX_REPORT_PROSE_BYTES, TextValidationError};
#[cfg(test)]
use super::cvss::{CvssEvidenceContentHash, SourceScenarioSetHash};
#[cfg(test)]
use super::definition::{
    EndpointObservationPhase, PolicyCategoryId, PolicyId, PolicySemanticEvent, TaintCatalogHash,
    TaintEntryId, TaintImpact, TaintLabel, TaintSourceEvidence, TaintSystemEntry, TaintTag,
    TaintTrustBoundary, TypestateEventId, TypestateExitScope, TypestateExpectationId,
    TypestateStateId,
};
#[cfg(test)]
use super::finding::PolicySourceLocation;
#[cfg(test)]
use super::finding_identity::{
    AnalysisEventRef, AnalysisFindingId, AnalysisSubjectRef, EvidenceRef, OpaqueFindingKey,
    SourceScenarioId, StableIdentityDerivation, StableSemanticIdentity, TypestateScenarioId,
};
#[cfg(test)]
use super::identity::{
    EndpointAnalysisProjectionHash, EndpointSemanticHash, TypestateAuthoringProjectionHash,
};
#[cfg(test)]
use super::resolved::{ResolvedCatalogIdentity, ResolvedEndpointIdentity};
#[cfg(test)]
use super::retained::{RetainedSize, retained_extra};
#[cfg(test)]
use crate::finding_identity::PolicyFindingIdExt;
#[cfg(test)]
use brokk_bifrost_analysis::analyzer::canonical_hash::CanonicalHasher;
#[cfg(test)]
use brokk_bifrost_analysis::analyzer::canonical_hash::write_length_prefixed as update_finding_value;
#[cfg(test)]
use brokk_bifrost_policy_api::{ensure_retained_evidence_bound, hash_semantic_event};
#[cfg(test)]
use sha2::{Digest, Sha256};
#[cfg(test)]
use std::mem::size_of;
#[cfg(test)]
const TYPESTATE_VIOLATION_DOMAIN: &[u8] = b"bifrost-typestate-violation/v1";
#[cfg(test)]
const POLICY_VULNERABILITY_DOMAIN: &[u8] = b"bifrost-policy-vulnerability/v1";

#[cfg(test)]
mod typestate_budget_contract_tests;

#[cfg(test)]
mod tests {
    #[path = "identity_boundary_tests.rs"]
    mod identity_boundary_tests;
    use super::*;

    mod retained_contract_tests;
    use crate::finding_identity::{FindingIdentityStability, PolicyFindingId};
    use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
    use brokk_bifrost_test_macros::hardwon;
    use serde_json::json;

    fn endpoint(value: &str) -> ResolvedEndpointIdentity {
        ResolvedEndpointIdentity::Local {
            policy_id: PolicyId::new("security.flow").unwrap(),
            entry_id: TaintEntryId::new(value).unwrap(),
        }
    }

    fn source_scenario(value: &str) -> SourceScenarioId {
        SourceScenarioId::try_new("taint", value).unwrap()
    }

    fn typestate_scenario(value: &str) -> TypestateScenarioId {
        TypestateScenarioId::try_new("typestate", value).unwrap()
    }

    fn evidence_ref(value: &str) -> EvidenceRef {
        EvidenceRef::try_new("analysis", value).unwrap()
    }

    fn stable_identity(derivation: StableIdentityDerivation, key: &str) -> StableSemanticIdentity {
        let path = WorkspaceRelativePath::new("src/app.rs").unwrap();
        match derivation {
            StableIdentityDerivation::CanonicalAstIdentity => {
                let semantic_key =
                    serde_json::to_string(&vec![("call_expression", Some(key))]).unwrap();
                StableSemanticIdentity::canonical_ast_identity("rust", path, semantic_key)
            }
            StableIdentityDerivation::CatalogEntry => {
                StableSemanticIdentity::catalog_entry("rust", path, key)
            }
            StableIdentityDerivation::ProtocolSubject => {
                StableSemanticIdentity::protocol_subject("rust", path, key)
            }
            StableIdentityDerivation::ProtocolViolationSite => {
                StableSemanticIdentity::protocol_violation_site("rust", path, key)
            }
        }
        .unwrap()
    }

    fn source_fact(
        endpoint_name: &str,
        label: &str,
        display: &str,
        scenarios: &[&str],
    ) -> TaintSourceProjectionFact {
        crate::test_support::taint_source_projection_fact(
            endpoint(endpoint_name),
            EndpointSemanticHash::from_bytes([1; 32]),
            EndpointAnalysisProjectionHash::from_bytes([2; 32]),
            display.to_string(),
            vec![PolicyCategoryId::new("user-input").unwrap()],
            TaintLabel::new(label).unwrap(),
            Some(TaintSourceEvidence {
                trust_boundary: Some(TaintTrustBoundary::External),
                system_entry: Some(TaintSystemEntry::LocalInput),
            }),
            scenarios
                .iter()
                .map(|value| source_scenario(value))
                .collect(),
            evidence_ref(endpoint_name),
        )
    }

    fn taint_projection(
        mut source_facts: Vec<TaintSourceProjectionFact>,
    ) -> TaintPolicyProjectionFacts {
        let mut labels = source_facts
            .iter()
            .map(|fact| fact.source_label.clone())
            .collect::<Vec<_>>();
        labels.sort();
        labels.dedup();
        source_facts.reverse();
        TaintPolicyProjectionFacts::try_new(
            endpoint("sink"),
            EndpointSemanticHash::from_bytes([3; 32]),
            EndpointAnalysisProjectionHash::from_bytes([4; 32]),
            "sensitive sink".to_string(),
            vec![PolicyCategoryId::new("pii").unwrap()],
            vec![TaintTag::new("sensitive").unwrap()],
            vec![TaintImpact::new("confidentiality").unwrap()],
            labels,
            source_facts,
            &PolicyBudget::default(),
        )
        .unwrap()
    }

    fn terminal_violation() -> TypestateViolationEvidence {
        TypestateViolationEvidence::try_terminal_expectation(
            TypestateExpectationId::new("closed-at-exit").unwrap(),
            ResolvedTypestateTerminal::SemanticEvent {
                event: PolicySemanticEvent::NormalProcedureExit {
                    scope: TypestateExitScope::AnalysisRoot,
                },
            },
            TypestateStateId::new("open").unwrap(),
            vec![TypestateStateId::new("closed").unwrap()],
        )
        .unwrap()
    }

    fn typestate_projection() -> TypestatePolicyProjectionFacts {
        typestate_projection_under_plan(TypestateBindingPlanHash::from_canonical_bytes(b"bindings"))
    }

    /// The same projection facts, compiled under the binding plan given.
    ///
    /// Two calls differ in exactly one input: what the policy bound across the
    /// whole workspace. Everything about the violation itself is identical.
    fn typestate_projection_under_plan(
        binding_plan_hash: TypestateBindingPlanHash,
    ) -> TypestatePolicyProjectionFacts {
        TypestatePolicyProjectionFacts::try_new(
            TypestateAuthoringProjectionHash::from_bytes([4; 32]),
            TypestateProtocolHash::from_canonical_bytes(b"protocol"),
            binding_plan_hash,
            endpoint("subject"),
            EndpointSemanticHash::from_bytes([5; 32]),
            EndpointAnalysisProjectionHash::from_bytes([6; 32]),
            vec![PolicyCategoryId::new("resource").unwrap()],
            "resource handle".to_string(),
            Some(stable_identity(
                StableIdentityDerivation::ProtocolViolationSite,
                "crate::run/normal-exit",
            )),
            terminal_violation(),
            vec![typestate_scenario("root-b"), typestate_scenario("root-a")],
            &PolicyBudget::default(),
        )
        .unwrap()
    }

    fn taint_finding(
        projection: &TaintPolicyProjectionFacts,
        source_scenarios_truncated: bool,
        omitted_source_scenarios_lower_bound: u64,
        budget: &PolicyBudget,
    ) -> Result<TaintFindingEvidence, FutureEvidenceError> {
        let fact = &projection.source_facts[0];
        let anchor = TaintFindingAnchor::strong(
            stable_identity(StableIdentityDerivation::CanonicalAstIdentity, "sink-call"),
            0,
            fact.source_endpoint_analysis_projection_hash,
            projection.sink_endpoint_analysis_projection_hash,
            fact.scenario_set_hash,
        )?;
        let origin = TaintOriginEvidence::try_new(
            fact.source_endpoint.clone(),
            fact.source_label.clone(),
            fact.source_evidence.clone(),
            PolicySourceLocation::artifact(WorkspaceRelativePath::new("src/source.rs").unwrap()),
            fact.source_scenario_ids[0].clone(),
            vec![fact.evidence_ref.clone()],
        )?;
        TaintFindingEvidence::try_new(
            AnalysisFindingId::try_new("taint", "finding").unwrap(),
            anchor,
            AnalysisEventRef::try_new("taint", "sink-event").unwrap(),
            fact.source_endpoint.clone(),
            projection.sink_endpoint.clone(),
            fact.source_display_name.clone(),
            projection.sink_display_name.clone(),
            fact.source_categories.clone(),
            projection.sink_categories.clone(),
            None,
            projection.sink_tags.clone(),
            projection.sink_impacts.clone(),
            projection.reached_source_labels.clone(),
            vec![origin],
            false,
            fact.source_scenario_ids.clone(),
            source_scenarios_truncated,
            omitted_source_scenarios_lower_bound,
            fact.scenario_set_hash,
            Vec::new(),
            false,
            projection.semantic_hash,
            budget,
        )
    }

    #[test]
    fn source_scenario_set_domain_is_pinned_and_order_independent() {
        let first = SourceScenarioSetHash::try_from_scenarios(vec![
            source_scenario("path-b"),
            source_scenario("path-a"),
        ])
        .unwrap();
        let second = SourceScenarioSetHash::try_from_scenarios(vec![
            source_scenario("path-a"),
            source_scenario("path-b"),
        ])
        .unwrap();
        assert_eq!(first, second);
        assert_eq!(
            first.to_string(),
            "7134bb6cb3053486c83abc56f3d51af6b72a36551d508ac0ed642e54d89301c1"
        );

        let empty = SourceScenarioSetHash::try_from_scenarios(Vec::new()).unwrap();
        assert_eq!(empty, empty_source_scenario_set_hash());
    }

    #[test]
    fn static_witness_hash_excludes_presentation_and_policy_assertion_fields() {
        let base = source_fact("source-a", "untrusted", "request body", &["path-a"]);
        let presentation_changed = TaintSourceProjectionFact::try_new(
            base.source_endpoint.clone(),
            EndpointSemanticHash::from_bytes([9; 32]),
            base.source_endpoint_analysis_projection_hash,
            "renamed request body".to_string(),
            vec![PolicyCategoryId::new("different.category").unwrap()],
            base.source_label.clone(),
            base.source_evidence.clone(),
            base.source_scenario_ids.clone(),
            base.evidence_ref.clone(),
        )
        .unwrap();
        assert_eq!(base.content_hash, presentation_changed.content_hash);

        let evidence_ref_changed = TaintSourceProjectionFact::try_new(
            base.source_endpoint.clone(),
            base.source_endpoint_semantic_hash,
            base.source_endpoint_analysis_projection_hash,
            base.source_display_name.clone(),
            base.source_categories.clone(),
            base.source_label.clone(),
            base.source_evidence.clone(),
            base.source_scenario_ids.clone(),
            EvidenceRef::try_new("renamed-feed", "same-static-fact").unwrap(),
        )
        .unwrap();
        assert_eq!(base.content_hash, evidence_ref_changed.content_hash);

        let analysis_changed = TaintSourceProjectionFact::try_new(
            base.source_endpoint.clone(),
            base.source_endpoint_semantic_hash,
            EndpointAnalysisProjectionHash::from_bytes([8; 32]),
            base.source_display_name.clone(),
            base.source_categories.clone(),
            base.source_label.clone(),
            base.source_evidence.clone(),
            base.source_scenario_ids.clone(),
            base.evidence_ref.clone(),
        )
        .unwrap();
        assert_ne!(base.content_hash, analysis_changed.content_hash);
    }

    #[test]
    fn scenario_projection_protocol_binding_and_violation_domains_are_distinct() {
        let source =
            SourceScenarioSetHash::try_from_scenarios(vec![source_scenario("same")]).unwrap();
        let typestate =
            TypestateScenarioSetHash::try_from_scenarios(vec![typestate_scenario("same")]).unwrap();
        assert_ne!(source.as_bytes(), typestate.as_bytes());

        let protocol = TypestateProtocolHash::from_canonical_bytes(b"same canonical bytes");
        let binding = TypestateBindingPlanHash::from_canonical_bytes(b"same canonical bytes");
        assert_ne!(protocol.as_bytes(), binding.as_bytes());

        let projection = typestate_projection();
        assert_ne!(
            projection.semantic_hash.as_bytes(),
            projection.scenario_set_hash.as_bytes()
        );

        let site = projection.violation_site.clone().unwrap();
        let terminal_hash =
            typestate_violation_hash(&projection.violation, &site, projection.scenario_set_hash);
        let transition = TypestateViolationEvidence::error_transition(
            TypestateEventId::new("close").unwrap(),
            Some(endpoint("subject")),
            TypestateStateId::new("open").unwrap(),
            TypestateStateId::new("error").unwrap(),
        );
        let transition_hash =
            typestate_violation_hash(&transition, &site, projection.scenario_set_hash);
        assert_ne!(terminal_hash, transition_hash);
    }

    #[test]
    fn projection_hashes_are_stable_across_adapter_iteration_order() {
        let first = source_fact(
            "source-a",
            "untrusted",
            "request body",
            &["path-b", "path-a"],
        );
        let second = source_fact("source-b", "user-data", "query parameter", &["path-c"]);

        let left = taint_projection(vec![first.clone(), second.clone()]);
        let right = taint_projection(vec![second, first]);
        assert_eq!(left, right);
        assert_eq!(left.semantic_hash, right.semantic_hash);
        assert_eq!(left.source_facts[0].source_endpoint, endpoint("source-a"));

        let mut direct = left.clone();
        direct.source_facts.reverse();
        direct.reached_source_labels.reverse();
        assert_eq!(
            direct
                .try_normalized(&PolicyBudget::default())
                .unwrap()
                .semantic_hash,
            left.semantic_hash
        );
    }

    #[test]
    fn duplicate_and_conflicting_projection_facts_are_rejected() {
        let fact = source_fact("source-a", "untrusted", "request body", &["path-a"]);
        let mut duplicate = taint_projection(vec![fact.clone()]);
        duplicate.source_facts.push(fact.clone());
        assert_eq!(
            duplicate
                .try_normalized(&PolicyBudget::default())
                .unwrap_err(),
            FutureEvidenceError::DuplicateProjectionFact { analysis: "taint" }
        );

        let conflicting = source_fact(
            "source-a",
            "untrusted",
            "same endpoint, different display",
            &["path-a"],
        );
        let mut conflict = taint_projection(vec![fact]);
        conflict.source_facts.push(conflicting);
        assert_eq!(
            conflict
                .try_normalized(&PolicyBudget::default())
                .unwrap_err(),
            FutureEvidenceError::ConflictingProjectionFact { analysis: "taint" }
        );

        assert_eq!(
            TaintSourceProjectionFact::try_new(
                endpoint("source"),
                EndpointSemanticHash::from_bytes([1; 32]),
                EndpointAnalysisProjectionHash::from_bytes([2; 32]),
                "source".to_string(),
                vec![
                    PolicyCategoryId::new("input").unwrap(),
                    PolicyCategoryId::new("input").unwrap(),
                ],
                TaintLabel::new("untrusted").unwrap(),
                None,
                vec![source_scenario("path")],
                evidence_ref("source"),
            )
            .unwrap_err(),
            FutureEvidenceError::DuplicateSemanticValue {
                field: "source_categories"
            }
        );
    }

    #[test]
    fn projection_validation_recomputes_every_supplied_hash() {
        let fact = source_fact("source", "untrusted", "source", &["path"]);
        let mut bad_fact = fact.clone();
        bad_fact.scenario_set_hash = SourceScenarioSetHash::from_bytes([9; 32]);
        assert_eq!(
            bad_fact.try_normalized().unwrap_err(),
            FutureEvidenceError::ScenarioSetHashMismatch {
                field: "source_scenario_ids"
            }
        );

        let mut bad_content = fact;
        bad_content.content_hash = CvssEvidenceContentHash::from_bytes([9; 32]);
        assert_eq!(
            bad_content.try_normalized().unwrap_err(),
            FutureEvidenceError::EvidenceContentHashMismatch
        );

        let mut taint = taint_projection(vec![source_fact(
            "source",
            "untrusted",
            "source",
            &["path"],
        )]);
        taint.semantic_hash = TaintProjectionFactsHash::from_bytes([9; 32]);
        assert_eq!(
            taint.try_normalized(&PolicyBudget::default()).unwrap_err(),
            FutureEvidenceError::ProjectionFactsHashMismatch { analysis: "taint" }
        );

        let mut typestate = typestate_projection();
        typestate.semantic_hash = TypestateProjectionFactsHash::from_bytes([9; 32]);
        assert_eq!(
            typestate
                .try_normalized(&PolicyBudget::default())
                .unwrap_err(),
            FutureEvidenceError::ProjectionFactsHashMismatch {
                analysis: "typestate"
            }
        );
    }

    #[test]
    fn strong_anchors_require_typed_semantic_identity_and_full_scenarios() {
        let taint_scenarios =
            SourceScenarioSetHash::try_from_scenarios(vec![source_scenario("path")]).unwrap();
        let taint = TaintFindingAnchor::strong(
            stable_identity(
                StableIdentityDerivation::CanonicalAstIdentity,
                "crate::sink/call",
            ),
            0,
            EndpointAnalysisProjectionHash::from_bytes([1; 32]),
            EndpointAnalysisProjectionHash::from_bytes([2; 32]),
            taint_scenarios,
        )
        .unwrap();
        assert_eq!(taint.stability(), FindingIdentityStability::Strong);
        assert_eq!(
            TaintFindingAnchor::strong(
                stable_identity(
                    StableIdentityDerivation::CanonicalAstIdentity,
                    "crate::sink/empty",
                ),
                0,
                EndpointAnalysisProjectionHash::from_bytes([1; 32]),
                EndpointAnalysisProjectionHash::from_bytes([2; 32]),
                SourceScenarioSetHash::try_from_scenarios(Vec::new()).unwrap(),
            )
            .unwrap_err(),
            FutureEvidenceError::StrongAnchorRequiresScenarios { analysis: "taint" }
        );
        assert_eq!(
            TaintFindingAnchor::strong(
                stable_identity(StableIdentityDerivation::CatalogEntry, "catalog-sink"),
                0,
                EndpointAnalysisProjectionHash::from_bytes([1; 32]),
                EndpointAnalysisProjectionHash::from_bytes([2; 32]),
                taint_scenarios,
            )
            .unwrap_err(),
            FutureEvidenceError::InvalidStrongIdentityDerivation {
                field: "taint_sink_identity"
            }
        );

        let projection = typestate_projection();
        let strong = TypestateFindingAnchor::strong(
            projection.protocol_hash,
            stable_identity(StableIdentityDerivation::ProtocolSubject, "subject"),
            projection.violation_site.clone().unwrap(),
            projection.scenario_set_hash,
            &projection.violation,
        )
        .unwrap();
        assert_eq!(strong.stability(), FindingIdentityStability::Strong);
        assert_eq!(
            TypestateFindingAnchor::strong(
                projection.protocol_hash,
                stable_identity(StableIdentityDerivation::CanonicalAstIdentity, "subject"),
                projection.violation_site.clone().unwrap(),
                projection.scenario_set_hash,
                &projection.violation,
            )
            .unwrap_err(),
            FutureEvidenceError::InvalidStrongIdentityDerivation {
                field: "typestate_subject_identity"
            }
        );

        let weak = TypestateFindingAnchor::weak(
            OpaqueFindingKey::try_new("typestate", "snapshot-finding").unwrap(),
        );
        assert_eq!(weak.stability(), FindingIdentityStability::Weak);
        assert!(weak.strong_fields().is_none());
    }

    #[test]
    #[hardwon("#2544: distinct sink sites in one procedure collided as one finding")]
    fn future_anchors_have_stable_common_policy_finding_id_paths() {
        let policy_id = PolicyId::new("security.flow").unwrap();
        let source_scenarios =
            SourceScenarioSetHash::try_from_scenarios(vec![source_scenario("path")]).unwrap();
        let taint_anchor = TaintFindingAnchor::strong(
            stable_identity(StableIdentityDerivation::CanonicalAstIdentity, "sink-call"),
            0,
            EndpointAnalysisProjectionHash::from_bytes([1; 32]),
            EndpointAnalysisProjectionHash::from_bytes([2; 32]),
            source_scenarios,
        )
        .unwrap();
        let taint_id = PolicyFindingId::from_taint_anchor(&policy_id, &taint_anchor);
        assert_eq!(
            taint_id,
            PolicyFindingId::from_taint_anchor(&policy_id, &taint_anchor)
        );

        // Two sink calls in one declaration share every other anchor field, so
        // the site ordinal is the only thing that can separate their identities
        // (#2544).
        let second_site = TaintFindingAnchor::strong(
            stable_identity(StableIdentityDerivation::CanonicalAstIdentity, "sink-call"),
            1,
            EndpointAnalysisProjectionHash::from_bytes([1; 32]),
            EndpointAnalysisProjectionHash::from_bytes([2; 32]),
            source_scenarios,
        )
        .unwrap();
        assert_ne!(
            taint_id,
            PolicyFindingId::from_taint_anchor(&policy_id, &second_site)
        );
        assert_ne!(
            taint_vulnerability_digest(&taint_anchor),
            taint_vulnerability_digest(&second_site)
        );

        let projection = typestate_projection();
        let typestate_anchor = TypestateFindingAnchor::strong(
            projection.protocol_hash,
            stable_identity(StableIdentityDerivation::ProtocolSubject, "subject"),
            projection.violation_site.clone().unwrap(),
            projection.scenario_set_hash,
            &projection.violation,
        )
        .unwrap();
        let typestate_id = PolicyFindingId::from_typestate_anchor(&policy_id, &typestate_anchor);
        assert_ne!(taint_id, typestate_id);
        assert_eq!(taint_id.to_string().len(), 64);
        assert_eq!(typestate_id.to_string().len(), 64);

        let weak = TaintFindingAnchor::weak(
            OpaqueFindingKey::try_new("taint", "snapshot-finding").unwrap(),
        );
        assert_ne!(
            taint_id,
            PolicyFindingId::from_taint_anchor(&policy_id, &weak)
        );
    }

    /// A typestate finding identity is the finding, not the compile (#2968).
    ///
    /// The first half is the bug the ticket reported. A head that acquires one
    /// more tracked object anywhere in the workspace compiles a binding plan
    /// the base never compiled, and the identity used to fold that plan's
    /// hash, so every finding the policy reported rotated: a `--diff-base` run
    /// called two unchanged violations `fixed` and reported the same two again
    /// as `new`.
    ///
    /// The second half is what the identity still has to do once the plan is
    /// out of it. Two violations of the same expectation, by the same tracked
    /// object, under one solver root are separated by where they violated, and
    /// the site is folded twice -- once as the anchor's own field and once
    /// through the violation hash.
    #[test]
    #[hardwon("#2968: an unrelated added subject rotated unchanged finding identities")]
    fn typestate_identities_survive_a_plan_change_and_separate_two_sites() {
        let policy_id = PolicyId::new("test.lifecycle").unwrap();
        let base_plan = TypestateBindingPlanHash::from_canonical_bytes(b"bindings");
        let head_plan = TypestateBindingPlanHash::from_canonical_bytes(b"bindings-and-one-more");
        assert_ne!(base_plan, head_plan);
        let base = typestate_projection_under_plan(base_plan);
        let head = typestate_projection_under_plan(head_plan);
        // The plan does reach the projection facts, which is where it belongs:
        // the projection authority seals a projection to the compile that
        // produced it. What follows is that it does not reach the identity.
        assert_ne!(base.semantic_hash, head.semantic_hash);

        let subject = stable_identity(StableIdentityDerivation::ProtocolSubject, "subject");
        let identity_of = |facts: &TypestatePolicyProjectionFacts,
                           site: &StableSemanticIdentity| {
            let anchor = TypestateFindingAnchor::strong(
                facts.protocol_hash,
                subject.clone(),
                site.clone(),
                facts.scenario_set_hash,
                &facts.violation,
            )
            .unwrap();
            assert_eq!(anchor.stability(), FindingIdentityStability::Strong);
            (
                PolicyFindingId::from_typestate_anchor(&policy_id, &anchor),
                typestate_vulnerability_digest(&anchor),
            )
        };

        let site = base.violation_site.clone().unwrap();
        let (base_id, base_vulnerability) = identity_of(&base, &site);
        let (head_id, head_vulnerability) = identity_of(&head, &site);
        assert_eq!(
            base_id, head_id,
            "the same violation of the same root keeps its identity when the policy binds \
             another subject elsewhere"
        );
        assert_eq!(base_vulnerability, head_vulnerability);

        let second_site = stable_identity(
            StableIdentityDerivation::ProtocolViolationSite,
            "crate::run/early-return",
        );
        assert_ne!(site, second_site);
        let (second_id, second_vulnerability) = identity_of(&head, &second_site);
        assert_ne!(
            head_id, second_id,
            "two violating sites under one root are two findings"
        );
        assert_ne!(head_vulnerability, second_vulnerability);
    }

    #[test]
    fn suspension_boundary_wire_round_trip_and_hash_are_distinct() {
        let event = PolicySemanticEvent::SuspensionBoundary {
            scope: TypestateExitScope::AnalysisRoot,
        };
        let wire = serde_json::to_value(event).expect("semantic event serializes");
        assert_eq!(
            wire,
            serde_json::json!({
                "type": "suspension_boundary",
                "scope": "analysis_root",
            })
        );
        assert_eq!(
            serde_json::from_value::<PolicySemanticEvent>(wire).expect("semantic event decodes"),
            event
        );

        let mut suspension = CanonicalHasher::new(TYPESTATE_VIOLATION_DOMAIN);
        hash_semantic_event(&mut suspension, event);
        let mut normal = CanonicalHasher::new(TYPESTATE_VIOLATION_DOMAIN);
        hash_semantic_event(
            &mut normal,
            PolicySemanticEvent::NormalProcedureExit {
                scope: TypestateExitScope::AnalysisRoot,
            },
        );
        assert_ne!(suspension.finish(), normal.finish());
    }

    #[test]
    fn taint_finding_counts_shared_origin_evidence_refs_once() {
        let projection = taint_projection(vec![source_fact(
            "source",
            "untrusted",
            "source",
            &["path-a", "path-b"],
        )]);
        let fact = &projection.source_facts[0];
        let anchor = TaintFindingAnchor::strong(
            stable_identity(StableIdentityDerivation::CanonicalAstIdentity, "sink-call"),
            0,
            fact.source_endpoint_analysis_projection_hash,
            projection.sink_endpoint_analysis_projection_hash,
            fact.scenario_set_hash,
        )
        .unwrap();
        let origins = fact
            .source_scenario_ids
            .iter()
            .map(|scenario| {
                TaintOriginEvidence::try_new(
                    fact.source_endpoint.clone(),
                    fact.source_label.clone(),
                    fact.source_evidence.clone(),
                    PolicySourceLocation::artifact(
                        WorkspaceRelativePath::new("src/source.rs").unwrap(),
                    ),
                    scenario.clone(),
                    vec![fact.evidence_ref.clone()],
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let budget = PolicyBudget::builder()
            .with_max_evidence_refs_per_finding(1)
            .unwrap()
            .build()
            .unwrap();

        let evidence = TaintFindingEvidence::try_new(
            AnalysisFindingId::try_new("taint", "finding").unwrap(),
            anchor,
            AnalysisEventRef::try_new("taint", "sink-event").unwrap(),
            fact.source_endpoint.clone(),
            projection.sink_endpoint.clone(),
            fact.source_display_name.clone(),
            projection.sink_display_name.clone(),
            fact.source_categories.clone(),
            projection.sink_categories.clone(),
            None,
            projection.sink_tags.clone(),
            projection.sink_impacts.clone(),
            projection.reached_source_labels.clone(),
            origins,
            false,
            fact.source_scenario_ids.clone(),
            false,
            0,
            fact.scenario_set_hash,
            Vec::new(),
            false,
            projection.semantic_hash,
            &budget,
        )
        .unwrap();
        assert_eq!(evidence.origins().len(), 2);
    }

    #[test]
    fn retained_size_tracks_owned_display_storage_exactly() {
        let short = source_fact("source", "untrusted", "a", &["path"]);
        let long = source_fact(
            "source",
            "untrusted",
            "a considerably longer display",
            &["path"],
        );
        assert_eq!(
            long.retained_size() - short.retained_size(),
            long.source_display_name.len() - short.source_display_name.len()
        );
        assert_eq!(
            TaintProjectionFactsHash::from_bytes([1; 32]).retained_size(),
            size_of::<TaintProjectionFactsHash>()
        );
        let projection = taint_projection(vec![short]);
        assert!(projection.retained_size() > size_of::<TaintPolicyProjectionFacts>());
    }

    #[test]
    fn taint_finding_truncation_and_lowered_membership_budget_are_enforced() {
        let projection = taint_projection(vec![source_fact(
            "source",
            "untrusted",
            "source",
            &["path-a", "path-b"],
        )]);
        assert_eq!(
            taint_finding(&projection, false, 1, &PolicyBudget::default()).unwrap_err(),
            FutureEvidenceError::InvalidTruncationCount {
                field: "source_scenarios"
            }
        );

        let low_budget = PolicyBudget::builder()
            .with_max_projection_scenario_memberships(1)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(
            taint_finding(&projection, false, 0, &low_budget).unwrap_err(),
            FutureEvidenceError::TooManyItems {
                field: "source_scenarios",
                max_items: 1,
            }
        );

        let valid = taint_finding(&projection, false, 0, &PolicyBudget::default()).unwrap();
        assert_eq!(valid.source_scenarios().len(), 2);
        assert_eq!(
            serde_json::to_value(valid).unwrap()["source_scenario_set_hash"],
            json!(projection.source_facts[0].scenario_set_hash.to_string())
        );
    }

    #[test]
    fn wire_shapes_are_stable_tagged_snake_case_values() {
        let projection = typestate_projection();
        let json = serde_json::to_value(&projection).unwrap();
        assert_eq!(json["violation"]["type"], json!("terminal_expectation"));
        assert_eq!(
            json["violation"]["terminal"]["type"],
            json!("semantic_event")
        );
        assert_eq!(
            json["violation"]["terminal"]["event"]["type"],
            json!("normal_procedure_exit")
        );
        assert_eq!(
            json["source_endpoint"],
            json!({
                "type": "local",
                "policy_id": "security.flow",
                "entry_id": "subject"
            })
        );

        let weak = TaintFindingAnchor::weak(
            OpaqueFindingKey::try_new("taint", "snapshot-finding").unwrap(),
        );
        assert_eq!(
            serde_json::to_value(weak).unwrap(),
            json!({"type": "weak", "typed_key": "taint:snapshot-finding"})
        );
    }
    mod finding_scenario_budget_tests {
        include!("finding_scenario_budget_tests.rs");
    }
}
